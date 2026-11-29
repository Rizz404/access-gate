package main

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

//go:embed templates/*.html static/*
var tplFS embed.FS

var tpl = template.Must(template.ParseFS(tplFS, "templates/*.html"))

const (
	sessionTTL  = 12 * time.Hour
	maxFails    = 5
	lockoutTime = 15 * time.Minute
	cookieName  = "gate_session"
)

type session struct {
	csrf    string
	expires time.Time
}

type failInfo struct {
	n     int
	until time.Time
}

// Admin serves the management UI. shortcut: sessions and login-fail counters live in memory
// (lost on restart, single instance only); upgrade if admin ever needs persistence or HA.
type Admin struct {
	*App
	Hash   []byte
	Secure bool         // set Secure flag on cookie (use when served over HTTPS)
	Hook   http.Handler // optional GitHub webhook, authenticated by HMAC instead of session
	TOTP   string       // base32 secret; empty = no second factor

	mu       sync.Mutex
	sessions map[string]session
	fails    map[string]failInfo
	lastStep int64 // last accepted TOTP step, to reject replayed codes
}

func NewAdmin(app *App, hash []byte, secure bool) *Admin {
	return &Admin{App: app, Hash: hash, Secure: secure, sessions: map[string]session{}, fails: map[string]failInfo{}}
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (a *Admin) Routes() http.Handler {
	m := http.NewServeMux()
	m.Handle("GET /static/", http.FileServerFS(tplFS))
	m.HandleFunc("GET /login", a.loginPage)
	m.HandleFunc("POST /login", a.loginPost)
	if a.Hook != nil {
		m.Handle("POST /hooks/github", a.Hook)
	}
	m.HandleFunc("POST /logout", a.authed(a.logout))
	m.HandleFunc("GET /{$}", a.authed(a.dashboard))
	m.HandleFunc("GET /denied", a.authed(a.deniedFragment))
	m.HandleFunc("GET /audit", a.authed(a.auditFragment))
	m.HandleFunc("POST /site/add", a.authed(a.siteAdd))
	m.HandleFunc("POST /site/delete", a.authed(a.siteDelete))
	m.HandleFunc("POST /site/toggle", a.authed(a.siteToggle))
	m.HandleFunc("POST /entry/add", a.authed(a.entryAdd))
	m.HandleFunc("POST /entry/delete", a.authed(a.entryDelete))
	m.HandleFunc("POST /entry/me", a.authed(a.entryMe))
	m.HandleFunc("POST /token/add", a.authed(a.tokenAdd))
	m.HandleFunc("POST /token/delete", a.authed(a.tokenDelete))
	a.APIRoutes(m)
	return m
}

func (a *Admin) current(r *http.Request) (string, session, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return "", session{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[c.Value]
	if !ok || a.now().After(s.expires) {
		delete(a.sessions, c.Value)
		return "", session{}, false
	}
	return c.Value, s, true
}

// authed requires a valid session; every POST additionally requires the session's CSRF token.
func (a *Admin) authed(h func(http.ResponseWriter, *http.Request, session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, s, ok := a.current(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.Method == http.MethodPost {
			if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(s.csrf)) != 1 {
				http.Error(w, "csrf", http.StatusForbidden)
				return
			}
		}
		h(w, r, s)
	}
}

func (a *Admin) loginPage(w http.ResponseWriter, r *http.Request) {
	a.loginForm(w, "")
}

func (a *Admin) loginForm(w http.ResponseWriter, msg string) {
	tpl.ExecuteTemplate(w, "login.html", map[string]any{"Error": msg, "TOTP": a.TOTP != ""})
}

// secondFactor checks the TOTP code (if enabled) and consumes its time step.
func (a *Admin) secondFactor(code string, now time.Time) bool {
	if a.TOTP == "" {
		return true
	}
	step, ok := totpStep(a.TOTP, strings.TrimSpace(code), now)
	a.mu.Lock()
	defer a.mu.Unlock()
	if !ok || step <= a.lastStep {
		return false
	}
	a.lastStep = step
	return true
}

func (a *Admin) loginPost(w http.ResponseWriter, r *http.Request) {
	ip := realIP(r, a.Trusted)
	now := a.now()
	a.mu.Lock()
	f := a.fails[ip]
	locked := f.n >= maxFails && now.Before(f.until)
	a.mu.Unlock()
	if locked {
		w.WriteHeader(http.StatusTooManyRequests)
		a.loginForm(w, "Terlalu banyak percobaan, coba lagi nanti.")
		return
	}
	// the code is only checked (and its step consumed) after the password passes, so a typo in
	// the password does not burn a valid code; the message never says which factor failed.
	pwOK := bcrypt.CompareHashAndPassword(a.Hash, []byte(r.FormValue("password"))) == nil
	if !pwOK || !a.secondFactor(r.FormValue("code"), now) {
		a.mu.Lock()
		if f.n >= maxFails { // lockout expired, start over
			f.n = 0
		}
		f.n++
		f.until = now.Add(lockoutTime)
		a.fails[ip] = f
		a.mu.Unlock()
		detail := fmt.Sprintf("gagal ke-%d", f.n)
		if f.n >= maxFails {
			detail += ", dikunci " + lockoutTime.String()
		}
		a.audit("admin", ip, "login.fail", detail)
		w.WriteHeader(http.StatusUnauthorized)
		msg := "Password salah."
		if a.TOTP != "" {
			msg = "Password atau kode salah."
		}
		a.loginForm(w, msg)
		return
	}
	tok := randHex(32)
	a.mu.Lock()
	delete(a.fails, ip)
	a.sessions[tok] = session{csrf: randHex(16), expires: now.Add(sessionTTL)}
	a.mu.Unlock()
	a.audit("admin", ip, "login", "")
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: a.Secure, MaxAge: int(sessionTTL.Seconds())})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *Admin) logout(w http.ResponseWriter, r *http.Request, _ session) {
	if tok, _, ok := a.current(r); ok {
		a.mu.Lock()
		delete(a.sessions, tok)
		a.mu.Unlock()
		a.audit("admin", realIP(r, a.Trusted), "logout", "")
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

type siteView struct {
	Site
	Entries []Entry
}

func (a *Admin) dashboard(w http.ResponseWriter, r *http.Request, s session) {
	a.renderDashboard(w, r, s, "")
}

// renderDashboard shows the panel; newToken is a just-created raw token, shown exactly once.
func (a *Admin) renderDashboard(w http.ResponseWriter, r *http.Request, s session, newToken string) {
	sites, err := a.Store.ListSites()
	if err != nil {
		a.fail(w, err)
		return
	}
	views := make([]siteView, 0, len(sites))
	for _, st := range sites {
		es, err := a.Store.ListEntries(st.ID)
		if err != nil {
			a.fail(w, err)
			return
		}
		views = append(views, siteView{st, es})
	}
	denied, err := a.Store.RecentDenied(50)
	if err != nil {
		a.fail(w, err)
		return
	}
	audit, err := a.Store.RecentAudit(auditShown)
	if err != nil {
		a.fail(w, err)
		return
	}
	tokens, err := a.Store.ListTokens()
	if err != nil {
		a.fail(w, err)
		return
	}
	if newToken != "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	tpl.ExecuteTemplate(w, "index.html", map[string]any{
		"CSRF": s.csrf, "Sites": views, "Denied": denied, "Audit": audit, "Tokens": tokens, "NewToken": newToken,
		"MyIP": realIP(r, a.Trusted), "Msg": r.URL.Query().Get("msg"),
	})
}

// tokenAdd renders the dashboard directly instead of redirecting, so the raw token never
// appears in a URL, browser history or access log.
func (a *Admin) tokenAdd(w http.ResponseWriter, r *http.Request, s session) {
	name := r.FormValue("name")
	raw, err := a.Store.AddToken(name, a.now())
	if err != nil {
		a.done(w, r, err)
		return
	}
	a.audit("admin", realIP(r, a.Trusted), "token.add", strings.TrimSpace(name))
	a.renderDashboard(w, r, s, raw)
}

func (a *Admin) tokenDelete(w http.ResponseWriter, r *http.Request, _ session) {
	n := a.Store.TokenName(id(r))
	a.change(w, r, "token.delete", n, a.Store.DeleteToken(id(r)))
}

const auditShown = 50

// auditFragment is polled by htmx like deniedFragment.
func (a *Admin) auditFragment(w http.ResponseWriter, r *http.Request, _ session) {
	audit, err := a.Store.RecentAudit(auditShown)
	if err != nil {
		a.fail(w, err)
		return
	}
	tpl.ExecuteTemplate(w, "audit", map[string]any{"Audit": audit})
}

// deniedFragment is polled by htmx to refresh the denied-requests table in place.
func (a *Admin) deniedFragment(w http.ResponseWriter, r *http.Request, _ session) {
	denied, err := a.Store.RecentDenied(50)
	if err != nil {
		a.fail(w, err)
		return
	}
	tpl.ExecuteTemplate(w, "denied", map[string]any{"Denied": denied})
}

func (a *Admin) fail(w http.ResponseWriter, err error) {
	log.Printf("admin: %v", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

func (a *Admin) done(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil {
		http.Redirect(w, r, "/?msg="+template.URLQueryEscaper(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func id(r *http.Request) int64 {
	n, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	return n
}

// expiry parses the "hours" form field: empty/0 = never expires.
func (a *Admin) expiry(r *http.Request) *time.Time {
	h, _ := strconv.Atoi(r.FormValue("hours"))
	if h <= 0 {
		return nil
	}
	t := a.now().Add(time.Duration(h) * time.Hour)
	return &t
}

// change applies a store write, audits it only if it succeeded, and redirects back.
func (a *Admin) change(w http.ResponseWriter, r *http.Request, action, detail string, err error) {
	if err == nil {
		a.audit("admin", realIP(r, a.Trusted), action, detail)
	}
	a.done(w, r, err)
}

func expiryText(exp *time.Time) string {
	if exp == nil {
		return "tanpa kedaluwarsa"
	}
	return "s/d " + exp.Format("2006-01-02 15:04")
}

func (a *Admin) siteAdd(w http.ResponseWriter, r *http.Request, _ session) {
	name, up := r.FormValue("name"), r.FormValue("upstream")
	a.change(w, r, "site.add", strings.TrimSpace(name+" "+up), a.Store.AddSite(name, up))
}

func (a *Admin) siteDelete(w http.ResponseWriter, r *http.Request, _ session) {
	d := a.Store.describeSite(id(r))
	a.change(w, r, "site.delete", d, a.Store.DeleteSite(id(r)))
}

func (a *Admin) siteToggle(w http.ResponseWriter, r *http.Request, _ session) {
	on := r.FormValue("enabled") == "1"
	action := map[bool]string{true: "site.enable", false: "site.disable"}[on]
	a.change(w, r, action, a.Store.describeSite(id(r)), a.Store.SetSiteEnabled(id(r), on))
}

func (a *Admin) entryAdd(w http.ResponseWriter, r *http.Request, _ session) {
	a.addEntry(w, r, r.FormValue("cidr"), r.FormValue("label"), a.expiry(r))
}

func (a *Admin) addEntry(w http.ResponseWriter, r *http.Request, cidr, label string, exp *time.Time) {
	path := r.FormValue("path")
	err := a.Store.AddEntry(id(r), cidr, label, path, exp)
	rp, _ := ParseRulePath(path)
	a.change(w, r, "entry.add", fmt.Sprintf("%s %s %s %q %s", a.Store.describeSite(id(r)), cidr, rp, label, expiryText(exp)), err)
}

func (a *Admin) entryDelete(w http.ResponseWriter, r *http.Request, _ session) {
	d := a.Store.describeEntry(id(r))
	a.change(w, r, "entry.delete", d, a.Store.DeleteEntry(id(r)))
}

// entryMe whitelists the admin's own current IP on a site (default 24h).
func (a *Admin) entryMe(w http.ResponseWriter, r *http.Request, _ session) {
	exp := a.expiry(r)
	if exp == nil && r.FormValue("hours") == "" {
		t := a.now().Add(24 * time.Hour)
		exp = &t
	}
	a.addEntry(w, r, realIP(r, a.Trusted), "IP saya", exp)
}
