package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const tokenPrefix = "ag_"

type Token struct {
	ID       int64
	Name     string
	Created  time.Time
	LastUsed *time.Time
}

func hashToken(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

// AddToken creates an API token and returns its raw value; only the sha256 is stored, so the
// raw value cannot be shown again.
func (s *Store) AddToken(name string, now time.Time) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("nama token kosong")
	}
	raw := tokenPrefix + randHex(32)
	_, err := s.db.Exec(`INSERT INTO tokens(name, hash, created_at) VALUES(?,?,?)`, name, hashToken(raw), now.Unix())
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return "", errors.New("nama token sudah dipakai")
	}
	return raw, err
}

func (s *Store) DeleteToken(id int64) error {
	_, err := s.db.Exec(`DELETE FROM tokens WHERE id=?`, id)
	return err
}

func (s *Store) TokenName(id int64) string {
	var n string
	if s.db.QueryRow(`SELECT name FROM tokens WHERE id=?`, id).Scan(&n) != nil {
		return fmt.Sprintf("token #%d", id)
	}
	return n
}

func (s *Store) ListTokens() ([]Token, error) {
	rows, err := s.db.Query(`SELECT id, name, created_at, last_used_at FROM tokens ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		var t Token
		var created int64
		var used sql.NullInt64
		if err := rows.Scan(&t.ID, &t.Name, &created, &used); err != nil {
			return nil, err
		}
		t.Created = time.Unix(created, 0)
		if used.Valid {
			u := time.Unix(used.Int64, 0)
			t.LastUsed = &u
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// tokenUser returns the name of the token with this raw value and records its use.
func (s *Store) tokenUser(raw string, now time.Time) (string, bool) {
	if !strings.HasPrefix(raw, tokenPrefix) {
		return "", false
	}
	var name string
	h := hashToken(raw)
	if s.db.QueryRow(`SELECT name FROM tokens WHERE hash=?`, h).Scan(&name) != nil {
		return "", false
	}
	s.db.Exec(`UPDATE tokens SET last_used_at=? WHERE hash=?`, now.Unix(), h)
	return name, true
}

func (s *Store) siteIDByName(name string) (int64, error) {
	var id int64
	err := s.db.QueryRow(`SELECT id FROM sites WHERE name=?`, name).Scan(&id)
	return id, err
}

// DeleteSiteEntry deletes an entry only if it belongs to the named site; found=false otherwise.
func (s *Store) DeleteSiteEntry(siteID, entryID int64) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM entries WHERE id=? AND site_id=?`, entryID, siteID)
	s.invalidate()
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

type apiEntry struct {
	ID        int64      `json:"id"`
	CIDR      string     `json:"cidr"`
	Path      string     `json:"path"`
	Label     string     `json:"label"`
	ExpiresAt *time.Time `json:"expires_at"`
}

type apiEntryIn struct {
	CIDR  string `json:"cidr"`
	Path  string `json:"path"`
	Label string `json:"label"`
	TTL   string `json:"ttl"` // Go duration, e.g. "2h"; empty = never expires
}

// APIRoutes adds the token API. Tokens can only manage entries of existing sites; creating,
// deleting or disabling sites stays in the panel so a leaked token has a bounded blast radius.
func (a *Admin) APIRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/sites/{site}/entries", a.tokenAuthed(a.apiList))
	m.HandleFunc("POST /api/v1/sites/{site}/entries", a.tokenAuthed(a.apiAdd))
	m.HandleFunc("DELETE /api/v1/sites/{site}/entries/{id}", a.tokenAuthed(a.apiDelete))
}

func apiError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// tokenAuthed resolves the bearer token and the {site}; the handler gets the actor name and site id.
func (a *Admin) tokenAuthed(h func(http.ResponseWriter, *http.Request, string, int64)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		name, valid := a.Store.tokenUser(strings.TrimSpace(raw), a.now())
		if !ok || !valid {
			apiError(w, http.StatusUnauthorized, "invalid token")
			return
		}
		id, err := a.Store.siteIDByName(r.PathValue("site"))
		if errors.Is(err, sql.ErrNoRows) {
			apiError(w, http.StatusNotFound, "unknown site")
			return
		} else if err != nil {
			a.apiFail(w, err)
			return
		}
		h(w, r, "token:"+name, id)
	}
}

func (a *Admin) apiFail(w http.ResponseWriter, err error) {
	log.Printf("api: %v", err)
	apiError(w, http.StatusInternalServerError, "internal error")
}

func (a *Admin) apiList(w http.ResponseWriter, r *http.Request, _ string, siteID int64) {
	es, err := a.Store.ListEntries(siteID)
	if err != nil {
		a.apiFail(w, err)
		return
	}
	out := make([]apiEntry, 0, len(es))
	for _, e := range es {
		out = append(out, apiEntry{e.ID, e.CIDR, e.Path, e.Label, e.ExpiresAt})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *Admin) apiAdd(w http.ResponseWriter, r *http.Request, actor string, siteID int64) {
	var in apiEntryIn
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		apiError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	var exp *time.Time
	if in.TTL != "" {
		d, err := time.ParseDuration(in.TTL)
		if err != nil || d <= 0 {
			apiError(w, http.StatusBadRequest, "ttl must be a positive duration like 2h or 30m")
			return
		}
		t := a.now().Add(d)
		exp = &t
	}
	if err := a.Store.AddEntry(siteID, in.CIDR, in.Label, in.Path, exp); err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	p, _ := ParseCIDR(in.CIDR)
	rp, _ := ParseRulePath(in.Path)
	a.audit(actor, realIP(r, a.Trusted), "entry.add",
		fmt.Sprintf("%s %s %s %q %s", r.PathValue("site"), p, rp, in.Label, expiryText(exp)))
	writeJSON(w, http.StatusCreated, apiEntry{CIDR: p.String(), Path: rp, Label: in.Label, ExpiresAt: exp})
}

func (a *Admin) apiDelete(w http.ResponseWriter, r *http.Request, actor string, siteID int64) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid id")
		return
	}
	d := a.Store.describeEntry(id)
	found, err := a.Store.DeleteSiteEntry(siteID, id)
	if err != nil {
		a.apiFail(w, err)
		return
	}
	if !found {
		apiError(w, http.StatusNotFound, "no such entry on this site")
		return
	}
	a.audit(actor, realIP(r, a.Trusted), "entry.delete", d)
	w.WriteHeader(http.StatusNoContent)
}
