package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestTokenAPIAndCLI(t *testing.T) {
	a, h := newTestAdmin(t)
	c, csrf := login(t, a, h)
	do(h, "POST", "/site/add", url.Values{"name": {"lrc"}, "csrf": {csrf}}, c, "")
	do(h, "POST", "/site/add", url.Values{"name": {"other"}, "csrf": {csrf}}, c, "")

	// token is shown once in the rendered page, never in a redirect URL
	w := do(h, "POST", "/token/add", url.Values{"name": {"bot"}, "csrf": {csrf}}, c, "")
	raw := regexp.MustCompile(`ag_[0-9a-f]{64}`).FindString(w.Body.String())
	if w.Code != 200 || raw == "" || w.Header().Get("Location") != "" {
		t.Fatalf("token add: %d location=%q", w.Code, w.Header().Get("Location"))
	}
	if w := do(h, "GET", "/", nil, c, ""); strings.Contains(w.Body.String(), raw) {
		t.Fatal("raw token must not be shown again")
	}

	srv := httptest.NewServer(h)
	defer srv.Close()
	env := map[string]string{"GATE_URL": srv.URL, "GATE_TOKEN": raw}
	cli := func(args ...string) (string, error) {
		var out bytes.Buffer
		ok, err := runCLI(args, &out, func(k string) string { return env[k] }, srv.Client())
		if !ok {
			t.Fatalf("%v not handled as CLI", args)
		}
		return out.String(), err
	}

	if out, err := cli("allow", "203.0.113.5", "--site", "lrc", "--ttl", "2h", "--path", "/Admin", "--label", "hp"); err != nil ||
		!strings.Contains(out, "allowed 203.0.113.5/32 on lrc/admin") {
		t.Fatalf("allow: %q %v", out, err)
	}
	if ok, _ := a.Store.Allowed("lrc", "203.0.113.5", "/admin/x", a.now()); !ok {
		t.Error("CLI allow must take effect")
	}
	if ok, _ := a.Store.Allowed("lrc", "203.0.113.5", "/admin/x", a.now().Add(3*time.Hour)); ok {
		t.Error("--ttl 2h must expire")
	}
	out, err := cli("list", "--site", "lrc")
	if err != nil || !strings.Contains(out, "203.0.113.5/32") || !strings.Contains(out, "/admin") {
		t.Fatalf("list: %q %v", out, err)
	}
	es, _ := a.Store.ListEntries(1)

	// an entry id of another site cannot be deleted through this site
	sites, _ := a.Store.ListSites()
	otherID := sites[1].ID // sorted by name: lrc, other
	a.Store.AddEntry(otherID, "198.51.100.1", "", "", nil)
	oe, _ := a.Store.ListEntries(otherID)
	if _, err := cli("revoke", itoa(oe[0].ID), "--site", "lrc"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("cross-site revoke: %v", err)
	}
	if out, err := cli("revoke", itoa(es[0].ID), "--site", "lrc"); err != nil || !strings.Contains(out, "revoked") {
		t.Fatalf("revoke: %q %v", out, err)
	}

	for name, args := range map[string][]string{
		"bad cidr":     {"allow", "nope", "--site", "lrc"},
		"bad ttl":      {"allow", "1.2.3.4", "--site", "lrc", "--ttl", "-1h"},
		"unknown site": {"allow", "1.2.3.4", "--site", "ghost"},
		"missing site": {"list"},
	} {
		if _, err := cli(args...); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}

	// tokens cannot reach panel routes, and a bad or revoked token is rejected
	r := httptest.NewRequest("POST", "/site/add", strings.NewReader("name=x"))
	r.Header.Set("Authorization", "Bearer "+raw)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusSeeOther {
		t.Errorf("token on panel route: %d want redirect to login", rec.Code)
	}
	env["GATE_TOKEN"] = "ag_" + strings.Repeat("0", 64)
	if _, err := cli("list", "--site", "lrc"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("bad token: %v", err)
	}
	env["GATE_TOKEN"] = raw
	toks, _ := a.Store.ListTokens()
	if toks[0].LastUsed == nil {
		t.Error("last_used_at must be recorded")
	}
	do(h, "POST", "/token/delete", url.Values{"id": {itoa(toks[0].ID)}, "csrf": {csrf}}, c, "")
	if _, err := cli("list", "--site", "lrc"); err == nil {
		t.Error("revoked token must be rejected")
	}

	audit, _ := a.Store.RecentAudit(100)
	var actions []string
	for _, x := range audit {
		if strings.HasPrefix(x.Actor, "token:") || strings.HasPrefix(x.Action, "token.") {
			actions = append(actions, x.Actor+" "+x.Action)
		}
	}
	got := strings.Join(actions, ",")
	want := "admin token.delete,token:bot entry.delete,token:bot entry.add,admin token.add"
	if got != want {
		t.Errorf("audit: %s\nwant: %s", got, want)
	}
}

func TestRunCLIIgnoresOtherArgs(t *testing.T) {
	for _, args := range [][]string{nil, {"hash"}, {"totp"}} {
		if ok, _ := runCLI(args, nil, func(string) string { return "" }, nil); ok {
			t.Errorf("%v must not be handled as CLI", args)
		}
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
