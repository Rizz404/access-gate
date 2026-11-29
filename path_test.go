package main

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestPathRules(t *testing.T) {
	s := newTestStore(t)
	now := time.Now()
	past := now.Add(-time.Hour)
	id := siteID(t, s, "app")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.AddEntry(id, "0.0.0.0/0", "everyone", "/", nil))
	must(s.AddEntry(id, "203.0.113.5", "office", "/admin", nil))
	must(s.AddEntry(id, "203.0.113.9", "old", "/old", &past))

	cases := []struct {
		ip, path string
		want     bool
	}{
		{"198.51.100.1", "/", true},
		{"198.51.100.1", "/blog/post?x=1", true},
		{"198.51.100.1", "/administrator", true}, // segment boundary: not /admin
		{"198.51.100.1", "/admin", false},
		{"198.51.100.1", "/admin/", false},
		{"198.51.100.1", "/admin/users?x=/", false},
		{"198.51.100.1", "/ADMIN/users", false},   // case-insensitive
		{"198.51.100.1", "//admin", false},        // collapsed slashes
		{"198.51.100.1", "/%61dmin", false},       // percent-encoded letter
		{"198.51.100.1", "/x/../admin", false},    // dot segment = unknown path
		{"198.51.100.1", "/admin%2fusers", false}, // encoded slash = unknown path
		{"198.51.100.1", "/admin;x", false},       // path param = unknown path
		{"198.51.100.1", "", false},               // missing X-Original-URI
		{"198.51.100.1", "/old", false},           // expired rule still claims its path
		{"203.0.113.5", "/admin/users", true},
		{"203.0.113.9", "/old", false},
	}
	for _, c := range cases {
		got, err := s.Allowed("app", c.ip, c.path, now)
		if err != nil || got != c.want {
			t.Errorf("Allowed(%q,%q)=%v,%v want %v", c.ip, c.path, got, err, c.want)
		}
	}

	// a site with only "/" rules keeps working when nginx sends no path (old snippet)
	id2 := siteID(t, s, "plain")
	must(s.AddEntry(id2, "203.0.113.5", "", "", nil))
	if ok, _ := s.Allowed("plain", "203.0.113.5", "", now); !ok {
		t.Error("site without path rules must not need X-Original-URI")
	}
}

func TestParseRulePath(t *testing.T) {
	for in, want := range map[string]string{"": "/", " / ": "/", "/Admin/": "/admin", "/a//b": "/a/b"} {
		if got, err := ParseRulePath(in); err != nil || got != want {
			t.Errorf("ParseRulePath(%q)=%q,%v want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"admin", "/a/../b", "/a?x", "/a%2f", "/a;b"} {
		if _, err := ParseRulePath(bad); err == nil {
			t.Errorf("ParseRulePath(%q) should fail", bad)
		}
	}
}

func TestAuthPathFromHeader(t *testing.T) {
	s := newTestStore(t)
	id := siteID(t, s, "app")
	s.AddEntry(id, "203.0.113.5", "", "/admin", nil)
	app := &App{Store: s, Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	// "/" has no entries, so the /admin-only IP must not reach it
	for uri, want := range map[string]int{"/admin/x": 204, "/": 403, "": 403} {
		r := httptest.NewRequest("GET", "/auth", nil)
		r.RemoteAddr = "127.0.0.1:1"
		r.Header.Set("X-Site", "app")
		r.Header.Set("X-Real-IP", "203.0.113.5")
		r.Header.Set("X-Original-URI", uri)
		w := httptest.NewRecorder()
		app.authHandler(w, r)
		if w.Code != want {
			t.Errorf("uri %q: %d want %d", uri, w.Code, want)
		}
	}
}

func TestProxyPathRule(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer up.Close()
	s := newTestStore(t)
	s.AddSite("app", up.URL)
	sites, _ := s.ListSites()
	s.AddEntry(sites[0].ID, "0.0.0.0/0", "", "/", nil)
	s.AddEntry(sites[0].ID, "203.0.113.5", "", "/admin", nil)
	app := &App{Store: s, Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	for target, want := range map[string]int{"/ok": 200, "/admin": statusDrop, "/Admin/../admin": statusDrop} {
		r := httptest.NewRequest("GET", "http://x"+target, nil)
		r.RemoteAddr = "127.0.0.1:1"
		r.Header.Set("X-Site", "app")
		r.Header.Set("X-Real-IP", "198.51.100.1")
		w := httptest.NewRecorder()
		app.proxyHandler(w, r)
		if w.Code != want {
			t.Errorf("%s: %d want %d", target, w.Code, want)
		}
	}
}

func TestMigrateEntryPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE sites (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1, upstream TEXT NOT NULL DEFAULT '')`,
		`CREATE TABLE entries (id INTEGER PRIMARY KEY, site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
			cidr TEXT NOT NULL, label TEXT NOT NULL DEFAULT '', expires_at INTEGER, created_at INTEGER NOT NULL, UNIQUE(site_id, cidr))`,
		`INSERT INTO sites(id, name) VALUES(1, 'lrc')`,
		`INSERT INTO entries(id, site_id, cidr, label, created_at) VALUES(7, 1, '203.0.113.5/32', 'home', 1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	es, err := s.ListEntries(1)
	if err != nil || len(es) != 1 || es[0].ID != 7 || es[0].Path != "/" || es[0].Label != "home" {
		t.Fatalf("migrated entries: %+v %v", es, err)
	}
	if ok, _ := s.Allowed("lrc", "203.0.113.5", "/anything", time.Now()); !ok {
		t.Error("migrated entry must still allow")
	}
	// same CIDR on another path is now allowed by the new UNIQUE(site_id, cidr, path)
	if err := s.AddEntry(1, "203.0.113.5", "", "/admin", nil); err != nil {
		t.Error(err)
	}
	if err := s.DeleteSite(1); err != nil {
		t.Fatal(err)
	}
	if es, _ := s.ListEntries(1); len(es) != 0 {
		t.Error("ON DELETE CASCADE must survive the rebuild")
	}
	s.Close()
	if s2, err := OpenStore(path); err != nil { // second open: migration is a no-op
		t.Fatal(err)
	} else {
		s2.Close()
	}
}
