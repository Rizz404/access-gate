package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestAuditTrail(t *testing.T) {
	a, h := newTestAdmin(t)
	do(h, "POST", "/login", url.Values{"password": {"bad"}}, nil, "198.51.100.9")
	c, csrf := login(t, a, h)
	post := func(path string, form url.Values) {
		t.Helper()
		form.Set("csrf", csrf)
		if w := do(h, "POST", path, form, c, "198.51.100.7"); w.Code != http.StatusSeeOther {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
	post("/site/add", url.Values{"name": {"lrc"}})
	post("/entry/add", url.Values{"id": {"1"}, "cidr": {"203.0.113.5"}, "path": {"/Admin"}, "label": {"kantor"}})
	post("/entry/add", url.Values{"id": {"1"}, "cidr": {"garbage"}}) // rejected -> not audited
	post("/site/toggle", url.Values{"id": {"1"}, "enabled": {"0"}})
	post("/entry/delete", url.Values{"id": {"1"}})
	post("/site/delete", url.Values{"id": {"1"}})

	got, err := a.Store.RecentAudit(100)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for i := len(got) - 1; i >= 0; i-- {
		lines = append(lines, got[i].Action+"|"+got[i].IP+"|"+got[i].Detail)
	}
	want := []string{
		"login.fail|198.51.100.9|gagal ke-1",
		"login|198.51.100.7|",
		"site.add|198.51.100.7|lrc",
		`entry.add|198.51.100.7|lrc 203.0.113.5 /admin "kantor" tanpa kedaluwarsa`,
		"site.disable|198.51.100.7|lrc",
		"entry.delete|198.51.100.7|lrc 203.0.113.5/32 /admin",
		"site.delete|198.51.100.7|lrc",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}

	if w := do(h, "GET", "/audit", nil, c, ""); w.Code != 200 || !strings.Contains(w.Body.String(), "site.delete") {
		t.Errorf("audit fragment: %d", w.Code)
	}
	if w := do(h, "GET", "/audit", nil, nil, ""); w.Code != http.StatusSeeOther {
		t.Errorf("audit fragment must require login: %d", w.Code)
	}
}

func TestAuditKeepsLastN(t *testing.T) {
	s := newTestStore(t)
	for i := 0; i < auditKeep+10; i++ {
		if err := s.LogAudit(Audit{Actor: "admin", Action: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := s.RecentAudit(auditKeep * 2); len(got) != auditKeep {
		t.Errorf("len=%d", len(got))
	}
}
