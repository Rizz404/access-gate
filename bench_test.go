package main

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// TestCacheInvalidation checks every write path is visible to the next decision.
func TestCacheInvalidation(t *testing.T) {
	s := newTestStore(t)
	now := time.Now()
	ip := "203.0.113.5"
	check := func(step string, want bool) {
		t.Helper()
		if ok, err := s.Allowed("app", ip, "/", now); ok != want || err != nil {
			t.Fatalf("%s: allowed=%v err=%v want %v", step, ok, err, want)
		}
	}
	check("unknown site", false) // warms the cache with no "app"
	id := siteID(t, s, "app")
	check("site without entries", false)
	if err := s.AddEntry(id, ip, "", "", nil); err != nil {
		t.Fatal(err)
	}
	check("entry added", true)
	if err := s.SetSiteEnabled(id, false); err != nil {
		t.Fatal(err)
	}
	check("site disabled", false)
	s.SetSiteEnabled(id, true)
	check("site re-enabled", true)
	es, _ := s.ListEntries(id)
	s.DeleteEntry(es[0].ID)
	check("entry deleted", false)
	s.AddEntry(id, ip, "", "", nil)
	s.DeleteSite(id)
	check("site deleted", false)

	// expiry is evaluated per request, not when the snapshot was built
	id = siteID(t, s, "app")
	soon := now.Add(time.Minute)
	s.AddEntry(id, ip, "", "", &soon)
	check("not yet expired", true)
	if ok, _ := s.Allowed("app", ip, "/", now.Add(2*time.Minute)); ok {
		t.Error("cached entry must expire without a write")
	}
}

// TestCacheConcurrent runs decisions while writing; run with -race.
func TestCacheConcurrent(t *testing.T) {
	s := newTestStore(t)
	id := siteID(t, s, "app")
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				if _, err := s.Allowed("app", "10.0.0.1", "/", time.Now()); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	for i := 0; i < 50; i++ {
		s.AddEntry(id, fmt.Sprintf("10.1.%d.0/24", i), "", "", nil)
	}
	wg.Wait()
	if ok, _ := s.Allowed("app", "10.1.49.1", "/", time.Now()); !ok {
		t.Error("last write must be visible after concurrent reads")
	}
}

// BenchmarkAllowed measures one /auth decision on a site with 50 entries
// (Ryzen laptop: ~89µs/329 allocs reading SQLite per call, ~0.8µs/1 alloc from the snapshot).
func BenchmarkAllowed(b *testing.B) {
	s, err := OpenStore(b.TempDir() + "/b.db")
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	if err := s.AddSite("app", ""); err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if err := s.AddEntry(1, fmt.Sprintf("10.0.%d.0/24", i), "", "/", nil); err != nil {
			b.Fatal(err)
		}
	}
	now := time.Now()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if ok, err := s.Allowed("app", "10.0.49.7", "/x", now); !ok || err != nil {
			b.Fatal(ok, err)
		}
	}
}
