package main

import (
	"net/netip"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestDecisionMetrics(t *testing.T) {
	s := newTestStore(t)
	id := siteID(t, s, "metr")
	s.AddEntry(id, "203.0.113.5", "", "", nil)
	app := &App{Store: s, Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}

	allow := testutil.ToFloat64(decisions.WithLabelValues("metr", "auth", "allow"))
	deny := testutil.ToFloat64(decisions.WithLabelValues("metr", "auth", "deny"))
	unknown := testutil.ToFloat64(decisions.WithLabelValues(unknownSite, "auth", "deny"))

	authReq(app, "127.0.0.1:1", "metr", "203.0.113.5")
	authReq(app, "127.0.0.1:1", "metr", "198.51.100.9")
	authReq(app, "127.0.0.1:1", "random-junk-site", "203.0.113.5")

	if d := testutil.ToFloat64(decisions.WithLabelValues("metr", "auth", "allow")) - allow; d != 1 {
		t.Errorf("allow delta %v", d)
	}
	if d := testutil.ToFloat64(decisions.WithLabelValues("metr", "auth", "deny")) - deny; d != 1 {
		t.Errorf("deny delta %v", d)
	}
	if d := testutil.ToFloat64(decisions.WithLabelValues(unknownSite, "auth", "deny")) - unknown; d != 1 {
		t.Errorf("unknown site must be labeled %s, delta %v", unknownSite, d)
	}
	// the raw X-Site of an unknown site must never become a label
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetValue() == "random-junk-site" {
					t.Errorf("unknown X-Site leaked into %s", mf.GetName())
				}
			}
		}
	}
}
