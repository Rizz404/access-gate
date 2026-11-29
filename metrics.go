package main

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// unknownSite labels requests for sites not enabled in the store. X-Site is client-influenced
// in misconfigured setups, so raw values must never become label values (unbounded cardinality).
const unknownSite = "_unknown"

var (
	decisions = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "gate_decisions_total",
		Help: "Access decisions by site, mode (auth|proxy) and result (allow|deny|error).",
	}, []string{"site", "mode", "result"})
	decisionSeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "gate_decision_duration_seconds",
		Help:    "Time to decide one request, excluding the proxied upstream call.",
		Buckets: []float64{.00001, .00005, .0001, .0005, .001, .005, .01, .05},
	}, []string{"mode"})
)
