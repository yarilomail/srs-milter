package main

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	forwardResults = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "srs_forward_total", Help: "Envelope senders seen, by result: rewritten, relayed (another forwarder's SRS address, wrapped), long (rewritten past 64 octets), null, own (already in the SRS domain), local, tempfail.",
	}, []string{"result"})
	reverseResults = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "srs_reverse_total", Help: "Recipients in the SRS domain, by result: reversed, not_srs, malformed, bad_hash, expired, over_limit, too_large, mixed (SRS and other recipients in one message), tempfail.",
	}, []string{"result"})
	storeErrors = promauto.NewCounter(prometheus.CounterOpts{
		Name: "srs_reply_store_errors_total", Help: "Calls to the reply store that failed; the message was tempfailed.",
	})
	domainLookups = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "srs_local_domain_lookups_total", Help: "Local-domain lookups that went past the static list, by result: hit, miss, stale (database down, old answer used), error.",
	}, []string{"result"})
)

func metricsMux(ready func() bool) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready() {
			http.Error(w, "database or reply store not reached yet", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	return mux
}
