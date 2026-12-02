package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// localDomains answers whether a sender's domain is hosted here: such a
// sender keeps its address, the relay already passes SPF for it. The static
// list answers first, then the database, through a bounded cache.
type localDomains struct {
	static  map[string]bool
	fetch   func(ctx context.Context, domain string) (bool, error) // nil: no database
	size    int
	ttl     time.Duration
	missTTL time.Duration
	now     func() time.Time

	mu      sync.Mutex
	entries map[string]domainEntry
}

type domainEntry struct {
	local bool
	until time.Time
}

func newLocalDomains(static []string, fetch func(context.Context, string) (bool, error), size int, ttl, missTTL time.Duration) *localDomains {
	d := &localDomains{static: map[string]bool{}, fetch: fetch, size: size, ttl: ttl, missTTL: missTTL,
		now: time.Now, entries: map[string]domainEntry{}}
	for _, s := range static {
		d.static[s] = true
	}
	return d
}

// sqlDomain runs query with the domain as its one placeholder; any row
// means the domain is local.
func sqlDomain(db *sql.DB, query string) func(context.Context, string) (bool, error) {
	return func(ctx context.Context, domain string) (bool, error) {
		var v any
		err := db.QueryRowContext(ctx, query, domain).Scan(&v)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("domains: query: %w", err)
		}
		return true, nil
	}
}

// has is whether domain is local. With the database down an answer once
// read, however old, stands; only a domain never seen returns the error.
func (d *localDomains) has(ctx context.Context, domain string) (bool, error) {
	domain = strings.ToLower(domain)
	if d.static[domain] {
		return true, nil
	}
	if d.fetch == nil {
		return false, nil
	}
	now := d.now()
	d.mu.Lock()
	e, cached := d.entries[domain]
	d.mu.Unlock()
	if cached && now.Before(e.until) {
		domainLookups.WithLabelValues("hit").Inc()
		return e.local, nil
	}
	local, err := d.fetch(ctx, domain)
	if err != nil {
		if cached {
			domainLookups.WithLabelValues("stale").Inc()
			return e.local, nil
		}
		domainLookups.WithLabelValues("error").Inc()
		return false, err
	}
	domainLookups.WithLabelValues("miss").Inc()
	ttl := d.missTTL
	if local {
		ttl = d.ttl
	}
	d.mu.Lock()
	if _, ok := d.entries[domain]; !ok && len(d.entries) >= d.size {
		d.evict(now)
	}
	d.entries[domain] = domainEntry{local: local, until: now.Add(ttl)}
	d.mu.Unlock()
	return local, nil
}

// evict makes room: every entry past its time, or else any one.
func (d *localDomains) evict(now time.Time) {
	for k, e := range d.entries {
		if !now.Before(e.until) {
			delete(d.entries, k)
		}
	}
	for k := range d.entries {
		if len(d.entries) < d.size {
			return
		}
		delete(d.entries, k)
	}
}
