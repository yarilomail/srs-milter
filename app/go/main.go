// Copyright (c) 2026 The srs-milter Authors. All rights reserved.
// Use of this source code is governed by a GNU AGPLv3 style
// license that can be found in the LICENSE file.

// srs-milter is a Postfix milter for the Sender Rewriting Scheme: it rewrites
// the envelope sender of forwarded mail and turns bounces to such an address
// back to the sender, a bounded number of times. Settings are environment
// variables, listed in README.md.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/0kaba0hub/go-milter"
	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func main() {
	level := slog.LevelInfo
	if strings.ToLower(os.Getenv("LOG_LEVEL")) == "debug" {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level})))
	if err := run(); err != nil {
		slog.Error("srs-milter: exiting", "err", err)
		os.Exit(1)
	}
}

func openDB(cfg config) (*sql.DB, error) {
	driver := map[string]string{"postgres": "pgx", "mysql": "mysql"}[cfg.dbDriver]
	db, err := sql.Open(driver, cfg.dbDSN)
	if err != nil {
		return nil, fmt.Errorf("db: open %s: %w", cfg.dbDriver, err)
	}
	db.SetMaxOpenConns(cfg.dbMaxOpen)
	db.SetMaxIdleConns(cfg.dbMaxOpen)
	db.SetConnMaxIdleTime(5 * time.Minute)
	return db, nil
}

func openStore(ctx context.Context, cfg config) (replyStore, error) {
	switch cfg.replyStore {
	case storeSqlite:
		return newSqliteReplies(ctx, cfg.sqlitePath)
	case storeRedis:
		return newRedisReplies(cfg.redis), nil
	}
	return nil, nil
}

// sweepEvery is how often the SQLite store drops the counts past their time.
const sweepEvery = time.Hour

func sweepLoop(ctx context.Context, s *sqliteReplies) {
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.sweep(ctx); err != nil && ctx.Err() == nil {
				storeErrors.Inc()
				slog.Warn("srs-milter: expired reply counts not deleted", "err", err)
			}
		}
	}
}

// waitReady sets ready once every check passes: the domain query when there
// is a database, the reply store when there is one.
func waitReady(ctx context.Context, checks []func(context.Context) error, ready *atomic.Bool) {
	backoff := time.Second
	for {
		var err error
		for _, check := range checks {
			c, cancel := context.WithTimeout(ctx, lookupTimeout)
			err = check(c)
			cancel()
			if err != nil {
				break
			}
		}
		if err == nil {
			ready.Store(true)
			slog.Info("srs-milter: ready")
			return
		}
		slog.Error("srs-milter: not ready", "err", err, "retry_in", backoff.String())
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

// readyProbeDomain is looked up by waitReady: no row has it, so the domain
// query answers with no row once it runs.
const readyProbeDomain = "readiness-probe.invalid"

// newMilterServer is the milter listener's server: one session per
// connection. A forward-only milter asks for the sender alone.
func newMilterServer(cfg config, srs *rewriter, domains *localDomains, store replyStore) *milter.Server {
	var actions milter.OptAction
	protocol := milter.OptNoConnect | milter.OptNoHelo
	if cfg.forward {
		actions |= milter.OptChangeFrom
	}
	if cfg.reverse {
		actions |= milter.OptAddRcpt | milter.OptRemoveRcpt
	} else {
		protocol |= milter.OptNoRcptTo | milter.OptNoHeaders | milter.OptNoEOH | milter.OptNoBody
	}
	return &milter.Server{
		NewMilter: func() milter.Milter {
			return &session{cfg: cfg, srs: srs, domains: domains, store: store}
		},
		Actions:  actions,
		Protocol: protocol,
		// Bounds a connection that stops talking; the library also refuses
		// packets over 1 MiB, so a peer cannot make it allocate more.
		ReadTimeout:  cfg.milterRead,
		WriteTimeout: cfg.milterWrite,
	}
}

func run() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var checks []func(context.Context) error
	var fetch func(context.Context, string) (bool, error)
	if cfg.forward && cfg.dbDSN != "" {
		db, err := openDB(cfg)
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()
		fetch = sqlDomain(db, cfg.query)
		checks = append(checks, func(c context.Context) error {
			_, err := fetch(c, readyProbeDomain)
			return err
		})
	}
	domains := newLocalDomains(cfg.localDomains, fetch, cfg.domainCacheSize, cfg.domainCacheTTL, cfg.domainCacheMissTTL)

	var store replyStore
	if cfg.reverse {
		if store, err = openStore(ctx, cfg); err != nil {
			return err
		}
	}
	switch s := store.(type) {
	case nil:
		if cfg.reverse {
			slog.Warn("srs-milter: REPLY_STORE=none, a valid address turns back any number of messages")
		}
	case *sqliteReplies:
		go sweepLoop(ctx, s)
	}
	if store != nil {
		defer func() { _ = store.Close() }()
		checks = append(checks, store.Ping)
	}

	var ready atomic.Bool
	go waitReady(ctx, checks, &ready)

	hs := &http.Server{Addr: cfg.metricsAddr, Handler: metricsMux(ready.Load), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("srs-milter: metrics listener", "err", err)
		}
	}()

	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", cfg.listenAddr)
	if err != nil {
		return fmt.Errorf("milter: listen %s: %w", cfg.listenAddr, err)
	}
	srs := &rewriter{domain: cfg.srsDomain, secrets: cfg.secrets, newHash: hashAlgorithms[cfg.hashAlg], hashLen: cfg.hashLen,
		hashMin: cfg.hashMin, separator: cfg.separator, validity: cfg.validityDays, now: time.Now}
	srv := newMilterServer(cfg, srs, domains, store)
	slog.Info("srs-milter: listening", "addr", cfg.listenAddr, "forward", cfg.forward, "reverse", cfg.reverse,
		"srs_domain", cfg.srsDomain, "secrets", len(cfg.secrets), "hash_algorithm", cfg.hashAlg, "hash_length", cfg.hashLen, "hash_min_length", cfg.hashMin, "validity_days", cfg.validityDays,
		"reply_store", cfg.replyStore, "max_replies", cfg.maxReplies, "max_reply_bytes", cfg.maxReplyBytes,
		"local_domains", len(cfg.localDomains), "domain_db", cfg.dbDSN != "", "read_timeout", cfg.milterRead.String())
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		slog.Info("srs-milter: shutting down")
		_ = srv.Close()
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(shut)
		return nil
	case err := <-errc:
		return fmt.Errorf("milter: serve: %w", err)
	}
}
