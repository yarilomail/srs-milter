package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
	_ "modernc.org/sqlite"
)

// replyStore counts the messages one SRS address has turned back, so an
// address someone copied cannot relay mail to the sender without end.
type replyStore interface {
	// Count is how many replies key has taken so far.
	Count(ctx context.Context, key string) (int64, error)
	// Add counts one more and returns the new total; the count is dropped
	// ttl after its first reply.
	Add(ctx context.Context, key string, ttl time.Duration) (int64, error)
	// Undo gives back one reply Add counted for a message then refused.
	Undo(ctx context.Context, key string) error
	Ping(ctx context.Context) error
	Close() error
}

// storeTimeout bounds one call to the store.
const storeTimeout = 3 * time.Second

// redisReplies keeps the count at <prefix>replies:<key>.
type redisReplies struct {
	rdb    redis.UniversalClient
	prefix string
}

func newRedisReplies(c redisConfig) *redisReplies {
	opts := &redis.UniversalOptions{
		Username: c.user, Password: c.password, DB: c.db,
		DialTimeout: storeTimeout, ReadTimeout: storeTimeout, WriteTimeout: storeTimeout,
	}
	if len(c.sentinelAddrs) > 0 {
		opts.Addrs, opts.MasterName = c.sentinelAddrs, c.sentinelMaster
		opts.SentinelUsername, opts.SentinelPassword = c.sentinelUser, c.sentinelPassword
	} else {
		opts.Addrs = []string{c.addr}
	}
	return &redisReplies{rdb: redis.NewUniversalClient(opts), prefix: c.prefix}
}

func (r *redisReplies) key(k string) string { return r.prefix + "replies:" + k }

func (r *redisReplies) Count(ctx context.Context, key string) (int64, error) {
	n, err := r.rdb.Get(ctx, r.key(key)).Int64()
	if errors.Is(err, redis.Nil) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("store: redis get: %w", err)
	}
	return n, nil
}

func (r *redisReplies) Add(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	pipe := r.rdb.TxPipeline()
	n := pipe.Incr(ctx, r.key(key))
	pipe.ExpireNX(ctx, r.key(key), ttl)
	if _, err := pipe.Exec(ctx); err != nil {
		return 0, fmt.Errorf("store: redis incr: %w", err)
	}
	return n.Val(), nil
}

// undoScript decrements a count that still exists, so a count already
// dropped is not brought back without its expiry.
var undoScript = redis.NewScript(`if redis.call("EXISTS", KEYS[1]) == 1 then return redis.call("DECR", KEYS[1]) end return 0`)

func (r *redisReplies) Undo(ctx context.Context, key string) error {
	if err := undoScript.Run(ctx, r.rdb, []string{r.key(key)}).Err(); err != nil && !errors.Is(err, redis.Nil) {
		return fmt.Errorf("store: redis decr: %w", err)
	}
	return nil
}

func (r *redisReplies) Ping(ctx context.Context) error { return r.rdb.Ping(ctx).Err() }
func (r *redisReplies) Close() error                   { return r.rdb.Close() }

// sqliteReplies keeps the count in one table of a local file: for a single
// replica, or several that share the volume.
type sqliteReplies struct {
	db  *sql.DB
	now func() time.Time
}

func newSqliteReplies(ctx context.Context, path string) (*sqliteReplies, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(3000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, fmt.Errorf("store: open %s: %w", path, err)
	}
	// One writer at a time is all SQLite takes.
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS replies (
		addr TEXT PRIMARY KEY, n INTEGER NOT NULL, expires INTEGER NOT NULL) WITHOUT ROWID`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: create table in %s: %w", path, err)
	}
	return &sqliteReplies{db: db, now: time.Now}, nil
}

func (s *sqliteReplies) Count(ctx context.Context, key string) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT n FROM replies WHERE addr = ? AND expires > ?`, key, s.now().Unix()).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("store: sqlite select: %w", err)
	}
	return n, nil
}

func (s *sqliteReplies) Add(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	now := s.now().Unix()
	var n int64
	// A row past its time starts again from one.
	err := s.db.QueryRowContext(ctx, `INSERT INTO replies (addr, n, expires) VALUES (?1, 1, ?2)
		ON CONFLICT (addr) DO UPDATE SET
			n = CASE WHEN expires > ?3 THEN n + 1 ELSE 1 END,
			expires = CASE WHEN expires > ?3 THEN expires ELSE ?2 END
		RETURNING n`, key, now+int64(ttl/time.Second), now).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("store: sqlite upsert: %w", err)
	}
	return n, nil
}

func (s *sqliteReplies) Undo(ctx context.Context, key string) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE replies SET n = n - 1 WHERE addr = ? AND n > 0`, key); err != nil {
		return fmt.Errorf("store: sqlite undo: %w", err)
	}
	return nil
}

// sweep deletes the rows past their time.
func (s *sqliteReplies) sweep(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM replies WHERE expires <= ?`, s.now().Unix())
	return err
}

func (s *sqliteReplies) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }
func (s *sqliteReplies) Close() error                   { return s.db.Close() }
