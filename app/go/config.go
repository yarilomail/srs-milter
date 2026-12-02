package main

import (
	"crypto/sha1" //nolint:gosec // the hash of libsrs2 addresses, as an HMAC
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"hash"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultListenAddr  = "0.0.0.0:8894"
	defaultMetricsAddr = "0.0.0.0:8081"
	// The defaults of the address are libsrs2's, so the milter takes over
	// from another SRS daemon with the same secret: HMAC-SHA1, four
	// characters, 21 days, no reply count and no size limit.
	defaultHashAlgorithm   = "sha1"
	defaultHashLength      = 4
	defaultValidityDays    = 21
	defaultMaxReplies      = 10
	defaultSqlitePath      = "/data/replies.db"
	defaultDomainCacheSize = 10000
	defaultDomainCacheTTL  = 300
	defaultDBMaxOpen       = 4
	// Postfix keeps one milter connection for a whole SMTP session and is
	// silent on it while the client sends, so the read timeout outlasts any
	// session; it only frees connections that nobody will use again.
	defaultMilterRead  = 3600
	defaultMilterWrite = 60
)

// Where the replies of each address are counted (REPLY_STORE).
const (
	storeNone   = "none"
	storeSqlite = "sqlite"
	storeRedis  = "redis"
)

// hashAlgorithms are the values of SRS_HASH_ALGORITHM.
var hashAlgorithms = map[string]func() hash.Hash{
	"sha1":   sha1.New,
	"sha256": sha256.New,
	"sha512": sha512.New,
}

// validDomain is a domain name: labels of letters, digits and hyphens.
var validDomain = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

type config struct {
	listenAddr  string
	metricsAddr string

	// forward rewrites envelope senders, reverse turns SRS recipients back;
	// MODE names one or both.
	forward, reverse bool

	srsDomain    string
	secrets      [][]byte
	hashAlg      string
	hashLen      int
	hashMin      int
	separator    byte
	validityDays int

	// replyStore is REPLY_STORE; with none an address turns back any number
	// of messages while it is valid.
	replyStore    string
	maxReplies    int64
	maxReplyBytes int64 // 0: no limit
	sqlitePath    string
	redis         redisConfig

	localDomains []string
	dbDriver     string // postgres | mysql, read only with DB_DSN
	dbDSN        string
	dbMaxOpen    int
	query        string

	domainCacheSize    int
	domainCacheTTL     time.Duration
	domainCacheMissTTL time.Duration

	milterRead  time.Duration
	milterWrite time.Duration
}

// defaultQueries find the sender's domain among the active hosted ones; the
// placeholder is the driver's.
var defaultQueries = map[string]string{
	"postgres": "SELECT 1 FROM domain WHERE domain = $1 AND active = 1",
	"mysql":    "SELECT 1 FROM domain WHERE domain = ? AND active = 1",
}

type redisConfig struct {
	addr             string
	sentinelAddrs    []string
	sentinelMaster   string
	sentinelUser     string
	sentinelPassword string
	user, password   string
	db               int
	prefix           string
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

// whole reads a whole number between lo and hi.
func whole(name string, def, lo, hi int) (int, error) {
	v, err := strconv.Atoi(env(name, strconv.Itoa(def)))
	if err != nil || v < lo || v > hi {
		return 0, fmt.Errorf("config: %s %q: a whole number from %d to %d", name, os.Getenv(name), lo, hi)
	}
	return v, nil
}

const noUpperBound = 1 << 31

func seconds(name string, def int) (time.Duration, error) {
	v, err := whole(name, def, 1, noUpperBound)
	return time.Duration(v) * time.Second, err
}

func list(name string) []string {
	var out []string
	for _, a := range strings.Split(os.Getenv(name), ",") {
		if a = strings.ToLower(strings.TrimSpace(a)); a != "" {
			out = append(out, a)
		}
	}
	return out
}

func loadConfig() (config, error) {
	c := config{
		listenAddr:  env("LISTEN_ADDR", defaultListenAddr),
		metricsAddr: env("METRICS_ADDR", defaultMetricsAddr),
		srsDomain:   strings.ToLower(strings.TrimSpace(os.Getenv("SRS_DOMAIN"))),
		replyStore:  strings.ToLower(strings.TrimSpace(env("REPLY_STORE", storeNone))),
		sqlitePath:  env("SQLITE_PATH", defaultSqlitePath),
		dbDriver:    strings.ToLower(env("DB_DRIVER", "mysql")),
		dbDSN:       os.Getenv("DB_DSN"),
	}
	switch mode := strings.ToLower(strings.TrimSpace(env("MODE", "both"))); mode {
	case "forward":
		c.forward = true
	case "reverse":
		c.reverse = true
	case "both":
		c.forward, c.reverse = true, true
	default:
		return c, fmt.Errorf("config: MODE %q: forward, reverse or both", mode)
	}
	if !validDomain.MatchString(c.srsDomain) {
		return c, fmt.Errorf("config: SRS_DOMAIN %q: a domain name is required", c.srsDomain)
	}
	for _, name := range []string{"SRS_SECRET", "SRS_SECRET_PREVIOUS"} {
		s := strings.TrimSpace(os.Getenv(name))
		if s == "" && name == "SRS_SECRET_PREVIOUS" {
			continue
		}
		if s == "" {
			return c, fmt.Errorf("config: %s is required", name)
		}
		c.secrets = append(c.secrets, []byte(s))
	}
	var err error
	c.hashAlg = strings.ToLower(strings.TrimSpace(env("SRS_HASH_ALGORITHM", defaultHashAlgorithm)))
	newHash, ok := hashAlgorithms[c.hashAlg]
	if !ok {
		return c, fmt.Errorf("config: SRS_HASH_ALGORITHM %q: sha1, sha256 or sha512", c.hashAlg)
	}
	// No longer than the digest is in base64.
	if c.hashLen, err = whole("SRS_HASH_LENGTH", defaultHashLength, 1, base64.RawStdEncoding.EncodedLen(newHash().Size())); err != nil {
		return c, err
	}
	if c.hashMin, err = whole("SRS_HASH_MIN_LENGTH", c.hashLen, 1, c.hashLen); err != nil {
		return c, err
	}
	sep := env("SRS_SEPARATOR", "=")
	if len(sep) != 1 || !strings.Contains(separators, sep) {
		return c, fmt.Errorf("config: SRS_SEPARATOR %q: one of = + -", sep)
	}
	c.separator = sep[0]
	// Half the 1024-day cycle at most: past it an old day reads as a new one.
	if c.validityDays, err = whole("SRS_VALIDITY_DAYS", defaultValidityDays, 1, dayPeriod/2); err != nil {
		return c, err
	}
	n, err := whole("MAX_REPLIES", defaultMaxReplies, 1, noUpperBound)
	if err != nil {
		return c, err
	}
	c.maxReplies = int64(n)
	if n, err = whole("MAX_REPLY_BYTES", 0, 0, noUpperBound); err != nil {
		return c, err
	}
	c.maxReplyBytes = int64(n)
	switch c.replyStore {
	case storeNone, storeSqlite:
	case storeRedis:
		if c.redis, err = loadRedis(); err != nil {
			return c, err
		}
	default:
		return c, fmt.Errorf("config: REPLY_STORE %q: none, sqlite or redis", c.replyStore)
	}
	c.localDomains = list("LOCAL_DOMAINS")
	for _, d := range c.localDomains {
		if !validDomain.MatchString(d) {
			return c, fmt.Errorf("config: LOCAL_DOMAINS: %q is not a domain name", d)
		}
	}
	if c.dbDSN != "" {
		def, ok := defaultQueries[c.dbDriver]
		if !ok {
			return c, fmt.Errorf("config: DB_DRIVER %q: postgres or mysql", c.dbDriver)
		}
		c.query = env("LOCAL_DOMAIN_SQL_QUERY", def)
	}
	if c.dbMaxOpen, err = whole("DB_MAX_OPEN_CONNS", defaultDBMaxOpen, 1, noUpperBound); err != nil {
		return c, err
	}
	if c.domainCacheSize, err = whole("DOMAIN_CACHE_SIZE", defaultDomainCacheSize, 1, noUpperBound); err != nil {
		return c, err
	}
	if c.domainCacheTTL, err = seconds("DOMAIN_CACHE_TTL_SECONDS", defaultDomainCacheTTL); err != nil {
		return c, err
	}
	if c.domainCacheMissTTL, err = seconds("DOMAIN_CACHE_MISS_TTL_SECONDS", defaultDomainCacheTTL); err != nil {
		return c, err
	}
	if c.milterRead, err = seconds("MILTER_READ_TIMEOUT_SECONDS", defaultMilterRead); err != nil {
		return c, err
	}
	if c.milterWrite, err = seconds("MILTER_WRITE_TIMEOUT_SECONDS", defaultMilterWrite); err != nil {
		return c, err
	}
	return c, nil
}

// loadRedis reads one address (REDIS_ADDR) or Sentinels (REDIS_SENTINEL_ADDRS,
// comma-separated, with REDIS_SENTINEL_MASTER); the key prefix is required, so
// two installations on one Redis never share a key.
func loadRedis() (redisConfig, error) {
	r := redisConfig{
		addr:             strings.TrimSpace(os.Getenv("REDIS_ADDR")),
		sentinelAddrs:    list("REDIS_SENTINEL_ADDRS"),
		sentinelMaster:   strings.TrimSpace(os.Getenv("REDIS_SENTINEL_MASTER")),
		sentinelUser:     os.Getenv("REDIS_SENTINEL_USERNAME"),
		sentinelPassword: os.Getenv("REDIS_SENTINEL_PASSWORD"),
		user:             os.Getenv("REDIS_USERNAME"),
		password:         os.Getenv("REDIS_PASSWORD"),
		prefix:           os.Getenv("REDIS_KEY_PREFIX"),
	}
	db, err := whole("REDIS_DB", 0, 0, noUpperBound)
	if err != nil {
		return r, err
	}
	r.db = db
	switch {
	case r.addr != "" && len(r.sentinelAddrs) > 0:
		return r, fmt.Errorf("config: REDIS_ADDR and REDIS_SENTINEL_ADDRS: one or the other")
	case r.addr == "" && len(r.sentinelAddrs) == 0:
		return r, fmt.Errorf("config: REPLY_STORE=redis needs REDIS_ADDR or REDIS_SENTINEL_ADDRS")
	case len(r.sentinelAddrs) > 0 && r.sentinelMaster == "":
		return r, fmt.Errorf("config: REDIS_SENTINEL_ADDRS needs REDIS_SENTINEL_MASTER")
	case strings.TrimSpace(r.prefix) == "":
		return r, fmt.Errorf("config: REDIS_KEY_PREFIX is required")
	}
	return r, nil
}
