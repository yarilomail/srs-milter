package main

import (
	"strings"
	"testing"
)

func TestConfigDefaults(t *testing.T) {
	t.Setenv("SRS_DOMAIN", "Fwd.Example.org")
	t.Setenv("SRS_SECRET", "tops3cr3t")
	c, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !c.forward || !c.reverse || c.srsDomain != "fwd.example.org" || c.hashAlg != "sha1" || c.hashLen != 4 ||
		c.hashMin != 4 || c.separator != '=' || c.validityDays != 21 || c.replyStore != storeNone ||
		c.maxReplyBytes != 0 || len(c.secrets) != 1 {
		t.Fatalf("defaults: %+v", c)
	}
}

func TestConfigRefuses(t *testing.T) {
	base := map[string]string{"SRS_DOMAIN": "fwd.example.org", "SRS_SECRET": "tops3cr3t"}
	for _, c := range []struct{ name, value, want string }{
		{"SRS_DOMAIN", "nodots", "SRS_DOMAIN"},
		{"SRS_SECRET", " ", "SRS_SECRET"},
		{"MODE", "sideways", "MODE"},
		{"SRS_HASH_ALGORITHM", "md5", "SRS_HASH_ALGORITHM"},
		{"SRS_HASH_LENGTH", "28", "SRS_HASH_LENGTH"},
		{"SRS_HASH_MIN_LENGTH", "5", "SRS_HASH_MIN_LENGTH"},
		{"SRS_SEPARATOR", "/", "SRS_SEPARATOR"},
		{"SRS_VALIDITY_DAYS", "600", "SRS_VALIDITY_DAYS"},
		{"MAX_REPLIES", "0", "MAX_REPLIES"},
		{"MAX_REPLY_BYTES", "-1", "MAX_REPLY_BYTES"},
		{"REPLY_STORE", "memcached", "REPLY_STORE"},
		{"REPLY_STORE", "redis", "REDIS_ADDR"},
		{"LOCAL_DOMAINS", "ok.example, bad_domain", "LOCAL_DOMAINS"},
	} {
		for k, v := range base {
			t.Setenv(k, v)
		}
		t.Setenv(c.name, c.value)
		if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s=%q: %v, want an error naming %s", c.name, c.value, err, c.want)
		}
		t.Setenv(c.name, "")
	}
}

func TestConfigRedisAndRotation(t *testing.T) {
	for k, v := range map[string]string{
		"SRS_DOMAIN": "fwd.example.org", "SRS_SECRET": "new", "SRS_SECRET_PREVIOUS": "old",
		"SRS_HASH_ALGORITHM": "sha256", "SRS_HASH_LENGTH": "43", "SRS_HASH_MIN_LENGTH": "4",
		"REPLY_STORE": "redis", "REDIS_ADDR": "redis:6379", "REDIS_KEY_PREFIX": "srs:", "MODE": "reverse",
	} {
		t.Setenv(k, v)
	}
	c, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if c.forward || !c.reverse || len(c.secrets) != 2 || string(c.secrets[0]) != "new" || c.hashLen != 43 ||
		c.hashMin != 4 || c.redis.addr != "redis:6379" || c.redis.prefix != "srs:" {
		t.Fatalf("%+v", c)
	}
	t.Setenv("REDIS_KEY_PREFIX", "")
	if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), "REDIS_KEY_PREFIX") {
		t.Fatalf("no prefix: %v", err)
	}
}
