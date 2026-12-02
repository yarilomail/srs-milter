package main

import (
	"crypto/sha1" //nolint:gosec // the reference vectors are HMAC-SHA1
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"
)

// refClock and the secret are those of the libsrs2 test vectors below:
// 2020-01-01 00:01:00 UTC, day 2W.
var refClock = time.Unix(1577836860, 0)

func refRewriter() *rewriter {
	return &rewriter{domain: "example.com", secrets: [][]byte{[]byte("tops3cr3t")}, newHash: sha1.New,
		hashLen: 4, hashMin: 4, separator: '=', validity: 21, now: func() time.Time { return refClock }}
}

// The addresses another implementation makes with the same secret and day.
func TestForwardMatchesReference(t *testing.T) {
	r := refRewriter()
	for _, c := range []struct{ in, want, result string }{
		{"test@otherdomain.com", "SRS0=vmyz=2W=otherdomain.com=test@example.com", fwdRewritten},
		{"sender@otherdomain.com", "SRS0=9KJ+=2W=otherdomain.com=sender@example.com", fwdRewritten},
		{"SRS0=opaque+string@otherdomain.com", "SRS1=chaI=otherdomain.com==opaque+string@example.com", fwdRelayed},
		{"SRS1=X=thirddomain.com==opaque+string@otherdomain.com", "SRS1=JIBX=thirddomain.com==opaque+string@example.com", fwdRelayed},
		{"SRS0=XjO9=2V=otherdomain.com=test@example.com", "SRS0=XjO9=2V=otherdomain.com=test@example.com", fwdOwn},
		{"test@EXAMPLE.com", "test@EXAMPLE.com", fwdOwn},
		{"", "", fwdNull},
		{"foo", "foo", fwdNull},
	} {
		got, result := r.forward(c.in)
		if got != c.want || result != c.result {
			t.Errorf("forward(%q) = %q, %s; want %q, %s", c.in, got, result, c.want, c.result)
		}
	}
}

func TestReverseMatchesReference(t *testing.T) {
	r := refRewriter()
	for _, c := range []struct {
		in, want string
		err      error
	}{
		{"SRS0=XjO9=2V=otherdomain.com=test@example.com", "test@otherdomain.com", nil},
		{"SRS0=vmyz=2W=otherdomain.com=test@example.com", "test@otherdomain.com", nil},
		{"SRS1=JIBX=thirddomain.com==opaque+string@example.com", "SRS0=opaque+string@thirddomain.com", nil},
		{"srs0=xjo9=2v=otherdomain.com=test@example.com", "test@otherdomain.com", nil},
		{"SRS0=XJO9=2V=OTHERDOMAIN.COM=TEST@EXAMPLE.COM", "TEST@OTHERDOMAIN.COM", nil},
		{"SRS0+XjO9=2V=otherdomain.com=test@example.com", "test@otherdomain.com", nil},
		{"test@example.com", "", errNotSRS},
		{"SRS0=XjO9=2V=otherdomain.com=test@elsewhere.com", "", errNotSRS},
		{"SRS0=te87=T7=otherdomain.com=test@example.com", "", errExpired},
		{"SRS0=VcIb=7N=otherdomain.com=test@example.com", "", errExpired},
		{"SRS0=FAKE=2V=otherdomain.com=test@example.com", "", errBadHash},
		{"SRS0=XjO9=2V=otherdomain.com=other@example.com", "", errBadHash},
		{"SRS0=XjO=2V=otherdomain.com=test@example.com", "", errBadHash},
		{"SRS1=FAKE=thirddomain.com==opaque+string@example.com", "", errBadHash},
		{"SRS0=@example.com", "", errMalformed},
		{"SRS0=XjO9@example.com", "", errMalformed},
		{"SRS0=XjO9=2V@example.com", "", errMalformed},
		{"SRS0=XjO9=2V=otherdomain.com@example.com", "", errMalformed},
		{"SRS0=XjO9=2!=otherdomain.com=test@example.com", "", errMalformed},
		{"SRS1=JIBX=thirddomain.com@example.com", "", errMalformed},
	} {
		got, _, err := r.reverse(c.in)
		if got != c.want || !errors.Is(err, c.err) {
			t.Errorf("reverse(%q) = %q, %v; want %q, %v", c.in, got, err, c.want, c.err)
		}
	}
}

// The first and the last valid day, and the day after, across the wrap of
// the 1024-day cycle.
func TestValidityWindow(t *testing.T) {
	for _, start := range []int64{18262, 1024*18 - 3} {
		r := refRewriter()
		r.validity = 5
		day := start
		r.now = func() time.Time { return time.Unix(day*86400+7, 0) }
		addr, _ := r.forward("a@b.example")
		for age, want := range map[int64]error{0: nil, 5: nil, 6: errExpired, 1023: errExpired} {
			day = start + age
			if _, _, err := r.reverse(addr); !errors.Is(err, want) {
				t.Errorf("start %d, age %d: %v, want %v", start, age, err, want)
			}
		}
	}
}

func TestHashSettings(t *testing.T) {
	r := refRewriter()
	r.newHash, r.hashLen, r.hashMin, r.separator = sha256.New, 12, 12, '+'
	addr, _ := r.forward("a@b.example")
	local, _, _ := splitAddr(addr)
	p := strings.Split(local, "=")
	if !strings.HasPrefix(local, "SRS0+") || len(p[0]) != len("SRS0+")+12 {
		t.Fatalf("address %q: want SRS0+ and a 12-character hash", addr)
	}
	if got, _, err := r.reverse(addr); err != nil || got != "a@b.example" {
		t.Fatalf("reverse(%q) = %q, %v", addr, got, err)
	}
	// SHA-1 does not verify what SHA-256 signed.
	old := refRewriter()
	old.hashLen, old.hashMin = 12, 12
	if _, _, err := old.reverse(addr); !errors.Is(err, errBadHash) {
		t.Errorf("sha1 on a sha256 address: %v", err)
	}
	// A hash cut to the old length passes only while the minimum allows it.
	short := strings.Replace(addr, p[0], p[0][:len("SRS0+")+4], 1)
	if _, _, err := r.reverse(short); !errors.Is(err, errBadHash) {
		t.Errorf("short hash with minimum 12: %v", err)
	}
	r.hashMin = 4
	if _, _, err := r.reverse(short); err != nil {
		t.Errorf("short hash with minimum 4: %v", err)
	}
}

func TestSecretRotation(t *testing.T) {
	old := refRewriter()
	addr, _ := old.forward("a@b.example")
	r := refRewriter()
	r.secrets = [][]byte{[]byte("new-secret"), []byte("tops3cr3t")}
	if _, _, err := r.reverse(addr); err != nil {
		t.Errorf("previous secret: %v", err)
	}
	fresh, _ := r.forward("a@b.example")
	if fresh == addr {
		t.Error("the new secret signs the same hash as the old one")
	}
	if _, _, err := old.reverse(fresh); !errors.Is(err, errBadHash) {
		t.Errorf("old secret on a new address: %v", err)
	}
}

func TestLongAndKey(t *testing.T) {
	r := refRewriter()
	addr, result := r.forward(strings.Repeat("u", 40) + "@" + strings.Repeat("d", 20) + ".example")
	if result != fwdLong {
		t.Errorf("result %s, want %s", result, fwdLong)
	}
	_, k1, err := r.reverse(addr)
	_, k2, _ := r.reverse(strings.ToLower(addr))
	if err != nil || k1 == "" || k1 != k2 {
		t.Errorf("keys %q and %q, err %v: one key whatever the case", k1, k2, err)
	}
}
