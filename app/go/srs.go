// Copyright (c) 2026 The srs-milter Authors. All rights reserved.
// Use of this source code is governed by a GNU AGPLv3 style
// license that can be found in the LICENSE file.

package main

import (
	"crypto/hmac"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"hash"
	"strings"
	"time"
)

// The addresses are those of the SRS paper, as libsrs2 and its users make
// them, so a bounce to an address another implementation issued with the
// same secret still turns back:
//
//	SRS0=<hash>=<day>=<sender domain>=<sender local part>@<SRS domain>
//	SRS1=<hash>=<first forwarder>=<its SRS0 without the tag>@<SRS domain>
//
// The day is two base32 characters, days since the epoch modulo 1024. The
// hash is an HMAC over the lowered fields after it, with no separators, in
// base64 and cut to the configured length; it compares without case, since a
// relay may lower the address.
const (
	tag0      = "SRS0"
	tag1      = "SRS1"
	dayPeriod = 1024
	// maxLocalPart is RFC 5321's limit; a longer result is still used, and
	// counted, since refusing it would leave the forward without SRS.
	maxLocalPart = 64
	separators   = "=+-"
)

const b32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

var (
	errNotSRS    = errors.New("not an SRS address")
	errMalformed = errors.New("malformed SRS address")
	errBadHash   = errors.New("hash does not match")
	errExpired   = errors.New("address expired")
)

// Forward results, the label of srs_forward_total.
const (
	fwdRewritten = "rewritten"
	fwdRelayed   = "relayed" // another forwarder's SRS address, wrapped as SRS1
	fwdLong      = "long"    // rewritten past maxLocalPart
	fwdNull      = "null"
	fwdOwn       = "own"
	fwdLocal     = "local"
)

type rewriter struct {
	domain string
	// secrets[0] signs; every one verifies, so a secret can be rotated.
	secrets [][]byte
	newHash func() hash.Hash
	hashLen int
	// hashMin is the shortest hash still accepted, below hashLen for the
	// days after the length was raised.
	hashMin   int
	separator byte
	validity  int // days
	now       func() time.Time
}

func (r *rewriter) today() int { return int(r.now().Unix()/86400) % dayPeriod }

func stamp(day int) string {
	return string([]byte{b32Alphabet[day>>5], b32Alphabet[day&31]})
}

func parseStamp(s string) (int, bool) {
	if len(s) != 2 {
		return 0, false
	}
	hi := strings.IndexByte(b32Alphabet, upper(s[0]))
	lo := strings.IndexByte(b32Alphabet, upper(s[1]))
	if hi < 0 || lo < 0 {
		return 0, false
	}
	return hi<<5 | lo, true
}

func upper(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - 32
	}
	return c
}

func (r *rewriter) mac(secret []byte, fields ...string) string {
	h := hmac.New(r.newHash, secret)
	for _, f := range fields {
		h.Write([]byte(strings.ToLower(f)))
	}
	return base64.RawStdEncoding.EncodeToString(h.Sum(nil))[:r.hashLen]
}

// foldHash is a hash as it compares: without case, and with the two
// characters of the URL alphabet taken as their base64 ones.
var foldHash = strings.NewReplacer("-", "+", "_", "/")

func (r *rewriter) verify(hash string, fields ...string) error {
	if len(hash) < r.hashMin {
		return errBadHash
	}
	n := min(len(hash), r.hashLen)
	got := []byte(strings.ToLower(foldHash.Replace(hash[:n])))
	for _, s := range r.secrets {
		if subtle.ConstantTimeCompare(got, []byte(strings.ToLower(r.mac(s, fields...)[:n]))) == 1 {
			return nil
		}
	}
	return errBadHash
}

func splitAddr(addr string) (local, domain string, ok bool) {
	i := strings.LastIndexByte(addr, '@')
	if i <= 0 || i == len(addr)-1 {
		return "", "", false
	}
	return addr[:i], addr[i+1:], true
}

// hasTag reports whether local starts with tag and one of SRS's separators.
func hasTag(local, tag string) bool {
	return len(local) > 5 && strings.EqualFold(local[:4], tag) && strings.IndexByte(separators, local[4]) >= 0
}

func (r *rewriter) own(domain string) bool { return strings.EqualFold(domain, r.domain) }

// forward is the envelope sender a forwarded message leaves with. The caller
// has already kept local senders out.
func (r *rewriter) forward(sender string) (string, string) {
	if sender == "" {
		return sender, fwdNull
	}
	local, domain, ok := splitAddr(sender)
	if !ok {
		return sender, fwdNull
	}
	if r.own(domain) {
		return sender, fwdOwn
	}
	sep := string(r.separator)
	var out, result string
	switch {
	case hasTag(local, tag1):
		// SRS1<sep><hash>=<first forwarder>=<rest>: keep the first forwarder,
		// drop the hash of the hop in between.
		if p := strings.SplitN(local[5:], "=", 3); len(p) == 3 && p[1] != "" && p[2] != "" {
			out, result = tag1+sep+r.mac(r.secrets[0], p[1], p[2])+"="+p[1]+"="+p[2], fwdRelayed
		}
	case hasTag(local, tag0):
		// Another forwarder's address: the bounce goes back to that forwarder.
		out, result = tag1+sep+r.mac(r.secrets[0], domain, local[4:])+"="+domain+"="+local[4:], fwdRelayed
	}
	if out == "" {
		day := stamp(r.today())
		out, result = tag0+sep+r.mac(r.secrets[0], day, domain, local)+"="+day+"="+domain+"="+local, fwdRewritten
	}
	if len(out) > maxLocalPart {
		result = fwdLong
	}
	return out + "@" + r.domain, result
}

// reverse is the address a bounce to rcpt goes to. key names the address for
// the reply count, the same whatever case rcpt arrived in.
func (r *rewriter) reverse(rcpt string) (orig, key string, err error) {
	local, domain, ok := splitAddr(rcpt)
	if !ok || !r.own(domain) || len(local) < 5 || strings.IndexByte(separators, local[4]) < 0 {
		return "", "", errNotSRS
	}
	key = strings.ToLower(local)
	switch strings.ToUpper(local[:4]) {
	case tag1:
		p := strings.SplitN(local[5:], "=", 3)
		if len(p) != 3 || p[0] == "" || p[1] == "" || p[2] == "" {
			return "", "", errMalformed
		}
		// No day of its own: the first forwarder checks the one in its SRS0.
		if err := r.verify(p[0], p[1], p[2]); err != nil {
			return "", "", err
		}
		return tag0 + p[2] + "@" + p[1], key, nil
	case tag0:
		p := strings.SplitN(local[5:], "=", 4)
		if len(p) != 4 || p[0] == "" || p[2] == "" || p[3] == "" {
			return "", "", errMalformed
		}
		day, ok := parseStamp(p[1])
		if !ok {
			return "", "", errMalformed
		}
		if (r.today()-day+dayPeriod)%dayPeriod > r.validity {
			return "", "", errExpired
		}
		if err := r.verify(p[0], p[1], p[2], p[3]); err != nil {
			return "", "", err
		}
		return p[3] + "@" + p[2], key, nil
	}
	return "", "", errNotSRS
}
