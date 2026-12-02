package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/textproto"
	"time"

	"github.com/0kaba0hub/go-milter"
)

// lookupTimeout bounds the local-domain lookup of one sender.
const lookupTimeout = 10 * time.Second

// reply is an SMTP reply the MTA gives in this milter's name.
func reply(text string) milter.Response {
	return milter.NewResponseStr(byte(milter.ActReplyCode), text)
}

var (
	replyUnknown   = "550 5.1.1 Recipient address rejected: not a valid bounce address"
	replyExpired   = "550 5.1.1 Recipient address rejected: this bounce address has expired"
	replyOverLimit = "550 5.7.1 Recipient address rejected: this bounce address has taken all the replies it accepts"
	replyTooLarge  = "552 5.3.4 Message too large for a bounce address"
	replySplit     = "452 4.5.3 Send bounce addresses and other recipients in separate messages"
	replyStoreDown = "451 4.3.0 Temporary failure, try again later"
)

// turned is one SRS recipient and the address its mail goes to.
type turned struct {
	rcpt, orig, key string
}

// session rewrites the sender of one forwarded message, or turns the SRS
// recipients of one bounce back, as the mode says.
type session struct {
	cfg     config
	srs     *rewriter
	domains *localDomains
	store   replyStore // nil: replies are not counted

	queueID string
	// newFrom is the sender to set at the end of the message; empty: as it came.
	newFrom string
	turned  []turned
	// others is whether a recipient outside the SRS domain was accepted.
	others bool
	size   int64
	// refused: the message already got its reply, the rest is ignored.
	refused bool
}

func (s *session) reset() {
	s.queueID, s.newFrom, s.turned, s.others, s.size, s.refused = "", "", nil, false, 0, false
}

func (s *session) Connect(string, string, uint16, net.IP, *milter.Modifier) (milter.Response, error) {
	return milter.RespContinue, nil
}

func (s *session) Helo(string, *milter.Modifier) (milter.Response, error) {
	return milter.RespContinue, nil
}

func (s *session) MailFrom(from string, m *milter.Modifier) (milter.Response, error) {
	s.reset()
	s.queueID = m.Macros["i"]
	if !s.cfg.forward {
		return milter.RespContinue, nil
	}
	if _, domain, ok := splitAddr(from); ok && !s.srs.own(domain) {
		ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
		local, err := s.domains.has(ctx, domain)
		cancel()
		if err != nil {
			// Unrewritten, a foreign sender would fail SPF at the receiver:
			// the relay keeps the forward and retries.
			forwardResults.WithLabelValues("tempfail").Inc()
			slog.Warn("srs: tempfail, the sender's domain could not be looked up", "queue_id", s.queueID, "sender", from, "err", err)
			return milter.RespTempFail, nil
		}
		if local {
			forwardResults.WithLabelValues(fwdLocal).Inc()
			return milter.RespContinue, nil
		}
	}
	to, result := s.srs.forward(from)
	forwardResults.WithLabelValues(result).Inc()
	if to != from {
		s.newFrom = to
	}
	return milter.RespContinue, nil
}

func (s *session) RcptTo(rcpt string, m *milter.Modifier) (milter.Response, error) {
	if !s.cfg.reverse {
		return milter.RespContinue, nil
	}
	if q := m.Macros["i"]; q != "" {
		s.queueID = q
	}
	log := slog.With("queue_id", s.queueID, "rcpt", rcpt)
	_, domain, ok := splitAddr(rcpt)
	// Only a size limit keeps bounce addresses apart: it is the whole
	// message's, and must not fall on a recipient it is not meant for.
	split := s.cfg.maxReplyBytes > 0
	if !ok || !s.srs.own(domain) {
		if split && len(s.turned) > 0 {
			reverseResults.WithLabelValues("mixed").Inc()
			return reply(replySplit), nil
		}
		s.others = true
		return milter.RespContinue, nil
	}
	if split && s.others {
		reverseResults.WithLabelValues("mixed").Inc()
		return reply(replySplit), nil
	}
	orig, key, err := s.srs.reverse(rcpt)
	if err != nil {
		result, text := "malformed", replyUnknown
		switch {
		case errors.Is(err, errNotSRS):
			result = "not_srs"
		case errors.Is(err, errBadHash):
			result = "bad_hash"
		case errors.Is(err, errExpired):
			result, text = "expired", replyExpired
		}
		reverseResults.WithLabelValues(result).Inc()
		log.Info("srs: recipient refused", "why", err.Error())
		return reply(text), nil
	}
	if s.store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
		n, err := s.store.Count(ctx, key)
		cancel()
		if err != nil {
			return s.storeDown(log, err), nil
		}
		if n >= s.cfg.maxReplies {
			reverseResults.WithLabelValues("over_limit").Inc()
			log.Info("srs: recipient refused, the address has taken all its replies", "replies", n, "max", s.cfg.maxReplies)
			return reply(replyOverLimit), nil
		}
	}
	s.turned = append(s.turned, turned{rcpt: rcpt, orig: orig, key: key})
	return milter.RespContinue, nil
}

func (s *session) storeDown(log *slog.Logger, err error) milter.Response {
	storeErrors.Inc()
	reverseResults.WithLabelValues("tempfail").Inc()
	log.Warn("srs: tempfail, the reply store does not answer", "err", err)
	return reply(replyStoreDown)
}

// grow adds n octets to a bounce's size and refuses it past the limit.
func (s *session) grow(n int) (milter.Response, error) {
	if len(s.turned) == 0 || s.refused || s.cfg.maxReplyBytes == 0 {
		return milter.RespContinue, nil
	}
	if s.size += int64(n); s.size <= s.cfg.maxReplyBytes {
		return milter.RespContinue, nil
	}
	s.refused = true
	reverseResults.WithLabelValues("too_large").Inc()
	slog.Info("srs: message refused, too large for a bounce address", "queue_id", s.queueID,
		"rcpt", s.turned[0].rcpt, "max_bytes", s.cfg.maxReplyBytes)
	return reply(replyTooLarge), nil
}

func (s *session) Header(name, value string, _ *milter.Modifier) (milter.Response, error) {
	// The colon, the space and the CRLF the wire carried.
	return s.grow(len(name) + len(value) + 4)
}

// Headers lets a message with nothing to change go, so the MTA sends no
// body for it.
func (s *session) Headers(_ textproto.MIMEHeader, _ *milter.Modifier) (milter.Response, error) {
	if s.newFrom == "" && len(s.turned) == 0 {
		return milter.RespAccept, nil
	}
	return milter.RespContinue, nil
}

func (s *session) BodyChunk(chunk []byte, _ *milter.Modifier) (milter.Response, error) {
	return s.grow(len(chunk))
}

// Body makes the changes: only the end of the message may carry them.
func (s *session) Body(m *milter.Modifier) (milter.Response, error) {
	defer s.reset()
	if q := m.Macros["i"]; q != "" {
		s.queueID = q
	}
	if s.refused {
		return milter.RespReject, nil
	}
	log := slog.With("queue_id", s.queueID)
	if s.store != nil {
		if resp := s.count(log); resp != nil {
			return resp, nil
		}
	}
	for _, t := range s.turned {
		if err := m.DeleteRecipient(t.rcpt); err != nil {
			return nil, fmt.Errorf("srs: delete recipient: %w", err)
		}
		if err := m.AddRecipient(t.orig); err != nil {
			return nil, fmt.Errorf("srs: add recipient: %w", err)
		}
		reverseResults.WithLabelValues("reversed").Inc()
		log.Info("srs: recipient turned back", "rcpt", t.rcpt, "to", t.orig)
	}
	if s.newFrom != "" {
		if err := m.ChangeFrom("<" + s.newFrom + ">"); err != nil {
			return nil, fmt.Errorf("srs: change sender: %w", err)
		}
		log.Info("srs: sender rewritten", "to", s.newFrom)
	}
	return milter.RespAccept, nil
}

// count takes one reply from each address of the message. A message refused
// here takes none: the replies already counted for it are given back.
func (s *session) count(log *slog.Logger) milter.Response {
	ttl := time.Duration(s.cfg.validityDays+2) * 24 * time.Hour
	var taken []string
	giveBack := func() {
		for _, k := range taken {
			ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
			err := s.store.Undo(ctx, k)
			cancel()
			if err != nil {
				storeErrors.Inc()
				log.Warn("srs: a reply of a refused message stays counted", "err", err)
			}
		}
	}
	for _, t := range s.turned {
		ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
		n, err := s.store.Add(ctx, t.key, ttl)
		cancel()
		if err != nil {
			giveBack()
			return s.storeDown(log.With("rcpt", t.rcpt), err)
		}
		taken = append(taken, t.key)
		// Two messages may have passed RCPT on the last reply together.
		if n > s.cfg.maxReplies {
			giveBack()
			reverseResults.WithLabelValues("over_limit").Inc()
			log.Info("srs: message refused, the address has taken all its replies", "rcpt", t.rcpt, "replies", n-1, "max", s.cfg.maxReplies)
			return reply(replyOverLimit)
		}
	}
	return nil
}

func (s *session) Abort(*milter.Modifier) error {
	s.reset()
	return nil
}
