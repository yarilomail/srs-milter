package main

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0kaba0hub/go-milter"
	"github.com/alicebob/miniredis/v2"
)

const (
	srsRcpt  = "SRS0=XjO9=2V=otherdomain.com=test@example.com"
	srsRcpt2 = "SRS0=vmyz=2W=otherdomain.com=test@example.com"
)

func testConfig() config {
	return config{forward: true, reverse: true, srsDomain: "example.com", maxReplies: 2, validityDays: 21,
		milterRead: 5 * time.Second, milterWrite: 5 * time.Second}
}

func startMilter(t *testing.T, cfg config, domains *localDomains, store replyStore) *milter.Client {
	t.Helper()
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if domains == nil {
		domains = newLocalDomains([]string{"hosted.example"}, nil, 10, time.Minute, time.Minute)
	}
	srv := newMilterServer(cfg, refRewriter(), domains, store)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	cl := milter.NewClientWithOptions("tcp", ln.Addr().String(), milter.ClientOptions{
		// The library's client takes a version 2 server only with the
		// actions of version 2; the MTA has no such rule and applies a
		// sender change all the same.
		ActionMask:   milter.OptAddRcpt | milter.OptRemoveRcpt,
		ProtocolMask: milter.OptNoConnect | milter.OptNoHelo,
		ReadTimeout:  5 * time.Second, WriteTimeout: 5 * time.Second,
	})
	t.Cleanup(func() { _ = cl.Close() })
	return cl
}

// outcome is what the MTA got for one message: the reply to each recipient,
// the reply that ended the message and the changes it carried.
type outcome struct {
	rcpt []*milter.Action
	end  *milter.Action
	mods []milter.ModifyAction
}

// deliver is one message as the MTA passes it: the stages a forward-only
// milter masked out are skipped, as the MTA skips them.
func deliver(t *testing.T, cl *milter.Client, from string, rcpts []string, body string) outcome {
	t.Helper()
	sess, err := cl.Session()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	var o outcome
	act, err := sess.Mail("<"+from+">", nil)
	if err != nil {
		t.Fatal(err)
	}
	if act.Code != milter.ActContinue {
		o.end = act
		return o
	}
	if !sess.ProtocolOption(milter.OptNoRcptTo) {
		for _, r := range rcpts {
			act, err := sess.Rcpt("<"+r+">", nil)
			if err != nil {
				t.Fatal(err)
			}
			o.rcpt = append(o.rcpt, act)
		}
	}
	if !sess.ProtocolOption(milter.OptNoHeaders) {
		if act, err := sess.HeaderField("Subject", "undeliverable"); err != nil || act.Code != milter.ActContinue {
			t.Fatalf("header: %v, %v", act, err)
		}
	}
	if !sess.ProtocolOption(milter.OptNoEOH) {
		if act, err := sess.HeaderEnd(); err != nil {
			t.Fatal(err)
		} else if act.Code != milter.ActContinue {
			o.end = act
			return o
		}
	}
	if !sess.ProtocolOption(milter.OptNoBody) {
		o.mods, o.end, err = sess.BodyReadFrom(strings.NewReader(body))
	} else {
		o.mods, o.end, err = sess.End()
	}
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func (o outcome) changes() string {
	var out []string
	for _, m := range o.mods {
		switch m.Code {
		case milter.ActChangeFrom:
			out = append(out, "from "+m.From)
		case milter.ActDelRcpt:
			out = append(out, "del "+m.Rcpt)
		case milter.ActAddRcpt:
			out = append(out, "add "+m.Rcpt)
		}
	}
	return strings.Join(out, "; ")
}

func wantReply(t *testing.T, what string, act *milter.Action, code int) {
	t.Helper()
	if act == nil || act.Code != milter.ActReplyCode || act.SMTPCode != code {
		t.Fatalf("%s: %+v, want reply %d", what, act, code)
	}
}

func TestForwardRewritesSender(t *testing.T) {
	for _, mode := range []string{"both", "forward"} {
		cfg := testConfig()
		cfg.reverse = mode == "both"
		cl := startMilter(t, cfg, nil, nil)
		for from, want := range map[string]string{
			"test@otherdomain.com": "from <SRS0=vmyz=2W=otherdomain.com=test@example.com>",
			"user@hosted.example":  "",
			"user@HOSTED.example":  "",
			"":                     "",
		} {
			o := deliver(t, cl, from, []string{"someone@remote.example"}, "hello\r\n")
			if o.end.Code != milter.ActAccept || o.changes() != want {
				t.Errorf("%s, sender %q: %+v, changes %q, want %q", mode, from, o.end, o.changes(), want)
			}
		}
	}
}

func TestForwardTempfailsWithoutDomainAnswer(t *testing.T) {
	down := errors.New("database down")
	fail := true
	domains := newLocalDomains(nil, func(context.Context, string) (bool, error) {
		if fail {
			return false, down
		}
		return true, nil
	}, 10, time.Nanosecond, time.Nanosecond)
	cl := startMilter(t, testConfig(), domains, nil)
	if o := deliver(t, cl, "a@new.example", []string{"x@remote.example"}, "x"); o.end.Code != milter.ActTempFail {
		t.Fatalf("a domain never seen with the database down: %+v, want tempfail", o.end)
	}
	fail = false
	if o := deliver(t, cl, "a@new.example", []string{"x@remote.example"}, "x"); o.end.Code != milter.ActAccept || o.changes() != "" {
		t.Fatalf("local by the database: %+v, changes %q", o.end, o.changes())
	}
	// The answer once read stands while the database is down.
	fail = true
	if o := deliver(t, cl, "a@new.example", []string{"x@remote.example"}, "x"); o.end.Code != milter.ActAccept || o.changes() != "" {
		t.Fatalf("database down after an answer: %+v, changes %q", o.end, o.changes())
	}
}

func TestReverseTurnsRecipientBack(t *testing.T) {
	cfg := testConfig()
	cfg.forward = false
	cl := startMilter(t, cfg, nil, nil)
	o := deliver(t, cl, "", []string{srsRcpt}, "bounce\r\n")
	want := "del <" + srsRcpt + ">; add <test@otherdomain.com>"
	if o.end.Code != milter.ActAccept || o.changes() != want {
		t.Fatalf("%+v, changes %q, want %q", o.end, o.changes(), want)
	}
	// Without a store an address turns back any number of messages.
	for range 5 {
		if o := deliver(t, cl, "", []string{srsRcpt}, "bounce\r\n"); o.changes() != want {
			t.Fatalf("no store: changes %q", o.changes())
		}
	}
	// Mail for anyone else passes untouched and ends at the headers.
	if o := deliver(t, cl, "a@b.example", []string{"user@hosted.example"}, "x"); o.end.Code != milter.ActAccept || o.changes() != "" {
		t.Fatalf("ordinary mail: %+v, changes %q", o.end, o.changes())
	}
}

func TestReverseRefusesAtRcpt(t *testing.T) {
	cl := startMilter(t, testConfig(), nil, nil)
	for rcpt, code := range map[string]int{
		"postmaster@example.com":                        550,
		"SRS0=FAKE=2V=otherdomain.com=test@example.com": 550,
		"SRS0=te87=T7=otherdomain.com=test@example.com": 550,
		"SRS0=XjO9@example.com":                         550,
	} {
		o := deliver(t, cl, "", []string{rcpt}, "x")
		wantReply(t, rcpt, o.rcpt[0], code)
		if o.changes() != "" {
			t.Errorf("%s: changes %q", rcpt, o.changes())
		}
	}
}

func TestReverseKeepsBounceAddressesApart(t *testing.T) {
	cfg := testConfig()
	cfg.maxReplyBytes = 100000
	cl := startMilter(t, cfg, nil, nil)
	o := deliver(t, cl, "", []string{srsRcpt, "user@hosted.example"}, "x")
	wantReply(t, "another recipient after a bounce address", o.rcpt[1], 452)
	if want := "del <" + srsRcpt + ">; add <test@otherdomain.com>"; o.changes() != want {
		t.Errorf("changes %q, want %q", o.changes(), want)
	}
	o = deliver(t, cl, "", []string{"user@hosted.example", srsRcpt}, "x")
	wantReply(t, "a bounce address after another recipient", o.rcpt[1], 452)
	if o.changes() != "" {
		t.Errorf("changes %q, want none", o.changes())
	}
}

func TestReplySizeLimit(t *testing.T) {
	cfg := testConfig()
	cfg.maxReplyBytes = 1000
	cl := startMilter(t, cfg, nil, nil)
	if o := deliver(t, cl, "", []string{srsRcpt}, strings.Repeat("a", 900)); o.end.Code != milter.ActAccept {
		t.Fatalf("under the limit: %+v", o.end)
	}
	o := deliver(t, cl, "", []string{srsRcpt}, strings.Repeat("a", 1000))
	wantReply(t, "over the limit", o.end, 552)
	if o.changes() != "" {
		t.Errorf("changes %q on a refused message", o.changes())
	}
	// The limit is the bounce addresses' alone.
	if o := deliver(t, cl, "a@b.example", []string{"user@hosted.example"}, strings.Repeat("a", 5000)); o.end.Code != milter.ActAccept {
		t.Fatalf("ordinary mail over the limit: %+v", o.end)
	}
}

func stores(t *testing.T) map[string]replyStore {
	t.Helper()
	sq, err := newSqliteReplies(t.Context(), filepath.Join(t.TempDir(), "replies.db"))
	if err != nil {
		t.Fatal(err)
	}
	rd := newRedisReplies(redisConfig{addr: miniredis.RunT(t).Addr(), prefix: "t:"})
	t.Cleanup(func() { _ = sq.Close(); _ = rd.Close() })
	return map[string]replyStore{storeSqlite: sq, storeRedis: rd}
}

func TestReplyCount(t *testing.T) {
	for name, store := range stores(t) {
		cl := startMilter(t, testConfig(), nil, store)
		for i := range 2 {
			if o := deliver(t, cl, "", []string{srsRcpt}, "x"); o.end.Code != milter.ActAccept || o.changes() == "" {
				t.Fatalf("%s: reply %d: %+v, changes %q", name, i+1, o.end, o.changes())
			}
		}
		o := deliver(t, cl, "", []string{srsRcpt}, "x")
		wantReply(t, name+": the reply past the limit", o.rcpt[0], 550)
		// The address in another case is the same address.
		o = deliver(t, cl, "", []string{strings.ToLower(srsRcpt)}, "x")
		wantReply(t, name+": the same address lowered", o.rcpt[0], 550)
		// Another address has a count of its own.
		if o := deliver(t, cl, "", []string{srsRcpt2}, "x"); o.end.Code != milter.ActAccept {
			t.Fatalf("%s: another address: %+v", name, o.end)
		}
		// A recipient check that sends no message takes no reply.
		for range 5 {
			sess, err := cl.Session()
			if err != nil {
				t.Fatal(err)
			}
			_, _ = sess.Mail("<>", nil)
			if act, _ := sess.Rcpt("<"+srsRcpt2+">", nil); act.Code != milter.ActContinue {
				t.Fatalf("%s: probe: %+v", name, act)
			}
			_ = sess.Close()
		}
		if o := deliver(t, cl, "", []string{srsRcpt2}, "x"); o.end.Code != milter.ActAccept {
			t.Fatalf("%s: second reply after probes: %+v", name, o.end)
		}
	}
}

// Messages that passed RCPT together on the last reply: the count at the end
// of the message lets one through.
func TestReplyCountAtEndOfMessage(t *testing.T) {
	for name, store := range stores(t) {
		cfg := testConfig()
		cfg.maxReplies = 1
		cl := startMilter(t, cfg, nil, store)
		open := func() *milter.ClientSession {
			sess, err := cl.Session()
			if err != nil {
				t.Fatal(err)
			}
			_, _ = sess.Mail("<>", nil)
			if act, _ := sess.Rcpt("<"+srsRcpt+">", nil); act.Code != milter.ActContinue {
				t.Fatalf("%s: rcpt: %+v", name, act)
			}
			_, _ = sess.HeaderEnd()
			return sess
		}
		a, b := open(), open()
		_, first, _ := a.BodyReadFrom(strings.NewReader("x"))
		_, second, _ := b.BodyReadFrom(strings.NewReader("x"))
		_, _ = a.Close(), b.Close()
		if first.Code != milter.ActAccept {
			t.Fatalf("%s: first: %+v", name, first)
		}
		wantReply(t, name+": second", second, 550)
	}
}

// Without a size limit a bounce address shares a message with anyone.
func TestReverseMixedWithoutSizeLimit(t *testing.T) {
	cl := startMilter(t, testConfig(), nil, nil)
	for _, rcpts := range [][]string{{srsRcpt, "user@hosted.example"}, {"user@hosted.example", srsRcpt}} {
		o := deliver(t, cl, "", rcpts, "x")
		for i, a := range o.rcpt {
			if a.Code != milter.ActContinue {
				t.Fatalf("%v, recipient %d: %+v", rcpts, i, a)
			}
		}
		if want := "del <" + srsRcpt + ">; add <test@otherdomain.com>"; o.end.Code != milter.ActAccept || o.changes() != want {
			t.Fatalf("%v: %+v, changes %q, want %q", rcpts, o.end, o.changes(), want)
		}
	}
}

// A message refused at its end takes no reply from any of its addresses.
func TestRefusedMessageGivesRepliesBack(t *testing.T) {
	for name, store := range stores(t) {
		cfg := testConfig()
		cfg.maxReplies = 1
		cl := startMilter(t, cfg, nil, store)
		// srsRcpt2 takes its one reply on another path, after the RCPT check
		// of the message below has passed.
		sess, err := cl.Session()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = sess.Mail("<>", nil)
		for _, r := range []string{srsRcpt, srsRcpt2} {
			if act, _ := sess.Rcpt("<"+r+">", nil); act.Code != milter.ActContinue {
				t.Fatalf("%s: rcpt %s: %+v", name, r, act)
			}
		}
		_, _ = sess.HeaderEnd()
		if o := deliver(t, cl, "", []string{srsRcpt2}, "x"); o.end.Code != milter.ActAccept {
			t.Fatalf("%s: the other message: %+v", name, o.end)
		}
		_, end, _ := sess.BodyReadFrom(strings.NewReader("x"))
		_ = sess.Close()
		wantReply(t, name+": the message over the limit", end, 550)
		if n, _ := store.Count(t.Context(), strings.ToLower(srsRcpt[:strings.IndexByte(srsRcpt, '@')])); n != 0 {
			t.Fatalf("%s: the first address kept %d replies of a refused message", name, n)
		}
		if o := deliver(t, cl, "", []string{srsRcpt}, "x"); o.end.Code != milter.ActAccept {
			t.Fatalf("%s: the first address after the refusal: %+v", name, o.end)
		}
	}
}

// The store failing on the second address gives the first one back.
type failSecond struct {
	replyStore
	adds int
}

func (f *failSecond) Add(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	if f.adds++; f.adds == 2 {
		return 0, errors.New("down")
	}
	return f.replyStore.Add(ctx, key, ttl)
}

func TestStoreFailureGivesRepliesBack(t *testing.T) {
	for name, store := range stores(t) {
		cl := startMilter(t, testConfig(), nil, &failSecond{replyStore: store})
		o := deliver(t, cl, "", []string{srsRcpt, srsRcpt2}, "x")
		wantReply(t, name+": store down on the second", o.end, 451)
		if n, _ := store.Count(t.Context(), strings.ToLower(srsRcpt[:strings.IndexByte(srsRcpt, '@')])); n != 0 {
			t.Fatalf("%s: the first address kept %d replies of a refused message", name, n)
		}
	}
}

type brokenStore struct{ replyStore }

func (brokenStore) Count(context.Context, string) (int64, error) { return 0, errors.New("down") }

func TestStoreDownTempfails(t *testing.T) {
	cl := startMilter(t, testConfig(), nil, brokenStore{})
	o := deliver(t, cl, "", []string{srsRcpt}, "x")
	wantReply(t, "store down", o.rcpt[0], 451)
}

func TestSqliteCountExpires(t *testing.T) {
	s, err := newSqliteReplies(t.Context(), filepath.Join(t.TempDir(), "replies.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }
	ctx := t.Context()
	for want := int64(1); want <= 3; want++ {
		if n, err := s.Add(ctx, "k", time.Hour); err != nil || n != want {
			t.Fatalf("add: %d, %v, want %d", n, err, want)
		}
	}
	// The time runs from the first reply, not the last.
	now = now.Add(59 * time.Minute)
	if n, _ := s.Add(ctx, "k", time.Hour); n != 4 {
		t.Fatalf("inside the hour: %d, want 4", n)
	}
	now = now.Add(2 * time.Minute)
	if n, _ := s.Count(ctx, "k"); n != 0 {
		t.Fatalf("count past the hour: %d, want 0", n)
	}
	if n, _ := s.Add(ctx, "k", time.Hour); n != 1 {
		t.Fatalf("add past the hour: %d, want 1", n)
	}
	now = now.Add(2 * time.Hour)
	if err := s.sweep(ctx); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM replies").Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("rows after the sweep: %d, %v", rows, err)
	}
}

func TestRedisCountExpires(t *testing.T) {
	mr := miniredis.RunT(t)
	r := newRedisReplies(redisConfig{addr: mr.Addr(), prefix: "p:"})
	defer func() { _ = r.Close() }()
	ctx := t.Context()
	_, _ = r.Add(ctx, "k", time.Hour)
	mr.FastForward(59 * time.Minute)
	if n, _ := r.Add(ctx, "k", time.Hour); n != 2 {
		t.Fatalf("inside the hour: %d, want 2", n)
	}
	if !mr.Exists("p:replies:k") {
		t.Fatal("the count is not at <prefix>replies:<key>")
	}
	mr.FastForward(2 * time.Minute)
	if n, _ := r.Count(ctx, "k"); n != 0 {
		t.Fatalf("past the hour from the first reply: %d, want 0", n)
	}
}

func TestDomainCacheIsBounded(t *testing.T) {
	calls := 0
	d := newLocalDomains(nil, func(_ context.Context, name string) (bool, error) {
		calls++
		return name == "local.example", nil
	}, 3, time.Minute, time.Minute)
	for _, name := range []string{"a.example", "b.example", "c.example", "d.example", "local.example", "LOCAL.example"} {
		got, err := d.has(t.Context(), name)
		if err != nil || got != strings.EqualFold(name, "local.example") {
			t.Fatalf("%s: %v, %v", name, got, err)
		}
	}
	if len(d.entries) > 3 || calls != 5 {
		t.Fatalf("%d entries and %d queries, want at most 3 and 5", len(d.entries), calls)
	}
}
