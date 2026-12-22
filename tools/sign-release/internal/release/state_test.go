package release

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

// TestPromptIgnoresStaleInputAndTakesTheTypedTag shows pending input is
// discarded before the question is printed, so a key pressed over a Keychain
// dialog or a command typed into the pane is never an answer.
func TestPromptIgnoresStaleInputAndTakesTheTypedTag(t *testing.T) {
	var out bytes.Buffer
	term := &fakeTerm{out: &out, stale: []string{"", testTag, "rm -rf x"}, typed: []string{testTag}}
	if err := newPrompter(term, &out).confirm("tag? ", testTag); err != nil {
		t.Fatalf("confirm() error = %v", err)
	}
	if term.flushes != 1 || len(term.stale) != 0 {
		t.Fatalf("flushes = %d, stale left = %q, want one flush that dropped it all", term.flushes, term.stale)
	}
	if len(term.outAtFlush) != 1 || term.outAtFlush[0] != 0 {
		t.Fatalf("the question was printed before the flush (output length at flush %v)", term.outAtFlush)
	}
}

func TestPromptStaleTagAloneIsNotAnAnswer(t *testing.T) {
	var out bytes.Buffer
	term := &fakeTerm{out: &out, stale: []string{testTag}}
	err := newPrompter(term, &out).confirm("tag? ", testTag)
	wantRefusal(t, err, StepConfirm, "")
}

func TestPromptFlushesAgainAfterAWrongAnswer(t *testing.T) {
	var out bytes.Buffer
	term := &fakeTerm{out: &out, typed: []string{"nope", testTag}}
	if err := newPrompter(term, &out).confirm("tag? ", testTag); err != nil {
		t.Fatalf("confirm() error = %v", err)
	}
	if term.flushes != 2 {
		t.Fatalf("flushes = %d, want one before each question", term.flushes)
	}
}

func TestPromptRefusesWhenTheFlushFails(t *testing.T) {
	var out bytes.Buffer
	term := &fakeTerm{typed: []string{testTag}, flushErr: errors.New("ioctl failed")}
	err := newPrompter(term, &out).confirm("tag? ", testTag)
	if err == nil || !strings.Contains(err.Error(), "discard the pending terminal input") {
		t.Fatalf("confirm() error = %v, want a refusal to read input it could not clear", err)
	}
	if out.Len() != 0 {
		t.Fatalf("the question was printed despite the failed flush: %q", out.String())
	}
}

// failPatch makes the publish PATCH fail without publishing anything, so the
// run ends in the state read after a failed publish.
func failPatch(p *pub, ctx context.CancelFunc) {
	p.s.intercept = func(argv []string, stdin []byte) ([]byte, []byte, error, bool) {
		if isPatch(argv) {
			if ctx != nil {
				ctx()
			}
			return nil, []byte("HTTP 502"), exitErr(1), true
		}
		return p.intercept(argv, stdin)
	}
}

// TestFinishReportsTheReleaseStateAfterAFailedPublish shows the one read of
// the pinned release after the upload: a draft gets the by-hand recovery with
// no command, a public or unreadable release only the order to inspect it, and
// a draft field that is missing, null or not a boolean is "unknown", never
// "public". Nothing is uploaded again in any case.
func TestFinishReportsTheReleaseStateAfterAFailedPublish(t *testing.T) {
	// Reads: 1 after the upload, 2 just before the PATCH, 3 the state read.
	tests := []struct {
		name    string
		setup   func(p *pub)
		want    []string
		notWant []string
	}{
		{"draft", func(p *pub) {}, []string{draftNote, "delete the draft in the GitHub UI", "Re-run all jobs", "still re-runnable", "keep the draft and stop"}, []string{"is public", "state unknown"}},
		{"public", func(p *pub) {
			p.tweak = func(n int, rel map[string]any) {
				if n == 3 {
					rel["draft"] = false
				}
			}
		}, []string{"release 4242 is public", "upload nothing"}, []string{draftNote, "Re-run all jobs", "state unknown"}},
		{"read fails", func(p *pub) { p.relReadFail = map[int]string{3: "error"} }, []string{"release state unknown", "upload nothing"}, []string{draftNote, "is public", "Re-run all jobs"}},
		{"draft missing", func(p *pub) {
			p.tweak = func(n int, rel map[string]any) {
				if n == 3 {
					delete(rel, "draft")
				}
			}
		}, []string{"release state unknown"}, []string{draftNote, "is public"}},
		{"draft null", func(p *pub) {
			p.tweak = func(n int, rel map[string]any) {
				if n == 3 {
					rel["draft"] = nil
				}
			}
		}, []string{"release state unknown"}, []string{draftNote, "is public"}},
		{"draft a string", func(p *pub) {
			p.tweak = func(n int, rel map[string]any) {
				if n == 3 {
					rel["draft"] = "false"
				}
			}
		}, []string{"release state unknown"}, []string{draftNote, "is public"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newPub(t)
			tt.setup(p)
			failPatch(p, nil)
			_, err := p.finish(goodAnswers)
			if err == nil {
				t.Fatal("Finish() error = nil")
			}
			msg := err.Error()
			for _, want := range tt.want {
				if !strings.Contains(msg, want) {
					t.Fatalf("error %q lacks %q", msg, want)
				}
			}
			for _, bad := range append(tt.notWant, "GH_TOKEN", "auth token", "--clobber", "release upload", "was restored") {
				if strings.Contains(msg, bad) {
					t.Fatalf("error %q holds %q", msg, bad)
				}
			}
			if p.uploadCount() != 1 {
				t.Fatalf("%d uploads ran, want only the signed files", p.uploadCount())
			}
		})
	}
}

// TestFinishReadsTheStateAfterTheCallerIsCancelled shows the state read does
// not run on the caller's context: the PATCH fails and the caller's context is
// cancelled at that moment, as by Ctrl-C, and the read still happens because
// the fake refuses a read on a cancelled context.
func TestFinishReadsTheStateAfterTheCallerIsCancelled(t *testing.T) {
	p := newPub(t)
	res, err := p.s.run()
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	failPatch(p, cancel)
	c, _ := p.console(goodAnswers)
	_, err = Finish(ctx, p.s, p.s.params, res, c)
	if err == nil || !strings.Contains(err.Error(), draftNote) {
		t.Fatalf("Finish() error = %v, want the draft recovery from a read that outlived the cancelled context", err)
	}
}

// TestFinishReadsThePinnedReleaseWhenTheListShowsItPublic shows that when the
// release list, right after the upload, names exactly the pinned release but
// not as a draft, the target is proven, so the one recovery read runs and
// reports the state instead of calling the target unproven. Nothing more is
// uploaded.
func TestFinishReadsThePinnedReleaseWhenTheListShowsItPublic(t *testing.T) {
	p := newPub(t)
	p.onList = func(n int) {
		if n == 3 {
			p.s.rel.Draft = false
			p.published = true
		}
	}
	_, err := p.finish(goodAnswers)
	if err == nil {
		t.Fatal("Finish() error = nil")
	}
	msg := err.Error()
	if !strings.Contains(msg, "release 4242 is public") || strings.Contains(msg, "not proven") {
		t.Fatalf("error %q, want the public state from the read and no unproven-target claim", msg)
	}
	if p.relReads != 1 {
		t.Fatalf("%d release reads, want exactly the one recovery read", p.relReads)
	}
	if p.uploadCount() != 1 {
		t.Fatalf("%d uploads ran, want only the signed files", p.uploadCount())
	}
	wantNoPatch(t, p)
}
