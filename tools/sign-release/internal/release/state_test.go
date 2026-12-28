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
	term := &fakeTerm{out: &out, stale: []string{"\n", testTag + "\n", "rm -rf x\n"}, typed: []string{testTag + "\n"}}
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
	term := &fakeTerm{out: &out, stale: []string{testTag + "\n"}}
	err := newPrompter(term, &out).confirm("tag? ", testTag)
	wantRefusal(t, err, StepConfirm, "")
}

func TestPromptFlushesAgainAfterAWrongAnswer(t *testing.T) {
	var out bytes.Buffer
	term := &fakeTerm{out: &out, typed: []string{"nope\n", testTag + "\n"}}
	if err := newPrompter(term, &out).confirm("tag? ", testTag); err != nil {
		t.Fatalf("confirm() error = %v", err)
	}
	if term.flushes != 2 {
		t.Fatalf("flushes = %d, want one before each question", term.flushes)
	}
}

func TestPromptRefusesWhenTheFlushFails(t *testing.T) {
	var out bytes.Buffer
	term := &fakeTerm{typed: []string{testTag + "\n"}, flushErr: errors.New("ioctl failed")}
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
		{"draft", func(p *pub) {}, []string{draftNote, "confirm that release 4242 is the only one", "keep all of them and stop", "delete release 4242, the pinned draft", "Re-run all jobs", "still re-runnable", "keep the draft and stop"}, []string{"is public", "state unknown"}},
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
	if n := len(p.readDeadlines); n == 0 || !p.readDeadlines[n-1] {
		t.Fatalf("read deadlines %v, want the recovery read to carry a deadline", p.readDeadlines)
	}
}

// TestFinishReadsThePinnedReleaseWhenTheListShowsItPublic shows that when the
// release list, right after the upload, names exactly the pinned release but
// not as a draft, the one recovery read runs and
// reports the state. Nothing more is uploaded.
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
	if !strings.Contains(msg, "release 4242 is public") || strings.Contains(msg, "not known which release") {
		t.Fatalf("error %q, want the public state from the read and no unknown-target claim", msg)
	}
	if p.relReads != 1 {
		t.Fatalf("%d release reads, want exactly the one recovery read", p.relReads)
	}
	if p.uploadCount() != 1 {
		t.Fatalf("%d uploads ran, want only the signed files", p.uploadCount())
	}
	wantNoPatch(t, p)
}

// TestFinishReadsTheStateOnEveryPathAfterTheUpload closes the class: every way
// Finish can end after the signed upload has started goes through the one
// state read, a release-ID conflict included, and none uploads again.
// The paths are, in order: the upload command failing; the release list after
// the upload unreadable, empty, not a list, with too many pages; a valid list
// that is empty, names only other tags or repeats the pinned entry; the list
// naming another ID for the tag; the list showing the pinned release public;
// the digests not matching; the tag moved; the second prompt declined, hitting
// end of input, and the caller's context cancelled; the PATCH failing; the read
// after the PATCH failing and still showing a draft. Reads: 1 after the upload,
// 2 just before the PATCH, then the recovery read.
func TestFinishReadsTheStateOnEveryPathAfterTheUpload(t *testing.T) {
	const draftState = draftNote
	zeroDigest := func(p *pub) func(int, map[string]any) {
		return func(n int, rel map[string]any) {
			if n == 1 {
				setAsset(rel, p.s.darwin[0], "digest", "sha256:"+strings.Repeat("0", 64))
			}
		}
	}
	tests := []struct {
		name      string
		input     string
		setup     func(p *pub, cancel context.CancelFunc)
		wantReads int    // release reads in all, the recovery read included
		wantState string // what the report says
		patches   int
	}{
		{"the upload command fails", goodAnswers, func(p *pub, _ context.CancelFunc) { p.uploadErr = exitErr(1) }, 1, draftState, 0},
		{"the list after the upload fails", goodAnswers, func(p *pub, _ context.CancelFunc) { p.listOut = map[int]string{3: "ERR"} }, 1, draftState, 0},
		{"the list is empty", goodAnswers, func(p *pub, _ context.CancelFunc) { p.listOut = map[int]string{3: ""} }, 1, draftState, 0},
		{"the list is not a list", goodAnswers, func(p *pub, _ context.CancelFunc) { p.listOut = map[int]string{3: `{"id":1}`} }, 1, draftState, 0},
		{"the list has too many pages", goodAnswers, func(p *pub, _ context.CancelFunc) {
			p.listOut = map[int]string{3: strings.Repeat("[]", maxPages+1)}
		}, 1, draftState, 0},
		{"the list is valid and empty", goodAnswers, func(p *pub, _ context.CancelFunc) { p.listOut = map[int]string{3: "[]"} }, 1, draftState, 0},
		{"the list names only other tags", goodAnswers, func(p *pub, _ context.CancelFunc) {
			p.onList = func(n int) {
				if n == 3 {
					p.s.rel.TagName = "other"
				}
			}
		}, 1, draftState, 0},
		{"the list repeats the pinned entry", goodAnswers, func(p *pub, _ context.CancelFunc) {
			p.onList = func(n int) {
				if n == 3 {
					p.s.others = append(p.s.others, releaseJSON{ID: testRelID, TagName: testTag, Draft: true})
				}
			}
		}, 1, draftState, 0},
		{"the list names another ID for the tag", goodAnswers, func(p *pub, _ context.CancelFunc) {
			p.onList = func(n int) {
				if n == 3 {
					p.s.rel.ID = 999
				}
			}
		}, 1, "not known which release took the files", 0},
		{"the list shows the pinned release public", goodAnswers, func(p *pub, _ context.CancelFunc) {
			p.onList = func(n int) {
				if n == 3 {
					p.s.rel.Draft = false
					p.published = true
				}
			}
		}, 1, "release 4242 is public", 0},
		{"the digests do not match", goodAnswers, func(p *pub, _ context.CancelFunc) { p.tweak = zeroDigest(p) }, 2, draftState, 0},
		{"the tag moved", goodAnswers, func(p *pub, _ context.CancelFunc) { p.moveTagAtRead = 2 }, 2, draftState, 0},
		{"the second prompt is declined", testTag + "\n" + wrongTimes("nope", 3), func(p *pub, _ context.CancelFunc) {}, 2, draftState, 0},
		{"the second prompt hits end of input", testTag + "\n", func(p *pub, _ context.CancelFunc) {}, 2, draftState, 0},
		{"the caller's context is cancelled", goodAnswers, func(p *pub, cancel context.CancelFunc) { failPatch(p, cancel) }, 3, draftState, 1},
		{"the PATCH fails", goodAnswers, func(p *pub, _ context.CancelFunc) { failPatch(p, nil) }, 3, draftState, 1},
		{"the read after the PATCH fails", goodAnswers, func(p *pub, _ context.CancelFunc) { p.relReadFail = map[int]string{3: "error"} }, 3, "probably published", 1},
		{"the read after the PATCH shows a draft", goodAnswers, func(p *pub, _ context.CancelFunc) {
			p.tweak = func(n int, rel map[string]any) {
				if n == 3 {
					rel["draft"] = true
				}
			}
		}, 4, "release 4242 is public", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newPub(t)
			res, err := p.s.run()
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			tt.setup(p, cancel)
			c, _ := p.console(tt.input)
			_, err = Finish(ctx, p.s, p.s.params, res, c)
			if err == nil {
				t.Fatal("Finish() error = nil")
			}
			if !strings.Contains(err.Error(), tt.wantState) {
				t.Fatalf("error %q lacks %q", err, tt.wantState)
			}
			if p.relReads != tt.wantReads {
				t.Fatalf("%d release reads, want %d", p.relReads, tt.wantReads)
			}
			if p.uploadCount() != 1 {
				t.Fatalf("%d uploads ran, want only the signed files", p.uploadCount())
			}
			if p.patchCount() != tt.patches {
				t.Fatalf("%d PATCH commands, want %d", p.patchCount(), tt.patches)
			}
		})
	}
}
