package release

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const restoreNote = "was restored to the original darwin assets (digests verified)"

// originalFiles reads the downloaded darwin originals at the top of the work
// directory, by name.
func originalFiles(t *testing.T, p *pub) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, name := range []string{p.s.darwin[0], p.s.darwin[1], p.s.checksum} {
		data, err := os.ReadFile(filepath.Join(p.s.params.WorkDir, name))
		if err != nil {
			t.Fatalf("read the original %s: %v", name, err)
		}
		out[name] = data
	}
	return out
}

// TestFinishRestoresTheOriginalsWhenThePublishDoesNotHappen covers every
// failure or refusal between the upload and the PATCH: the draft gets the
// downloaded originals back with --clobber and the digests are verified.
func TestFinishRestoresTheOriginalsWhenThePublishDoesNotHappen(t *testing.T) {
	zeros := "sha256:" + strings.Repeat("0", 64)
	tests := []struct {
		name  string
		setup func(p *pub)
		input string
	}{
		{"digest mismatch", func(p *pub) {
			p.tweak = func(read int, rel map[string]any) {
				if read == 1 {
					setAsset(rel, p.s.darwin[0], "digest", zeros)
				}
			}
		}, goodAnswers},
		{"release read fails", func(p *pub) { p.relReadFail = map[int]string{1: "error"} }, goodAnswers},
		{"tag moved after the upload", func(p *pub) { p.moveTagAtRead = 2 }, goodAnswers},
		{"tag moved while the operator typed", func(p *pub) { p.moveTagAtRead = 3 }, goodAnswers},
		{"second confirmation declined three times", func(p *pub) {}, testTag + "\n" + wrongTimes("no", 3)},
		{"second confirmation gets no answer", func(p *pub) {}, testTag + "\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newPub(t)
			tt.setup(p)
			_, err := p.finish(tt.input)
			if err == nil {
				t.Fatal("Finish() error = nil")
			}
			if !strings.Contains(err.Error(), restoreNote) {
				t.Fatalf("error %q lacks %q", err, restoreNote)
			}
			wantNoPatch(t, p)
			if len(p.uploads) != 2 {
				t.Fatalf("%d uploads ran, want the signed files and the restore", len(p.uploads))
			}
			work := p.s.params.WorkDir
			files := []string{filepath.Join(work, p.s.checksum), filepath.Join(work, p.s.darwin[0]), filepath.Join(work, p.s.darwin[1])}
			slices.Sort(files)
			restore := p.uploads[1]
			got := slices.Clone(restore[4 : len(restore)-3])
			slices.Sort(got)
			if !slices.Equal(got, files) {
				t.Fatalf("restore uploaded %q, want the downloaded originals %q", got, files)
			}
			if tail := restore[len(restore)-3:]; !slices.Equal(tail, []string{"--clobber", "--repo", "github.com/" + testRepo}) {
				t.Fatalf("restore command tail = %q", tail)
			}
			for name, data := range originalFiles(t, p) {
				if !bytes.Equal(p.s.files[name], data) {
					t.Errorf("draft asset %s differs from the original after the restore", name)
				}
			}
		})
	}
}

// TestFinishNamesTheManualRecoveryWhenTheRestoreFails shows the exact manual
// steps are printed when the automatic restore cannot put the originals back.
func TestFinishNamesTheManualRecoveryWhenTheRestoreFails(t *testing.T) {
	tests := []struct {
		name  string
		setup func(p *pub)
	}{
		{"gh upload fails after storing files", func(p *pub) { p.uploadErr, p.uploadApplied = exitErr(1), true }},
		{"the restore upload fails", func(p *pub) {
			p.moveTagAtRead = 2
			inner := p.s.intercept
			p.s.intercept = func(argv []string, stdin []byte) ([]byte, []byte, error, bool) {
				if isUpload(argv) && p.uploadCount() >= 2 {
					p.uploads = append(p.uploads, slices.Clone(argv))
					return nil, []byte("HTTP 502"), exitErr(1), true
				}
				return inner(argv, stdin)
			}
		}},
		{"the restored digests do not match", func(p *pub) {
			p.moveTagAtRead = 2
			p.tweak = func(read int, rel map[string]any) {
				if read >= 2 {
					setAsset(rel, p.s.darwin[0], "digest", "sha256:"+strings.Repeat("0", 64))
				}
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newPub(t)
			tt.setup(p)
			_, err := p.finish(goodAnswers)
			if err == nil {
				t.Fatal("Finish() error = nil")
			}
			for _, want := range []string{"automatic restore failed", "no attestation covers", "release 4242", testTag, "Failure and recovery", "tools/sign-release/README.md", "delete the draft in the GitHub UI", "re-run the release workflow run", "do not upload"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error %q lacks %q", err, want)
				}
			}
			// The recovery names no command and uploads nothing.
			at := strings.Index(err.Error(), "recover by hand without uploading anything")
			if at < 0 {
				t.Fatalf("error %q lacks the manual recovery text", err)
			}
			manual := err.Error()[at:]
			for _, banned := range []string{"GH_TOKEN", "auth token", "token=", "--clobber", "release upload", "shasum", "api --hostname", "exactly one draft"} {
				if strings.Contains(manual, banned) {
					t.Fatalf("error %q holds %q: the manual text must print no command", err, banned)
				}
			}
			if strings.Contains(err.Error(), restoreNote) {
				t.Fatalf("error %q claims a restore that failed", err)
			}
		})
	}
}

// TestFinishNeverRestoresAPublishedRelease shows a release that is not a draft
// when the restore reads it is left alone: no second upload runs.
func TestFinishNeverRestoresAPublishedRelease(t *testing.T) {
	tests := []struct {
		name  string
		setup func(p *pub)
	}{
		{"the PATCH fails but the release is public", func(p *pub) {
			inner := p.s.intercept
			p.s.intercept = func(argv []string, stdin []byte) ([]byte, []byte, error, bool) {
				if isPatch(argv) {
					p.published = true
					return nil, []byte("HTTP 502"), exitErr(1), true
				}
				return inner(argv, stdin)
			}
		}},
		{"someone published it while the operator typed", func(p *pub) {
			p.tweak = func(read int, rel map[string]any) {
				if read >= 2 {
					rel["draft"] = false
				}
			}
			p.moveTagAtRead = 3
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newPub(t)
			tt.setup(p)
			_, err := p.finish(goodAnswers)
			if err == nil {
				t.Fatal("Finish() error = nil")
			}
			if !strings.Contains(err.Error(), "nothing was restored") || strings.Contains(err.Error(), restoreNote) {
				t.Fatalf("error %q, want a note that nothing was restored", err)
			}
			if len(p.uploads) != 1 {
				t.Fatalf("%d uploads ran, want only the signed files: a published release must not be touched", len(p.uploads))
			}
		})
	}
}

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

// TestFinishPublicationDuringTheRestoreUploadTouchesNothingMore covers a draft
// that goes public while the restore upload runs, whether the upload then
// succeeds or exits non-zero after replacing some assets.
func TestFinishPublicationDuringTheRestoreUploadTouchesNothingMore(t *testing.T) {
	for _, failUpload := range []bool{false, true} {
		name := "the upload succeeds"
		if failUpload {
			name = "partial upload, then publication and a non-zero exit"
		}
		t.Run(name, func(t *testing.T) {
			p := newPub(t)
			p.moveTagAtRead = 2
			inner := p.s.intercept
			p.s.intercept = func(argv []string, stdin []byte) ([]byte, []byte, error, bool) {
				if isUpload(argv) && p.uploadCount() >= 2 {
					stdout, stderr, err, ok := inner(argv, stdin)
					p.published = true
					if failUpload {
						return stdout, []byte("HTTP 502"), exitErr(1), true
					}
					return stdout, stderr, err, ok
				}
				return inner(argv, stdin)
			}
			_, err := p.finish(goodAnswers)
			if err == nil || !strings.Contains(err.Error(), "became public while the restore ran") {
				t.Fatalf("Finish() error = %v, want the published-during-restore report", err)
			}
			if strings.Contains(err.Error(), restoreNote) || strings.Contains(err.Error(), "automatic restore failed") {
				t.Fatalf("error %q claims a restore or offers a manual one", err)
			}
			if len(p.uploads) != 2 {
				t.Fatalf("%d uploads ran, want the signed files and one restore attempt", len(p.uploads))
			}
			wantNoPatch(t, p)
		})
	}
}

// TestFinishReadsTheReleaseEvenWhenTheRestoreUploadUsedItsTime shows the read
// after the restore upload has its own deadline: an upload that runs out its
// time still gets the release read, and a read that then fails reports the
// release state as unknown and offers no manual upload.
func TestFinishReadsTheReleaseEvenWhenTheRestoreUploadUsedItsTime(t *testing.T) {
	setup := func(p *pub) {
		p.s.params.RestoreTimeout = 50 * time.Millisecond
		p.moveTagAtRead = 2
		inner := p.s.intercept
		p.s.intercept = func(argv []string, stdin []byte) ([]byte, []byte, error, bool) {
			if isUpload(argv) && p.uploadCount() >= 2 {
				p.uploads = append(p.uploads, slices.Clone(argv))
				ctx := p.s.ctxs[len(p.s.ctxs)-1]
				<-ctx.Done()
				return nil, nil, ctx.Err(), true
			}
			return inner(argv, stdin)
		}
	}
	t.Run("the read still runs and finds a draft", func(t *testing.T) {
		p := newPub(t)
		setup(p)
		_, err := p.finish(goodAnswers)
		if err == nil || !strings.Contains(err.Error(), "automatic restore failed") || strings.Contains(err.Error(), "state unknown") {
			t.Fatalf("Finish() error = %v, want a failed restore with a known draft state", err)
		}
	})
	t.Run("the read fails", func(t *testing.T) {
		p := newPub(t)
		setup(p)
		p.relReadFail = map[int]string{3: "error"}
		_, err := p.finish(goodAnswers)
		if err == nil || !strings.Contains(err.Error(), "release state unknown") {
			t.Fatalf("Finish() error = %v, want release state unknown", err)
		}
		if strings.Contains(err.Error(), "automatic restore failed") || strings.Contains(err.Error(), "recover by hand without uploading anything") {
			t.Fatalf("error %q offers manual recovery for an unknown state", err)
		}
	})
}

// TestFinishTreatsAnIncompleteReleaseReadAsUnknown shows a release read whose
// draft field is missing, null or not a boolean never reads as "published":
// after the restore upload it is an unknown state, with no claim that the
// release went public and no manual upload offered.
func TestFinishTreatsAnIncompleteReleaseReadAsUnknown(t *testing.T) {
	tests := []struct {
		name  string
		tweak func(rel map[string]any)
	}{
		{name: "draft missing", tweak: func(rel map[string]any) { delete(rel, "draft") }},
		{name: "draft null", tweak: func(rel map[string]any) { rel["draft"] = nil }},
		{name: "draft a string", tweak: func(rel map[string]any) { rel["draft"] = "false" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newPub(t)
			p.moveTagAtRead = 2
			p.tweak = func(n int, rel map[string]any) {
				if n == 3 {
					tt.tweak(rel)
				}
			}
			_, err := p.finish(goodAnswers)
			if err == nil || !strings.Contains(err.Error(), "release state unknown") {
				t.Fatalf("Finish() error = %v, want release state unknown", err)
			}
			for _, bad := range []string{"became public", "automatic restore failed", "no longer a draft"} {
				if strings.Contains(err.Error(), bad) {
					t.Fatalf("error %q claims %q for an incomplete read", err, bad)
				}
			}
		})
	}
}
