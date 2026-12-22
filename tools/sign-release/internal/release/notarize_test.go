package release

import (
	"archive/zip"
	"bytes"
	"context"
	"debug/macho"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abigotado/agent-clis/tools/sign-release/internal/config"
	"github.com/abigotado/agent-clis/tools/sign-release/internal/runner"
)

// The operator commands a notarize refusal names, as the operator types them.
const (
	wantLogCommand  = "`xcrun notarytool log " + testSubmissionID + " --keychain-profile " + testNotaryProfile + "`"
	wantHistoryHint = "`xcrun notarytool history --keychain-profile " + testNotaryProfile + "`"
)

// wantPlainError requires an error that is not a Refusal, wraps target and
// mentions every substring.
func wantPlainError(t *testing.T, err, target error, substrs ...string) {
	t.Helper()
	var ref *Refusal
	if err == nil || errors.As(err, &ref) {
		t.Fatalf("error = %v, want a plain error, not a refusal", err)
	}
	if !errors.Is(err, target) {
		t.Fatalf("error = %v, want it to wrap %v", err, target)
	}
	for _, s := range substrs {
		if !strings.Contains(err.Error(), s) {
			t.Fatalf("error = %v, want it to mention %q", err, s)
		}
	}
}

// wantReasonHas requires a refusal whose reason holds every substring and none
// of the absent ones.
func wantReasonHas(t *testing.T, err error, substrs, absent []string) {
	t.Helper()
	var ref *Refusal
	if !errors.As(err, &ref) {
		t.Fatalf("error = %v, want a *Refusal", err)
	}
	for _, s := range substrs {
		if !strings.Contains(ref.Reason, s) {
			t.Fatalf("refusal %q does not mention %q", ref.Reason, s)
		}
	}
	for _, s := range absent {
		if strings.Contains(ref.Reason, s) {
			t.Fatalf("refusal %q mentions %q", ref.Reason, s)
		}
	}
}

// TestRunRefusesABrokenNotaryProfileBeforeAnyDownload shows the history
// preflight stops the run right after the gh login check: nothing is listed,
// downloaded or verified when the keychain profile does not work.
func TestRunRefusesABrokenNotaryProfileBeforeAnyDownload(t *testing.T) {
	tests := []struct {
		name  string
		out   string
		err   error
		check func(*testing.T, error)
	}{
		{name: "history exits non-zero", out: "", err: &runner.ExitError{Program: XcrunPath, Code: 69}, check: func(t *testing.T, err error) {
			wantRefusal(t, err, StepPreflight, "xcrun notarytool history --keychain-profile "+testNotaryProfile)
			wantReasonHas(t, err, []string{"store-credentials " + testNotaryProfile, "No Keychain password item"}, nil)
		}},
		{name: "history exits non-zero with a valid answer", out: `{"history":[]}`, err: &runner.ExitError{Program: XcrunPath, Code: 1}, check: func(t *testing.T, err error) {
			wantRefusal(t, err, StepPreflight, "failed")
		}},
		{name: "answer is not JSON", out: "Error: HTTP status code: 401. Unable to authenticate.", check: func(t *testing.T, err error) {
			wantRefusal(t, err, StepPreflight, "did not print a JSON object")
		}},
		{name: "answer is empty", out: "", check: func(t *testing.T, err error) {
			wantRefusal(t, err, StepPreflight, "did not print a JSON object")
		}},
		{name: "answer is an array", out: `[]`, check: func(t *testing.T, err error) {
			wantRefusal(t, err, StepPreflight, "did not print a JSON object")
		}},
		{name: "object without history", out: `{"message":"ok"}`, check: func(t *testing.T, err error) {
			wantRefusal(t, err, StepPreflight, "printed no history array")
		}},
		{name: "history is null", out: `{"history":null}`, check: func(t *testing.T, err error) {
			wantRefusal(t, err, StepPreflight, "printed no history array")
		}},
		{name: "history is an object", out: `{"history":{}}`, check: func(t *testing.T, err error) {
			wantRefusal(t, err, StepPreflight, "did not print a JSON object")
		}},
		{name: "history cannot start", out: "", err: errFake, check: func(t *testing.T, err error) {
			wantPlainError(t, err, errFake, "notarytool history")
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newScenario(t)
			s.historyOut, s.historyErr = tc.out, tc.err
			_, err := s.run()
			tc.check(t, err)
			want := [][]string{{testGH, "auth", "status", "--hostname", "github.com"}, notaryHistoryCommand()}
			if !slices.EqualFunc(s.calls, want, slices.Equal[[]string]) {
				t.Fatalf("commands = %q, want only the gh login check and the history preflight", s.calls)
			}
		})
	}
}

// TestRunAcceptsAProfileWithPastSubmissions shows a non-empty history passes
// the preflight: only its shape is read, not its entries.
func TestRunAcceptsAProfileWithPastSubmissions(t *testing.T) {
	s := newScenario(t)
	s.historyOut = `{"history":[{"id":"` + testSubmissionID + `","name":"x.zip","status":"Invalid","createdDate":"2026-01-01T00:00:00.000Z"}]}`
	if _, err := s.run(); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if want := runCommands(s); !slices.EqualFunc(s.calls, want, slices.Equal[[]string]) {
		t.Fatalf("commands:\n got %q\nwant %q", s.calls, want)
	}
}

// TestPreflightRefusesABadNotaryWaitOrProfile shows a notary wait that is not
// a positive whole number of minutes, and a CLI not ready to notarize, stop
// the run before the first command.
func TestPreflightRefusesABadNotaryWaitOrProfile(t *testing.T) {
	setProfile := func(name string) func(*scenario) {
		return func(s *scenario) {
			cli := s.params.Config.CLIs[testCLI]
			cli.NotaryProfile = name
			s.params.Config.CLIs[testCLI] = cli
		}
	}
	wantWait := func(t *testing.T, err error) {
		wantRefusal(t, err, StepPreflight, "not a positive whole number of minutes")
	}
	tests := []struct {
		name   string
		mutate func(*scenario)
		check  func(*testing.T, error)
	}{
		{"negative wait", func(s *scenario) { s.params.NotaryWait = -time.Minute }, wantWait},
		{"wait under a minute", func(s *scenario) { s.params.NotaryWait = 30 * time.Second }, wantWait},
		{"wait of a nanosecond", func(s *scenario) { s.params.NotaryWait = time.Nanosecond }, wantWait},
		{"wait of a minute and a half", func(s *scenario) { s.params.NotaryWait = 90 * time.Second }, wantWait},
		{"wait one nanosecond over whole minutes", func(s *scenario) { s.params.NotaryWait = 30*time.Minute + time.Nanosecond }, wantWait},
		{"empty notary profile", setProfile(""), func(t *testing.T, err error) {
			var nr *config.NotReadyError
			if !errors.As(err, &nr) {
				t.Fatalf("error = %v, want *config.NotReadyError", err)
			}
		}},
		{"notary profile read as a flag", setProfile("--key"), wantFieldError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newScenario(t)
			tc.mutate(s)
			_, err := s.run()
			if err == nil {
				t.Fatal("Run() error = nil, want a refusal")
			}
			tc.check(t, err)
			if len(s.calls) != 0 {
				t.Fatalf("runner got %d commands before preflight passed: %q", len(s.calls), s.calls)
			}
		})
	}
}

// TestNotaryWaitSetsTheSubmitTimeout pins the --timeout spelling, the default
// when NotaryWait is zero, and a backstop that outlasts notarytool's own
// timeout by at most the grace.
func TestNotaryWaitSetsTheSubmitTimeout(t *testing.T) {
	tests := []struct {
		name    string
		wait    time.Duration
		timeout string
		limit   time.Duration
	}{
		{"zero selects 30 minutes", 0, "30m", 30 * time.Minute},
		{"45 minutes", 45 * time.Minute, "45m", 45 * time.Minute},
		{"two hours in minutes", 2 * time.Hour, "120m", 2 * time.Hour},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := newPub(t)
			p.s.params.NotaryWait = tc.wait
			if _, err := p.finish(goodAnswers); err != nil {
				t.Fatalf("Finish() error = %v", err)
			}
			at := slices.IndexFunc(p.s.calls, func(c []string) bool { return isNotary(c, "submit") })
			if at < 0 {
				t.Fatal("no notarytool submit ran")
			}
			if want := notarySubmitCommand(p.s.params.WorkDir, tc.timeout); !slices.Equal(p.s.calls[at], want) {
				t.Fatalf("submit = %q, want %q", p.s.calls[at], want)
			}
			// The bounds hold unless five minutes pass between the call and
			// this check, so they are hang guards, not timing assertions.
			deadline, ok := p.s.ctxs[at].Deadline()
			now := time.Now()
			if !ok || !deadline.After(now.Add(tc.limit)) || deadline.After(now.Add(tc.limit+notaryGrace)) {
				t.Fatalf("submit deadline = %v (set %v), want after notarytool's own %v and within the grace", deadline, ok, tc.limit)
			}
		})
	}
}

// TestFinishNotarizesTheSignedBytesBeforeTheUpload is the removal test: one
// submit and one log run after both binaries are signed and before the first
// upload, the submitted zip holds exactly the signed bytes, and notarytool only
// ever gets the keychain profile as its credential.
func TestFinishNotarizesTheSignedBytesBeforeTheUpload(t *testing.T) {
	p := newPub(t)
	got, err := p.finish(goodAnswers)
	if err != nil {
		t.Fatalf("Finish() error = %v", err)
	}
	if got.NotarySubmission != testSubmissionID {
		t.Fatalf("NotarySubmission = %q, want %q", got.NotarySubmission, testSubmissionID)
	}
	calls := p.s.calls
	firstUpload := slices.IndexFunc(calls, isUpload)
	lastCodesign := -1
	for i, c := range calls {
		if c[0] == CodesignPath {
			lastCodesign = i
		}
	}
	if firstUpload < 0 || lastCodesign < 0 {
		t.Fatalf("no upload (%d) or no codesign (%d) ran", firstUpload, lastCodesign)
	}
	for _, sub := range []string{"submit", "log"} {
		before := 0
		for i, c := range calls[:firstUpload] {
			if isNotary(c, sub) {
				before++
				if i < lastCodesign {
					t.Fatalf("notarytool %s is command %d, before the last codesign command %d", sub, i, lastCodesign)
				}
			}
		}
		if before != 1 || p.notaryCount(sub) != 1 {
			t.Fatalf("notarytool %s ran %d times before the first upload and %d in all, want exactly once", sub, before, p.notaryCount(sub))
		}
	}
	submitAt := slices.IndexFunc(calls, func(c []string) bool { return isNotary(c, "submit") })
	logAt := slices.IndexFunc(calls, func(c []string) bool { return isNotary(c, "log") })
	if logAt < submitAt {
		t.Fatalf("notarytool log (%d) ran before submit (%d)", logAt, submitAt)
	}
	work := p.s.params.WorkDir
	if !slices.Equal(calls[submitAt], notarySubmitCommand(work, "30m")) {
		t.Fatalf("submit = %q", calls[submitAt])
	}
	if !slices.Equal(calls[logAt], notaryLogCommandArgv()) {
		t.Fatalf("log = %q", calls[logAt])
	}
	if !slices.Equal(calls[1], notaryHistoryCommand()) {
		t.Fatalf("command 1 = %q, want the history preflight", calls[1])
	}

	// notarytool reads credentials only from its keychain profile.
	forbidden := []string{"--key", "--key-id", "--issuer", "--apple-id", "--password", "--team-id", "--keychain"}
	for _, c := range calls {
		if c[0] != XcrunPath {
			continue
		}
		for _, arg := range c {
			for _, f := range forbidden {
				if arg == f || strings.HasPrefix(arg, f+"=") {
					t.Fatalf("notarytool command %q passes the credential flag %s", c, f)
				}
			}
		}
		if i := slices.Index(c, "--keychain-profile"); i < 0 || i+1 >= len(c) || c[i+1] != testNotaryProfile {
			t.Fatalf("notarytool command %q does not name the keychain profile %s", c, testNotaryProfile)
		}
	}

	onDisk, err := os.ReadFile(filepath.Join(work, "notarize", testNotaryZip))
	if err != nil {
		t.Fatalf("read the notarized zip: %v", err)
	}
	if !bytes.Equal(onDisk, p.submitted) {
		t.Fatal("the zip left in the work directory is not the one notarytool read")
	}
	wantNotaryZip(t, p.submitted, [2][]byte{resign(thinBinary(macho.CpuAmd64)), resign(thinBinary(macho.CpuArm64))})

	// The uploaded archives carry the bytes Apple notarized.
	zr, err := zip.NewReader(bytes.NewReader(p.submitted), int64(len(p.submitted)))
	if err != nil {
		t.Fatalf("zip: %v", err)
	}
	for i := range p.s.darwin {
		files, err := extractArchive(p.s.files[p.s.darwin[i]], []string{"LICENSE", "README.md", testCLI}, DefaultLimits())
		if err != nil {
			t.Fatalf("extract uploaded %s: %v", p.s.darwin[i], err)
		}
		if !bytes.Equal(files[testCLI], zipMember(t, zr.File[i])) {
			t.Fatalf("%s carries a binary other than the notarized one", p.s.darwin[i])
		}
	}
}

func zipMember(t *testing.T, f *zip.File) []byte {
	t.Helper()
	rc, err := f.Open()
	if err != nil {
		t.Fatalf("open zip member %s: %v", f.Name, err)
	}
	defer func() {
		if err := rc.Close(); err != nil {
			t.Errorf("close zip member %s: %v", f.Name, err)
		}
	}()
	data, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read zip member %s: %v", f.Name, err)
	}
	return data
}

// wantNotaryZip requires exactly the two signed binaries, amd64 then arm64,
// stored uncompressed with mode 0755 and the commit time.
func wantNotaryZip(t *testing.T, data []byte, signed [2][]byte) {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("the submitted file is not a zip: %v", err)
	}
	names := []string{"darwin_amd64/" + testCLI, "darwin_arm64/" + testCLI}
	if len(zr.File) != len(names) {
		t.Fatalf("zip has %d members, want %d", len(zr.File), len(names))
	}
	mtime := time.Date(2026, 11, 20, 10, 11, 12, 0, time.UTC)
	for i, f := range zr.File {
		if f.Name != names[i] {
			t.Fatalf("member %d = %q, want %q", i, f.Name, names[i])
		}
		if f.Method != zip.Store {
			t.Fatalf("member %s method = %d, want Store", f.Name, f.Method)
		}
		if f.Mode() != 0o755 {
			t.Fatalf("member %s mode = %v, want a regular file 0755", f.Name, f.Mode())
		}
		if !f.Modified.Equal(mtime) {
			t.Fatalf("member %s modified = %v, want the commit time %v", f.Name, f.Modified, mtime)
		}
		if !bytes.Equal(zipMember(t, f), signed[i]) {
			t.Fatalf("member %s is not the signed binary", f.Name)
		}
	}
}

// TestFinishRefusesAFailedSubmission covers every way notarytool submit can
// end without an Accepted verdict. The submission is never retried, the log
// is never read, and nothing is uploaded or published.
func TestFinishRefusesAFailedSubmission(t *testing.T) {
	answer := func(id, status string) string {
		return `{"id":"` + id + `","status":"` + status + `","message":"Processing complete"}`
	}
	tests := []struct {
		name   string
		out    string
		err    error
		plain  bool
		has    []string
		absent []string
	}{
		{name: "status Invalid", out: answer(testSubmissionID, "Invalid"),
			has: []string{"submission " + testSubmissionID, `"Invalid"`, wantLogCommand}},
		{name: "status Rejected", out: answer(testSubmissionID, "Rejected"),
			has: []string{"submission " + testSubmissionID, `"Rejected"`, wantLogCommand}},
		{name: "still In Progress when notarytool's own timeout ends", out: answer(testSubmissionID, "In Progress"),
			has: []string{"submission " + testSubmissionID, `"In Progress"`, wantLogCommand}},
		{name: "status in lowercase", out: answer(testSubmissionID, "accepted"),
			has: []string{`"accepted"`, wantLogCommand}},
		{name: "no status", out: `{"id":"` + testSubmissionID + `"}`,
			has: []string{"submission " + testSubmissionID, wantLogCommand}},
		{name: "non-zero exit with a parseable answer", out: answer(testSubmissionID, "Invalid"), err: exitErr(1),
			has: []string{"submit failed", "submission " + testSubmissionID, `"Invalid"`, wantLogCommand}},
		{name: "non-zero exit with no answer", out: " ", err: exitErr(1),
			has: []string{"submit failed", wantHistoryHint}, absent: []string{"notarytool log"}},
		{name: "non-zero exit with an id that is no UUID", out: answer("not-a-uuid", "Invalid"), err: exitErr(1),
			has: []string{"submit failed", wantHistoryHint}, absent: []string{"notarytool log"}},
		{name: "answer is not JSON", out: "Conducting pre-submission checks...",
			has: []string{"did not print a JSON object", wantHistoryHint}, absent: []string{"notarytool log"}},
		{name: "answer is an array", out: "[]",
			has: []string{"did not print a JSON object", wantHistoryHint}},
		{name: "id is no UUID", out: answer("12345", "Accepted"),
			has: []string{"not a UUID", wantHistoryHint}, absent: []string{"notarytool log"}},
		{name: "id is empty", out: answer("", "Accepted"),
			has: []string{"not a UUID", wantHistoryHint}},
		{name: "id with a trailing newline", out: `{"id":"` + testSubmissionID + `\n","status":"Accepted"}`,
			has: []string{"not a UUID", wantHistoryHint}},
		{name: "notarytool cannot start", out: " ", err: errFake, plain: true,
			has: []string{"notarytool submit", wantHistoryHint}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := newPub(t)
			p.submitOut, p.submitErr = tc.out, tc.err
			_, err := p.finish(goodAnswers)
			if tc.plain {
				wantPlainError(t, err, errFake, tc.has...)
			} else {
				wantRefusal(t, err, StepNotarize, "")
				wantReasonHas(t, err, tc.has, tc.absent)
			}
			if n := p.notaryCount("submit"); n != 1 {
				t.Fatalf("%d notarytool submit commands, want exactly one, never retried", n)
			}
			if n := p.notaryCount("log"); n != 0 {
				t.Fatalf("%d notarytool log commands after a failed submission, want none", n)
			}
			wantNothingPublished(t, p)
		})
	}
}

// runFunc is a runner made of one function.
type runFunc func(ctx context.Context, argv []string, stdin []byte) ([]byte, []byte, error)

func (f runFunc) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, []byte, error) {
	return f(ctx, argv, stdin)
}

// TestSubmitBackstop fires the backstop and the parent's cancellation at the
// runner and pins the order the outcome is judged in: a cancelled parent is a
// cancellation, else a fired backstop is a timeout, whatever notarytool
// returned after it.
func TestSubmitBackstop(t *testing.T) {
	accepted := []byte(`{"id":"` + testSubmissionID + `","status":"Accepted"}`)
	invalid := []byte(`{"id":"` + testSubmissionID + `","status":"Invalid"}`)
	// waitStop blocks until the context is done, the way a stopped notarytool
	// returns; the minute is only a hang guard.
	waitStop := func(t *testing.T, ctx context.Context) {
		select {
		case <-ctx.Done():
		case <-time.After(time.Minute):
			t.Error("notarytool was never stopped")
		}
	}
	wantTimeout := func(t *testing.T, err error) {
		wantRefusal(t, err, StepNotarize, "notarytool submit timed out after 1ms")
		wantReasonHas(t, err, []string{wantHistoryHint}, []string{"cancelled", "submit failed", "ended with the status"})
	}
	wantCancelled := func(t *testing.T, err error) {
		wantPlainError(t, err, context.Canceled, "notarytool submit cancelled", wantHistoryHint)
	}
	tests := []struct {
		name     string
		backstop time.Duration
		run      func(t *testing.T, ctx context.Context, cancelParent func()) ([]byte, []byte, error)
		check    func(*testing.T, error)
	}{
		{"backstop stops a hanging notarytool", time.Millisecond,
			func(t *testing.T, ctx context.Context, _ func()) ([]byte, []byte, error) {
				waitStop(t, ctx)
				return nil, nil, errors.New("signal: killed")
			}, wantTimeout},
		{"exit error after the backstop fired is a timeout", time.Millisecond,
			func(t *testing.T, ctx context.Context, _ func()) ([]byte, []byte, error) {
				waitStop(t, ctx)
				return invalid, []byte("killed"), &runner.ExitError{Program: XcrunPath, Code: 1}
			}, wantTimeout},
		{"accepted answer after the backstop fired is a timeout", time.Millisecond,
			func(t *testing.T, ctx context.Context, _ func()) ([]byte, []byte, error) {
				waitStop(t, ctx)
				return accepted, nil, nil
			}, wantTimeout},
		{"parent cancelled", time.Hour,
			func(t *testing.T, ctx context.Context, cancelParent func()) ([]byte, []byte, error) {
				cancelParent()
				waitStop(t, ctx)
				return invalid, nil, &runner.ExitError{Program: XcrunPath, Code: 1}
			}, wantCancelled},
		{"parent cancelled after the backstop fired", time.Millisecond,
			func(t *testing.T, ctx context.Context, cancelParent func()) ([]byte, []byte, error) {
				waitStop(t, ctx)
				cancelParent()
				return nil, nil, errors.New("signal: killed")
			}, wantCancelled},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newScenario(t)
			pl, _, err := preflight(s.params)
			if err != nil {
				t.Fatalf("preflight() error = %v", err)
			}
			zipPath := filepath.Join(s.params.WorkDir, "notarize", testNotaryZip)
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls [][]string
			r := runFunc(func(ctx context.Context, argv []string, _ []byte) ([]byte, []byte, error) {
				calls = append(calls, slices.Clone(argv))
				return tc.run(t, ctx, cancel)
			})
			_, err = submit(parent, r, pl, zipPath, tc.backstop)
			tc.check(t, err)
			if want := [][]string{notarySubmitCommand(s.params.WorkDir, "30m")}; !slices.EqualFunc(calls, want, slices.Equal[[]string]) {
				t.Fatalf("commands = %q, want the one submit", calls)
			}
		})
	}
}

// TestFinishChecksTheNotaryLogStrictly requires Apple's log to describe
// exactly the zip that was submitted. Every refusal names the submission and
// the command that reads the log, the log is read once and nothing is
// uploaded or published.
func TestFinishChecksTheNotaryLogStrictly(t *testing.T) {
	tickets := func(l map[string]any) []any { return l["ticketContents"].([]any) }
	ticket := func(l map[string]any, i int) map[string]any { return tickets(l)[i].(map[string]any) }
	tweak := func(f func(l map[string]any)) func(*pub) { return func(p *pub) { p.logTweak = f } }
	issue := func(severity string) []any {
		return []any{map[string]any{"severity": severity, "code": nil, "path": testNotaryZip + "/darwin_amd64/" + testCLI,
			"message": "The signature does not include a secure timestamp.", "docUrl": nil, "architecture": "x86_64"}}
	}
	tests := []struct {
		name   string
		mutate func(*pub)
		// substr is the refusal's reason; "" means the log passes.
		substr string
		plain  bool
	}{
		{"generated log passes", func(*pub) {}, "", false},
		{"empty issues pass", tweak(func(l map[string]any) { l["issues"] = []any{} }), "", false},
		{"absent issues pass", tweak(func(l map[string]any) { delete(l, "issues") }), "", false},
		{"ticket entries in the other order pass", tweak(func(l map[string]any) { slices.Reverse(tickets(l)) }), "", false},
		{"another job", tweak(func(l map[string]any) { l["jobId"] = "00000000-0000-0000-0000-000000000000" }), "names the job", false},
		{"no job", tweak(func(l map[string]any) { delete(l, "jobId") }), "names the job", false},
		{"status Invalid", tweak(func(l map[string]any) { l["status"] = "Invalid" }), "has the status", false},
		{"status In Progress", tweak(func(l map[string]any) { l["status"] = "In Progress" }), "has the status", false},
		{"no status", tweak(func(l map[string]any) { delete(l, "status") }), "has the status", false},
		{"sha256 of another file", tweak(func(l map[string]any) { l["sha256"] = strings.Repeat("0", 64) }), "has the sha256", false},
		{"no sha256", tweak(func(l map[string]any) { delete(l, "sha256") }), "has the sha256", false},
		{"a warning", tweak(func(l map[string]any) { l["issues"] = issue("warning") }), "lists 1 issues", false},
		{"an error", tweak(func(l map[string]any) { l["issues"] = issue("error") }), "lists 1 issues", false},
		{"issues that are an object", tweak(func(l map[string]any) { l["issues"] = map[string]any{} }), "not an array", false},
		{"issues that are a string", tweak(func(l map[string]any) { l["issues"] = "none" }), "not an array", false},
		{"one architecture missing", tweak(func(l map[string]any) { l["ticketContents"] = tickets(l)[:1] }), "has 1 ticket entries, want exactly 2", false},
		{"no ticket entries", tweak(func(l map[string]any) { delete(l, "ticketContents") }), "has 0 ticket entries", false},
		{"an extra entry", tweak(func(l map[string]any) {
			extra := map[string]any{"path": testNotaryZip + "/darwin_arm64e/" + testCLI, "digestAlgorithm": "SHA-256", "cdhash": strings.Repeat("1", 40), "arch": "arm64e"}
			l["ticketContents"] = append(tickets(l), extra)
		}), "has 3 ticket entries", false},
		{"one architecture twice", tweak(func(l map[string]any) { tickets(l)[1] = tickets(l)[0] }), "more than one ticket entry for x86_64", false},
		{"an unexpected architecture", tweak(func(l map[string]any) { ticket(l, 1)["arch"] = "arm64e" }), "unexpected architecture", false},
		{"no architecture", tweak(func(l map[string]any) { delete(ticket(l, 0), "arch") }), "unexpected architecture", false},
		{"another cdhash", tweak(func(l map[string]any) { ticket(l, 0)["cdhash"] = strings.Repeat("0", 40) }), "x86_64 has the cdhash", false},
		{"cdhashes swapped between the architectures", tweak(func(l map[string]any) {
			ticket(l, 0)["cdhash"], ticket(l, 1)["cdhash"] = ticket(l, 1)["cdhash"], ticket(l, 0)["cdhash"]
		}), "has the cdhash", false},
		{"no cdhash", tweak(func(l map[string]any) { delete(ticket(l, 1), "cdhash") }), "arm64 has the cdhash", false},
		{"path without the zip name", tweak(func(l map[string]any) { ticket(l, 0)["path"] = "darwin_amd64/" + testCLI }), "x86_64 has the path", false},
		{"path of the other architecture", tweak(func(l map[string]any) { ticket(l, 0)["path"] = ticket(l, 1)["path"] }), "x86_64 has the path", false},
		{"path in another zip", tweak(func(l map[string]any) { ticket(l, 1)["path"] = "other.zip/darwin_arm64/" + testCLI }), "arm64 has the path", false},
		{"digest algorithm SHA-1", tweak(func(l map[string]any) { ticket(l, 0)["digestAlgorithm"] = "SHA-1" }), "digest algorithm", false},
		{"no digest algorithm", tweak(func(l map[string]any) { delete(ticket(l, 1), "digestAlgorithm") }), "digest algorithm", false},
		{"log is not JSON", func(p *pub) { p.logOut = "<html>" }, "is not a JSON object", false},
		{"log exits non-zero", func(p *pub) { p.logErr = exitErr(1) }, "notarytool log for submission " + testSubmissionID + " failed", false},
		{"log cannot start", func(p *pub) { p.logErr = errFake }, "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := newPub(t)
			tc.mutate(p)
			got, err := p.finish(goodAnswers)
			if n := p.notaryCount("log"); n != 1 {
				t.Fatalf("%d notarytool log commands, want exactly one", n)
			}
			if n := p.notaryCount("submit"); n != 1 {
				t.Fatalf("%d notarytool submit commands, want exactly one", n)
			}
			switch {
			case tc.plain:
				wantPlainError(t, err, errFake, "submission "+testSubmissionID, wantLogCommand)
				wantNothingPublished(t, p)
			case tc.substr == "":
				if err != nil {
					t.Fatalf("Finish() error = %v", err)
				}
				if got.NotarySubmission != testSubmissionID {
					t.Fatalf("NotarySubmission = %q", got.NotarySubmission)
				}
			default:
				wantRefusal(t, err, StepNotarize, tc.substr)
				wantReasonHas(t, err, []string{"submission " + testSubmissionID, "read it with " + wantLogCommand}, nil)
				wantNothingPublished(t, p)
			}
		})
	}
}

// TestFinishRefusesAZipChangedBeforeNotarytoolReadIt changes the zip on disk
// after it was written and before notarytool reads it, keeping both members,
// so only the sha256 Apple reports differs from the zip the tool built.
func TestFinishRefusesAZipChangedBeforeNotarytoolReadIt(t *testing.T) {
	p := newPub(t)
	p.onSubmit = func(path string) {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read zip: %v", err)
		}
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatalf("zip: %v", err)
		}
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, f := range zr.File {
			if err := zw.Copy(f); err != nil {
				t.Fatalf("copy %s: %v", f.Name, err)
			}
		}
		if err := zw.SetComment("changed"); err != nil {
			t.Fatalf("SetComment: %v", err)
		}
		if err := zw.Close(); err != nil {
			t.Fatalf("close zip: %v", err)
		}
		if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
			t.Fatalf("write zip: %v", err)
		}
	}
	_, err := p.finish(goodAnswers)
	wantRefusal(t, err, StepNotarize, "has the sha256")
	wantNothingPublished(t, p)
}

// TestFinishRequiresTheCDHashOfEachSignedBinary shows a -dvvv answer without
// one well-formed CDHash= line refuses at verify, before anything is sent to
// Apple.
func TestFinishRequiresTheCDHashOfEachSignedBinary(t *testing.T) {
	good := goodDetailsText("/x", strings.Repeat("ab", 20))
	withCDHash := func(line string) string {
		return strings.Replace(good, "CDHash="+strings.Repeat("ab", 20)+"\n", line, 1)
	}
	tests := []struct {
		name    string
		details string
		substr  string
	}{
		{"no CDHash line, only the candidates", withCDHash(""), "printed no CDHash"},
		{"empty CDHash", withCDHash("CDHash=\n"), "printed no CDHash"},
		{"CDHash of 39 hex characters", withCDHash("CDHash=" + strings.Repeat("a", 39) + "\n"), "printed no CDHash"},
		{"CDHash of 64 hex characters", withCDHash("CDHash=" + strings.Repeat("a", 64) + "\n"), "printed no CDHash"},
		{"CDHash that is not hex", withCDHash("CDHash=" + strings.Repeat("zz", 20) + "\n"), "printed no CDHash"},
		{"CDHash twice", withCDHash("CDHash=" + strings.Repeat("ab", 20) + "\nCDHash=" + strings.Repeat("cd", 20) + "\n"), "more than once"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := newPub(t)
			p.detailsOut = tc.details
			_, err := p.finish(goodAnswers)
			wantRefusal(t, err, StepVerify, tc.substr)
			if n := p.notaryCount("submit"); n != 0 {
				t.Fatalf("%d notarytool submit commands after a refused verify, want none", n)
			}
			wantNothingPublished(t, p)
		})
	}
}

// TestNotaryReadCallsAreBounded pins the deadline of the two notarytool calls
// that do not wait for Apple's verdict: a stalled history or log call is a
// refusal once its limit passes, a parent cancel stays a cancellation, and the
// production run gives each call notaryCallTimeout.
func TestNotaryReadCallsAreBounded(t *testing.T) {
	waitStop := func(t *testing.T, ctx context.Context) {
		select {
		case <-ctx.Done():
		case <-time.After(time.Minute):
			t.Error("notarytool was never stopped")
		}
	}
	calls := []struct {
		name string
		call func(ctx context.Context, r runner.Runner, pl plan, limit time.Duration) error
		step Step
		stop string
	}{
		{"history", func(ctx context.Context, r runner.Runner, pl plan, limit time.Duration) error {
			return notaryHistory(ctx, r, pl, limit)
		}, StepPreflight, "did not finish within 1ms"},
		{"log", func(ctx context.Context, r runner.Runner, pl plan, limit time.Duration) error {
			return checkNotaryLog(ctx, r, pl, testSubmissionID, testNotaryZip, strings.Repeat("0", 64), [2]string{}, limit)
		}, StepNotarize, "did not finish within 1ms"},
	}
	for _, c := range calls {
		tests := []struct {
			name  string
			limit time.Duration
			run   func(t *testing.T, ctx context.Context, cancelParent func()) ([]byte, []byte, error)
			check func(*testing.T, error)
		}{
			{"a hanging call is refused at its limit", time.Millisecond,
				func(t *testing.T, ctx context.Context, _ func()) ([]byte, []byte, error) {
					waitStop(t, ctx)
					return nil, nil, errors.New("signal: killed")
				},
				func(t *testing.T, err error) { wantRefusal(t, err, c.step, c.stop) }},
			{"an answer after the limit is still refused", time.Millisecond,
				func(t *testing.T, ctx context.Context, _ func()) ([]byte, []byte, error) {
					waitStop(t, ctx)
					return []byte(`{"history":[]}`), nil, nil
				},
				func(t *testing.T, err error) { wantRefusal(t, err, c.step, c.stop) }},
			{"a parent cancel is a cancellation", time.Hour,
				func(t *testing.T, ctx context.Context, cancelParent func()) ([]byte, []byte, error) {
					cancelParent()
					waitStop(t, ctx)
					return nil, nil, errors.New("signal: killed")
				},
				func(t *testing.T, err error) { wantPlainError(t, err, context.Canceled, "notarytool "+c.name) }},
		}
		for _, tc := range tests {
			t.Run(c.name+"/"+tc.name, func(t *testing.T) {
				s := newScenario(t)
				pl, _, err := preflight(s.params)
				if err != nil {
					t.Fatalf("preflight() error = %v", err)
				}
				parent, cancel := context.WithCancel(t.Context())
				defer cancel()
				runs := 0
				r := runFunc(func(ctx context.Context, _ []string, _ []byte) ([]byte, []byte, error) {
					runs++
					return tc.run(t, ctx, cancel)
				})
				tc.check(t, c.call(parent, r, pl, tc.limit))
				if runs != 1 {
					t.Fatalf("notarytool ran %d times, want 1", runs)
				}
			})
		}
	}

	t.Run("the run gives history and log notaryCallTimeout", func(t *testing.T) {
		p := newPub(t)
		if _, err := p.finish(goodAnswers); err != nil {
			t.Fatalf("Finish() error = %v", err)
		}
		for _, sub := range []string{"history", "log"} {
			at := slices.IndexFunc(p.s.calls, func(c []string) bool { return isNotary(c, sub) })
			if at < 0 {
				t.Fatalf("no notarytool %s ran", sub)
			}
			// A hang guard, not a timing assertion: the deadline lies within
			// notaryCallTimeout of now and is set at all.
			deadline, ok := p.s.ctxs[at].Deadline()
			if !ok || deadline.After(time.Now().Add(notaryCallTimeout)) {
				t.Fatalf("notarytool %s deadline = %v (set %v), want one within %v", sub, deadline, ok, notaryCallTimeout)
			}
		}
	})
}
