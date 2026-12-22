package release

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/abigotado/agent-clis/tools/sign-release/internal/runner"
)

// XcrunPath is the one xcrun the tool starts. It is only ever started as
// `xcrun notarytool` with the history, submit or log subcommand, and the only
// credential argument it ever gets is --keychain-profile with the profile name:
// notarytool reads the credentials from its own Keychain item, so none of them
// passes through argv, the environment or a file of this tool.
const XcrunPath = "/usr/bin/xcrun"

// notaryGrace is how much longer than notarytool's own --timeout the tool
// waits before it stops notarytool itself.
const notaryGrace = 5 * time.Minute

// notaryCallTimeout bounds each notarytool call that does not wait for Apple's
// verdict (history and log): a stalled call stops the run instead of holding
// the release lock until the operator interrupts it.
const notaryCallTimeout = 5 * time.Minute

// notaryAccepted is the one submission status that passes.
const notaryAccepted = "Accepted"

// notaryDigestAlgorithm is the digest algorithm every ticket entry must name.
const notaryDigestAlgorithm = "SHA-256"

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// notaryHistoryArgv lists the past submissions of the keychain profile. It is
// the preflight that proves the profile exists and Apple accepts it.
func notaryHistoryArgv(pl plan) []string {
	return []string{XcrunPath, "notarytool", "history", "--keychain-profile", pl.notaryProfile, "--output-format", "json"}
}

// notarySubmitArgv uploads the zip and waits for Apple's verdict for at most
// pl.notaryWait, written in whole minutes.
func notarySubmitArgv(pl plan, zipPath string) []string {
	return []string{
		XcrunPath, "notarytool", "submit", zipPath,
		"--keychain-profile", pl.notaryProfile,
		"--wait", "--timeout", strconv.FormatInt(int64(pl.notaryWait/time.Minute), 10) + "m",
		"--output-format", "json",
		"--no-progress",
	}
}

// notaryLogArgv fetches Apple's log of a submission; notarytool prints it as
// JSON on stdout.
func notaryLogArgv(pl plan, id string) []string {
	return []string{XcrunPath, "notarytool", "log", id, "--keychain-profile", pl.notaryProfile}
}

// notaryLogCommand is the command an operator runs to read the log by hand.
func notaryLogCommand(pl plan, id string) string {
	return fmt.Sprintf("`xcrun notarytool log %s --keychain-profile %s`", id, pl.notaryProfile)
}

// notaryHistoryHint tells the operator how to find a submission whose id the
// tool did not learn.
func notaryHistoryHint(pl plan) string {
	return fmt.Sprintf("Apple may still be processing the submission; find it with `xcrun notarytool history --keychain-profile %s`", pl.notaryProfile)
}

type notaryHistoryJSON struct {
	// History is a pointer so an absent or null member is told apart from an
	// empty list.
	History *[]jsontext.Value `json:"history"`
}

// notaryHistory runs the preflight history call. A non-zero exit or an answer
// that is not a JSON object with a history array refuses: the keychain profile
// is missing or Apple does not accept its credentials. limit bounds the call;
// running out of it refuses.
func notaryHistory(ctx context.Context, r runner.Runner, pl plan, limit time.Duration) error {
	create := fmt.Sprintf("create the profile with `xcrun notarytool store-credentials %s` and run again", pl.notaryProfile)
	child, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	stdout, stderr, err := r.Run(child, notaryHistoryArgv(pl), nil)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("notarytool history: %w", ctxErr)
	}
	if errors.Is(child.Err(), context.DeadlineExceeded) {
		return refuse(StepPreflight, "`xcrun notarytool history --keychain-profile %s` did not finish within %v", pl.notaryProfile, limit)
	}
	if err != nil {
		var exit *runner.ExitError
		if errors.As(err, &exit) {
			return refuse(StepPreflight, "`xcrun notarytool history --keychain-profile %s` failed (%v), stderr %s; if the keychain profile is missing, %s",
				pl.notaryProfile, err, snippet(stderr), create)
		}
		return fmt.Errorf("notarytool history: %w", err)
	}
	var h notaryHistoryJSON
	if err := json.Unmarshal(stdout, &h); err != nil {
		return refuse(StepPreflight, "`xcrun notarytool history --keychain-profile %s` did not print a JSON object: %v", pl.notaryProfile, err)
	}
	if h.History == nil {
		return refuse(StepPreflight, "`xcrun notarytool history --keychain-profile %s` printed no history array", pl.notaryProfile)
	}
	return nil
}

// notaryEntry is the zip member of one architecture's binary.
func notaryEntry(arch, binary string) string {
	return "darwin_" + arch + "/" + binary
}

// notaryZipName is the file name notarytool uploads; Apple's log prefixes
// every ticket path with it.
func notaryZipName(pl plan) string {
	return pl.cli + "_" + pl.version + "_darwin.zip"
}

// ticketArch is the architecture name Apple's log uses for a Go architecture.
func ticketArch(arch string) (string, error) {
	switch arch {
	case "amd64":
		return "x86_64", nil
	case "arm64":
		return "arm64", nil
	}
	return "", fmt.Errorf("no notary architecture for %q", arch)
}

// buildNotaryZip writes the zip notarytool submits: exactly the two signed
// binaries, as darwin_amd64/<binary> and darwin_arm64/<binary>, stored without
// compression, mode 0755, with the commit time as the modification time.
func buildNotaryZip(pl plan, signed [2][]byte, mtime time.Time) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i, ap := range pl.archives {
		hdr := &zip.FileHeader{Name: notaryEntry(ap.arch, pl.cli), Method: zip.Store, Modified: mtime}
		hdr.SetMode(binaryMode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return nil, fmt.Errorf("start zip member %q: %w", hdr.Name, err)
		}
		if _, err := w.Write(signed[i]); err != nil {
			return nil, fmt.Errorf("write zip member %q: %w", hdr.Name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("close zip: %w", err)
	}
	return buf.Bytes(), nil
}

// notarize has Apple notarize both signed binaries: it writes them into one
// zip below the work directory, submits it, waits for the verdict and checks
// Apple's log against the zip and the CDHash of each binary. It returns the
// submission id. Notarization changes no byte of the binaries; a bare Mach-O
// cannot be stapled, so Gatekeeper finds the ticket online.
func notarize(ctx context.Context, r runner.Runner, workDir string, pl plan, signed [2][]byte, cdhashes [2]string, mtime time.Time, backstop time.Duration) (string, error) {
	data, err := buildNotaryZip(pl, signed, mtime)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(workDir, "notarize")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", fmt.Errorf("create notarize directory: %w", err)
	}
	zipName := notaryZipName(pl)
	path := filepath.Join(dir, zipName)
	if err := writeNew(path, data); err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)

	// notarytool reads the file itself; this is the last look before it does.
	onDisk, err := readRegular(StepNotarize, path, int64(len(data)))
	if err != nil {
		return "", err
	}
	if !bytes.Equal(onDisk, data) {
		return "", refuse(StepNotarize, "%s changed on disk after it was built", path)
	}

	id, err := submit(ctx, r, pl, path, backstop)
	if err != nil {
		return "", err
	}
	if err := checkNotaryLog(ctx, r, pl, id, zipName, hex.EncodeToString(sum[:]), cdhashes, notaryCallTimeout); err != nil {
		return "", err
	}
	return id, nil
}

type notarySubmitJSON struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

// parseSubmission reads the JSON notarytool submit prints and returns it when
// the id is a UUID.
func parseSubmission(stdout []byte) (notarySubmitJSON, bool) {
	var s notarySubmitJSON
	if err := json.Unmarshal(stdout, &s); err != nil {
		return notarySubmitJSON{}, false
	}
	if !uuidPattern.MatchString(s.ID) {
		return notarySubmitJSON{}, false
	}
	return s, true
}

// submit uploads the zip and waits for Apple's verdict. notarytool's own
// --timeout bounds the wait; backstop, longer than that, stops notarytool
// itself if it does not return. The submission is never retried: a failure
// tells the operator how to find it at Apple.
func submit(ctx context.Context, r runner.Runner, pl plan, zipPath string, backstop time.Duration) (string, error) {
	child, cancel := context.WithTimeout(ctx, backstop)
	defer cancel()
	stdout, stderr, err := r.Run(child, notarySubmitArgv(pl, zipPath), nil)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", fmt.Errorf("notarytool submit cancelled; %s: %w", notaryHistoryHint(pl), ctxErr)
	}
	if errors.Is(child.Err(), context.DeadlineExceeded) {
		return "", refuse(StepNotarize, "notarytool submit timed out after %v; %s", backstop, notaryHistoryHint(pl))
	}
	if err != nil {
		var exit *runner.ExitError
		if errors.As(err, &exit) {
			if s, ok := parseSubmission(stdout); ok {
				return "", refuse(StepNotarize, "notarytool submit failed (%v) for submission %s with the status %s, stderr %s; read Apple's log with %s",
					err, s.ID, snippet([]byte(s.Status)), snippet(stderr), notaryLogCommand(pl, s.ID))
			}
			return "", refuse(StepNotarize, "notarytool submit failed (%v), stderr %s; %s", err, snippet(stderr), notaryHistoryHint(pl))
		}
		return "", fmt.Errorf("notarytool submit: %w; %s", err, notaryHistoryHint(pl))
	}

	var s notarySubmitJSON
	if err := json.Unmarshal(stdout, &s); err != nil {
		return "", refuse(StepNotarize, "notarytool submit did not print a JSON object (%v); %s", err, notaryHistoryHint(pl))
	}
	if !uuidPattern.MatchString(s.ID) {
		return "", refuse(StepNotarize, "notarytool submit printed the submission id %s, which is not a UUID; %s", snippet([]byte(s.ID)), notaryHistoryHint(pl))
	}
	if s.Status != notaryAccepted {
		return "", refuse(StepNotarize, "submission %s ended with the status %s, want %q; read Apple's log with %s",
			s.ID, snippet([]byte(s.Status)), notaryAccepted, notaryLogCommand(pl, s.ID))
	}
	return s.ID, nil
}

type notaryLogJSON struct {
	JobID  string `json:"jobId"`
	Status string `json:"status"`
	SHA256 string `json:"sha256"`
	// Issues is kept raw: null, absent and [] pass, anything else is quoted.
	Issues         jsontext.Value     `json:"issues"`
	TicketContents []notaryTicketJSON `json:"ticketContents"`
}

type notaryTicketJSON struct {
	Path            string `json:"path"`
	DigestAlgorithm string `json:"digestAlgorithm"`
	CDHash          string `json:"cdhash"`
	Arch            string `json:"arch"`
}

// checkNotaryLog fetches Apple's log of the submission once and requires it to
// describe exactly what was submitted: the same job, Accepted, the sha256 of
// the zip, no issue of any severity, and one ticket per architecture whose path
// is the binary in the zip and whose cdhash is the one codesign reported.
// Unknown members are ignored; the members read here are required. limit
// bounds the call; running out of it refuses.
func checkNotaryLog(ctx context.Context, r runner.Runner, pl plan, id, zipName, zipSHA256 string, cdhashes [2]string, limit time.Duration) error {
	logCmd := notaryLogCommand(pl, id)
	child, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	stdout, stderr, err := r.Run(child, notaryLogArgv(pl, id), nil)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("notarytool log for submission %s: %w; read it with %s", id, ctxErr, logCmd)
	}
	if errors.Is(child.Err(), context.DeadlineExceeded) {
		return refuse(StepNotarize, "notarytool log for submission %s did not finish within %v; read it with %s", id, limit, logCmd)
	}
	if err != nil {
		var exit *runner.ExitError
		if errors.As(err, &exit) {
			return refuse(StepNotarize, "notarytool log for submission %s failed (%v), stderr %s; read it with %s", id, err, snippet(stderr), logCmd)
		}
		return fmt.Errorf("notarytool log for submission %s: %w; read it with %s", id, err, logCmd)
	}
	bad := func(format string, args ...any) error {
		return refuse(StepNotarize, "the log of submission %s %s; read it with %s", id, fmt.Sprintf(format, args...), logCmd)
	}

	var l notaryLogJSON
	if err := json.Unmarshal(stdout, &l); err != nil {
		return bad("is not a JSON object: %v", err)
	}
	if l.JobID != id {
		return bad("names the job %s", snippet([]byte(l.JobID)))
	}
	if l.Status != notaryAccepted {
		return bad("has the status %s, want %q", snippet([]byte(l.Status)), notaryAccepted)
	}
	if !strings.EqualFold(l.SHA256, zipSHA256) {
		return bad("has the sha256 %s, the submitted zip has %s", snippet([]byte(l.SHA256)), zipSHA256)
	}
	if err := checkNotaryIssues(l.Issues); err != nil {
		return bad("%v", err)
	}

	if len(l.TicketContents) != len(pl.archives) {
		return bad("has %d ticket entries, want exactly %d", len(l.TicketContents), len(pl.archives))
	}
	var arches [2]string
	for i, ap := range pl.archives {
		arch, err := ticketArch(ap.arch)
		if err != nil {
			return refuse(StepNotarize, "%v", err)
		}
		arches[i] = arch
	}
	var matched [2]bool
	for _, t := range l.TicketContents {
		i := slices.Index(arches[:], t.Arch)
		if i < 0 {
			return bad("has a ticket entry for the unexpected architecture %s", snippet([]byte(t.Arch)))
		}
		if matched[i] {
			return bad("has more than one ticket entry for %s", t.Arch)
		}
		matched[i] = true
		if t.DigestAlgorithm != notaryDigestAlgorithm {
			return bad("ticket entry %s has the digest algorithm %s, want %q", t.Arch, snippet([]byte(t.DigestAlgorithm)), notaryDigestAlgorithm)
		}
		if want := zipName + "/" + notaryEntry(pl.archives[i].arch, pl.cli); t.Path != want {
			return bad("ticket entry %s has the path %s, want %q", t.Arch, snippet([]byte(t.Path)), want)
		}
		if !strings.EqualFold(t.CDHash, cdhashes[i]) {
			return bad("ticket entry %s has the cdhash %s, the signed binary has %s", t.Arch, snippet([]byte(t.CDHash)), cdhashes[i])
		}
	}
	return nil
}

// checkNotaryIssues accepts an absent, null or empty issues member and refuses
// anything else, a warning included, quoting it bounded.
func checkNotaryIssues(raw jsontext.Value) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	var issues []jsontext.Value
	if err := json.Unmarshal(trimmed, &issues); err != nil {
		return fmt.Errorf("has issues that are not an array (%w): %s", err, snippet(trimmed))
	}
	if len(issues) == 0 {
		return nil
	}
	return fmt.Errorf("lists %d issues: %s", len(issues), snippet(trimmed))
}
