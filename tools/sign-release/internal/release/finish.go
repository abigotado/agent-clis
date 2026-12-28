package release

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/abigotado/agent-clis/tools/sign-release/internal/runner"
)

// Console is the operator's terminal.
type Console struct {
	// Term is the controlling terminal the two tag prompts read from.
	Term Terminal
	// Out receives the prompts and one line per step; it is stderr.
	Out io.Writer
}

// PublishedAsset is one asset the tool uploaded.
type PublishedAsset struct {
	Name   string
	SHA256 string
}

// Published is what a finished run reports.
type Published struct {
	Tag       string
	ReleaseID int64
	Commit    string
	Assets    []PublishedAsset
	// NotarySubmission is the id of Apple's accepted notarization submission.
	NotarySubmission string
}

// Finish performs steps 6 to 11 on the Result of Run: it signs and verifies
// both binaries, has Apple notarize them, repackages the archives, uploads
// them to the draft, checks the tag and publishes. The one PATCH that
// publishes is reached only when every earlier step passed. Every command goes
// through r and none starts a binary.
func Finish(ctx context.Context, r runner.Runner, p Params, res Result, c Console) (Published, error) {
	pl := res.pl
	if pl.tag == "" || res.Tag != pl.tag || res.ReleaseID <= 0 || !commitPattern.MatchString(res.Commit) {
		return Published{}, refuse(StepPreflight, "the result was not produced by Run")
	}
	if c.Term == nil || c.Out == nil {
		return Published{}, refuse(StepPreflight, "the console has no input or output")
	}
	say := func(format string, args ...any) {
		// Progress is best effort: a closed stderr must not stop a run between
		// the upload and the publish.
		_, _ = fmt.Fprintf(c.Out, format+"\n", args...)
	}
	ask := newPrompter(c.Term, c.Out)

	// Fail before the first Keychain prompt if the repository cannot publish
	// an immutable release.
	if err := checkImmutable(ctx, r, p.GH, pl); err != nil {
		return Published{}, err
	}
	say("immutable releases: enabled for %s", pl.repo)

	arts := [2]Artifact{res.AMD64, res.ARM64}
	var signed [2][]byte
	var cdhashes [2]string
	for i, art := range arts {
		bin, cdhash, err := signAndVerify(ctx, r, pl, res.limits, art)
		if err != nil {
			return Published{}, err
		}
		signed[i], cdhashes[i] = bin, cdhash
		say("sign %s: signed and verified, machodigest stream unchanged", pl.archives[i].arch)
	}

	// The commit time is the mtime of the notarized zip and of the archives.
	mtime, err := commitTime(ctx, r, p.GH, pl, res.Commit)
	if err != nil {
		return Published{}, err
	}
	// Notarization runs on the signed and verified bytes, before the first
	// confirmation and the upload; it changes no byte, so the archives below
	// carry exactly what Apple notarized.
	submission, err := notarize(ctx, r, p.WorkDir, pl, signed, cdhashes, mtime, pl.notaryWait+notaryGrace)
	if err != nil {
		return Published{}, err
	}
	say("notarize: submission %s Accepted, log clean, tickets for both cdhashes", submission)

	files, err := repackage(p.WorkDir, pl, signed, arts, mtime)
	if err != nil {
		return Published{}, err
	}
	say("repackage: %d files with mtime %s", len(files), mtime.Format("2006-01-02T15:04:05Z"))

	question := fmt.Sprintf("Type the tag %s to upload %d signed files to the draft release %d of %s (Ctrl-C takes effect only after Enter): ", pl.tag, len(files), res.ReleaseID, pl.repo)
	if err := ask.confirm(question, pl.tag); err != nil {
		return Published{}, err
	}

	// The upload uses gh release upload, which finds its target by tag;
	// checkIdentity guards that before the write. From the start of the upload
	// to the PATCH, a failure may leave the draft holding signed assets no
	// attestation covers. The tool uploads nothing more: failed reads the
	// pinned release once and says what the operator does by hand.
	failed := func(cause error) error {
		return fmt.Errorf("%w; %s", cause, reportState(ctx, r, p.GH, pl, res))
	}
	if err := checkIdentity(ctx, r, p.GH, pl, res.ReleaseID, "before the upload,"); err != nil {
		return Published{}, err
	}
	if err := recheckFiles(files, res.limits.MaxArchive); err != nil {
		return Published{}, err
	}
	if err := uploadFiles(ctx, r, p.GH, pl, files); err != nil {
		return Published{}, failed(err)
	}
	if err := checkIdentity(ctx, r, p.GH, pl, res.ReleaseID, "after the upload,"); err != nil {
		// Every failure here reads the pinned release once. When the tag carries
		// another release ID, the report also says it is not known which
		// release took the files.
		var conflict *idConflict
		if errors.As(err, &conflict) {
			err = fmt.Errorf("%w; gh uploads to the release it finds for the tag, so it is not known which release took the files: list the releases carrying %s in the GitHub UI and inspect each before acting on the state below", err, pl.tag)
		}
		return Published{}, failed(err)
	}
	rel, err := readRelease(ctx, r, p.GH, pl, res.ReleaseID, StepUpload)
	if err != nil {
		return Published{}, failed(err)
	}
	if !*rel.Draft {
		return Published{}, failed(refuse(StepUpload, "release %d is no longer a draft after the upload", res.ReleaseID))
	}
	if err := checkAssetSet(ctx, r, p.GH, pl, res.limits, StepUpload, rel, res.AssetIDs, files); err != nil {
		return Published{}, failed(err)
	}
	say("upload: %d assets uploaded, the asset set and the digests match", len(files))

	if err := checkTag(ctx, r, p.GH, pl, res.Commit); err != nil {
		return Published{}, failed(err)
	}
	say("tag: %s still points at %s", pl.tag, res.Commit)

	question = fmt.Sprintf("Type the tag %s again to publish the release %d of %s; published assets cannot be changed (Ctrl-C takes effect only after Enter): ", pl.tag, res.ReleaseID, pl.repo)
	if err := ask.confirm(question, pl.tag); err != nil {
		return Published{}, failed(err)
	}
	// The prompt can take as long as the operator likes; look at the tag and
	// the release once more right before the PATCH.
	if err := checkTag(ctx, r, p.GH, pl, res.Commit); err != nil {
		return Published{}, failed(err)
	}
	current, err := readRelease(ctx, r, p.GH, pl, res.ReleaseID, StepPublish)
	if err != nil {
		return Published{}, failed(err)
	}
	if !*current.Draft {
		return Published{}, failed(refuse(StepPublish, "release %d is no longer a draft just before the PATCH", res.ReleaseID))
	}
	if err := checkAssetSet(ctx, r, p.GH, pl, res.limits, StepPublish, current, res.AssetIDs, files); err != nil {
		return Published{}, failed(err)
	}
	if err := checkImmutable(ctx, r, p.GH, pl); err != nil {
		return Published{}, failed(err)
	}
	if err := publish(ctx, r, p.GH, pl, res.ReleaseID); err != nil {
		return Published{}, failed(err)
	}

	// After the PATCH the release may be public. A check that ran and failed
	// means published assets cannot be fixed; a read that did not complete
	// proves nothing, so the operator reads the release first.
	afterPublish := func(err error) error {
		var ref *Refusal
		if errors.As(err, &ref) {
			return fmt.Errorf("%w; the release was published but the check afterwards failed; published assets cannot be changed, so cut the next patch version and never re-upload", err)
		}
		return fmt.Errorf("%w; the release was probably published but could not be read back; inspect release %d in the GitHub UI before doing anything else", err, res.ReleaseID)
	}
	got, err := readRelease(ctx, r, p.GH, pl, res.ReleaseID, StepPublish)
	if err != nil {
		return Published{}, afterPublish(err)
	}
	switch {
	case *got.Draft:
		return Published{}, failed(refuse(StepPublish, "release %d is still a draft after the PATCH", res.ReleaseID))
	case got.Immutable == nil || !*got.Immutable:
		return Published{}, afterPublish(refuse(StepPublish, "release %d is not immutable", res.ReleaseID))
	}
	if err := checkAssetSet(ctx, r, p.GH, pl, res.limits, StepPublish, got, res.AssetIDs, files); err != nil {
		return Published{}, afterPublish(err)
	}
	if err := checkTag(ctx, r, p.GH, pl, res.Commit); err != nil {
		return Published{}, afterPublish(err)
	}
	say("publish: release %d is public and immutable, tag %s unchanged", res.ReleaseID, pl.tag)

	out := Published{Tag: pl.tag, ReleaseID: res.ReleaseID, Commit: res.Commit, NotarySubmission: submission}
	for _, f := range files {
		sum := sha256.Sum256(f.data)
		out.Assets = append(out.Assets, PublishedAsset{Name: f.name, SHA256: hex.EncodeToString(sum[:])})
	}
	return out, nil
}

// stateReadTimeout bounds the one read of the pinned release after a failed or
// declined publish. It runs on a context cut loose from the caller's, so a
// Ctrl-C does not leave the operator without knowing what state the release
// is in.
const stateReadTimeout = 2 * time.Minute

// reportState reads the pinned release once, by ID, and returns the text the
// operator needs after a failure that came after the upload: still a draft,
// public, or unknown. It uploads nothing and prints no command and no
// credential.
func reportState(ctx context.Context, r runner.Runner, gh string, pl plan, res Result) string {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stateReadTimeout)
	defer cancel()
	rel, err := readRelease(ctx, r, gh, pl, res.ReleaseID, StepPublish)
	switch {
	case err != nil:
		return fmt.Sprintf("release state unknown (%v): nothing more is uploaded; stop, inspect release %d in the GitHub UI and upload nothing", err, res.ReleaseID)
	case !*rel.Draft:
		return fmt.Sprintf("release %d is public: nothing more is uploaded; stop, inspect it in the GitHub UI, upload nothing, and cut the next patch version if its assets are wrong", res.ReleaseID)
	}
	return fmt.Sprintf("release %d is still a draft that may hold signed darwin assets no attestation covers (a re-run refuses it): nothing more is uploaded; recover by hand with no command (\"Failure and recovery\" in tools/sign-release/README.md): (1) in the GitHub UI list the releases carrying the tag %s and confirm that release %d is the only one; if another release carries it, delete nothing, keep all of them and stop; (2) in the GitHub Actions UI confirm the original release run for the tag is still re-runnable (inside GitHub's rerun limit) and the tag still points at %s; if either fails, keep the draft and stop; (3) otherwise delete release %d, the pinned draft, in the GitHub UI; (4) use Re-run all jobs on that release run; (5) run sign-release again",
		res.ReleaseID, pl.tag, res.ReleaseID, res.Commit, res.ReleaseID)
}
