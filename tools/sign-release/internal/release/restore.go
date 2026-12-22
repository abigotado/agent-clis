package release

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/abigotado/agent-clis/tools/sign-release/internal/runner"
)

// restoreTimeout bounds the whole automatic restore. It runs on a context cut
// loose from the caller's, so Ctrl-C during the publish prompt does not leave
// the draft holding signed assets.
const restoreTimeout = 10 * time.Minute

// errPublished reports a release that is no longer a draft. It is never
// restored: a published release is immutable and the tool does not touch it.
var errPublished = errors.New("the release is not a draft")

// errPublishedDuringRestore reports a release that became public after the
// restore upload began, so published assets may have been replaced.
var errPublishedDuringRestore = errors.New("the release became public while the originals were being restored")

// restoreDraft puts the downloaded originals (both darwin archives and the
// checksums file) back on the draft with --clobber and then proves it: the
// release is read by ID and each darwin asset must carry the digest of its
// original, the other assets the ID they had. It reads the release first and
// returns errPublished, uploading nothing, unless it is still a draft, and it
// uploads only when exactly the pinned release carries the tag, because gh
// uploads to the release it finds by tag.
func restoreDraft(ctx context.Context, r runner.Runner, gh string, pl plan, res Result) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreTimeout)
	defer cancel()
	if len(res.originals) != 3 {
		return fmt.Errorf("the run holds %d original files, want 3", len(res.originals))
	}
	rel, err := readRelease(ctx, r, gh, pl, res.ReleaseID, StepRestore)
	if err != nil {
		return err
	}
	if !rel.Draft {
		return errPublished
	}
	// gh uploads with no draft-only precondition, so the restore runs only while
	// the repository's immutability guarantee holds: with it off, a release made
	// public between this check and the upload could be changed.
	if err := checkImmutable(ctx, r, gh, pl); err != nil {
		return err
	}
	if err := checkIdentity(ctx, r, gh, pl, res.ReleaseID, "before the restore,"); err != nil {
		return err
	}
	if err := recheckFiles(res.originals, res.limits.MaxArchive); err != nil {
		return err
	}
	// Whether the upload succeeded or failed (a failed --clobber upload may
	// already have replaced assets), read the pinned release afterwards: one
	// that went public is reported and nothing more is written.
	uploadErr := uploadFiles(ctx, r, gh, pl, res.originals)
	rel, err = readRelease(ctx, r, gh, pl, res.ReleaseID, StepRestore)
	if err == nil && !rel.Draft {
		return errPublishedDuringRestore
	}
	if uploadErr != nil {
		return uploadErr
	}
	if err != nil {
		return err
	}
	if err := checkIdentity(ctx, r, gh, pl, res.ReleaseID, "after the restore,"); err != nil {
		return err
	}
	return checkAssetSet(ctx, r, gh, pl, res.limits, StepRestore, rel, res.AssetIDs, res.originals)
}
