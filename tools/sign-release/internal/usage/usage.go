// Package usage holds the text sign-release prints when it is run without a
// supported invocation.
package usage

// Text returns the usage message, ending in a newline.
func Text() string {
	return `usage: sign-release <cli> <version>

Signs the darwin archives of a draft release, uploads them and publishes it.
Run it from tools/sign-release, its own module: GOWORK=off go run . <cli> <version>

gh must hold a stored login for the repository owner (gh auth login). The tool
reads that account's token with gh auth token --user <owner> and gives it to its
own gh commands as GH_TOKEN; it never reads or changes the active gh account.
GH_TOKEN, GH_HOST, GITHUB_TOKEN, GH_CONFIG_DIR, XDG_CONFIG_HOME and proxy
variables in your environment are ignored on purpose: the tool starts gh with a
minimal environment and the account's own home directory.

The signed binaries are notarized with xcrun notarytool before the upload,
using only the keychain profile named by notary_profile in config.json. The
operator creates that profile once with xcrun notarytool store-credentials;
the tool never takes an Apple key, password or notarization token. The only
token it reads is the repository owner's GitHub one, described above.

The operator answers one Keychain prompt per binary: choose Allow, never
Always Allow. The operator also types the release tag twice, once before the
upload and once before the publish. Both answers are read from the controlling
terminal (/dev/tty) after discarding pending input; without one the tool
refuses. From the start of the upload through a failed PATCH, if the publish
does not happen, nothing is uploaded again: the tool reads the release once and
says whether it is a draft, public or unknown.

The owner's token is read once per run. If it expires or is revoked while you
answer the prompts, nothing is published and the tool may report "release state
unknown": check the release on GitHub, then sign in again.
`
}
