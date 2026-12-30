// Command trello-cli manages Trello from the command line and from AI agents.
package main

import (
	"fmt"
	"io"
	"os"
	"runtime/debug"

	"github.com/abigotado/agent-clis/core/secretstore"
	"github.com/abigotado/agent-clis/trello-cli/internal/cli"
	"github.com/abigotado/agent-clis/trello-cli/internal/errx"
	"github.com/abigotado/agent-clis/trello-cli/internal/output"
)

func main() {
	os.Exit(int(run(
		secretstore.DisableCoreDumps,
		func() errx.Code { return cli.Execute(os.Args[1:]) },
		os.Stdout,
		os.Stderr,
	)))
}

// run disables core dumps before any command can read a secret, then delegates
// to the command tree. A failure to do so is fatal: no command runs.
//
// cli.App.Run already recovers around command execution, where a panic is
// actually likely. The recover here is the outermost net, covering the
// construction of the command tree itself. Both exist for the same reason: a
// compiled Go binary exits 2 when the runtime kills it, and the contract
// assigns 2 to a usage error, so an unrecovered panic would tell an agent it
// called the command wrong.
func run(harden func() error, execute func() errx.Code, stdout, stderr io.Writer) (code errx.Code) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(stderr, "internal error: %v\n\n%s\n", r, debug.Stack())
			code = errx.CodeInternal
		}
	}()
	if err := harden(); err != nil {
		writer := &output.Writer{Format: output.FormatJSON, Out: stdout, Err: stderr}
		// The error from core carries a status number and no operating-system
		// text.
		return writer.Failure(errx.Internal("could not disable core dumps: %v", err).
			WithHint("report this error; do not retry unchanged"))
	}
	return execute()
}
