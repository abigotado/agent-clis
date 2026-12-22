package release

import (
	"bytes"
	"io"
	"strings"
)

// fakeTerm is a Terminal that behaves like a line-mode tty: one line per Read.
// stale holds input typed before the next prompt, which Flush discards;
// typed holds what the operator types after a question appears.
type fakeTerm struct {
	stale    []string
	typed    []string
	flushes  int
	flushErr error
	// out is watched so a test can see what was already printed at each flush.
	out        *bytes.Buffer
	outAtFlush []int
}

func (f *fakeTerm) Flush() error {
	f.flushes++
	if f.out != nil {
		f.outAtFlush = append(f.outAtFlush, f.out.Len())
	}
	if f.flushErr != nil {
		return f.flushErr
	}
	f.stale = nil
	return nil
}

func (f *fakeTerm) Read(b []byte) (int, error) {
	var line string
	switch {
	case len(f.stale) > 0:
		line, f.stale = f.stale[0], f.stale[1:]
	case len(f.typed) > 0:
		line, f.typed = f.typed[0], f.typed[1:]
	default:
		return 0, io.EOF
	}
	return copy(b, line+"\n"), nil
}

// termFor builds a terminal whose operator types the lines of input, one per
// prompt attempt, after each question.
func termFor(input string) *fakeTerm {
	lines := strings.SplitAfter(input, "\n")
	t := &fakeTerm{}
	for _, l := range lines {
		if l != "" {
			t.typed = append(t.typed, strings.TrimSuffix(l, "\n"))
		}
	}
	return t
}
