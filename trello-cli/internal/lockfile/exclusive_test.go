package lockfile

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestExclusive(t *testing.T) {
	// A hang guard only: no row depends on it elapsing.
	const guard = time.Hour
	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name string
		// held keeps a first holder in place; released drops it before the
		// second attempt.
		held, released bool
		ctx            context.Context
		// cancelDuring cancels the context while the attempt is under way.
		cancelDuring bool
		wait         time.Duration
		want         error
	}{
		{name: "a second holder is refused", held: true, ctx: context.Background(), want: ErrContended},
		{name: "a released lock is taken again", held: true, released: true, ctx: context.Background()},
		{name: "a canceled context takes no free lock", ctx: canceled, wait: guard, want: context.Canceled},
		{name: "cancellation ends the wait", held: true, ctx: context.Background(), cancelDuring: true, wait: guard, want: context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "new", "credentials.lock")
			if tt.held {
				unlock, err := Exclusive(context.Background(), path, 0)
				if err != nil {
					t.Fatalf("first holder: %v", err)
				}
				if tt.released {
					unlock()
				} else {
					defer unlock()
				}
			}
			ctx := tt.ctx
			if tt.cancelDuring {
				var stop context.CancelFunc
				ctx, stop = context.WithCancel(ctx)
				defer stop()
				go stop()
			}

			unlock, err := Exclusive(ctx, path, tt.wait)
			if unlock != nil {
				defer unlock()
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
			if got := unlock != nil; got != (tt.want == nil) {
				t.Errorf("got a release function = %v", got)
			}
		})
	}
}
