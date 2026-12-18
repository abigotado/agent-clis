//go:build !darwin || !cgo

package auth

import (
	"context"
	"errors"
	"testing"
)

func TestUnsupportedKeychainOperationsReturnTypedError(t *testing.T) {
	store := KeychainStore{}
	if _, err := store.Exists(context.Background(), "work"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Exists() error = %v, want ErrUnsupported", err)
	}
}
