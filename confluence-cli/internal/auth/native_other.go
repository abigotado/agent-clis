//go:build !darwin || !cgo

package auth

// NewDefaultNativeStore returns the unsupported store: this build has no native
// credential backend.
func NewDefaultNativeStore() CredentialAccessStore {
	return KeychainStore{}
}
