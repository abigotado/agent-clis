//go:build !(darwin && cgo)

package main

// disableCoreDumps is a no-op where confluence-cli holds no secrets through
// core, so Linux, Windows and cgo-free builds stay free of that module.
func disableCoreDumps() error { return nil }
