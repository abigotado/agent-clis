package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	oldEntriesName    = "old-entries.json"
	oldEntriesVersion = 1
)

// oldEntryRecord is what must survive an older binary rewriting the registry,
// which drops any field it does not know. It therefore has a file of its own,
// which older binaries never touch.
type oldEntryRecord struct {
	Version int `json:"version"`
	// Forgotten lists names that were removed while an old item could remain.
	// They are never marked again.
	Forgotten []string `json:"forgotten,omitempty"`
	// NamesLost records that a damaged file was replaced, so a name missing
	// from the registry is not known to be new and nothing more is marked.
	NamesLost bool `json:"namesLost,omitempty"`
}

func (r *Registry) oldEntriesPath() string {
	return filepath.Join(filepath.Dir(r.path), oldEntriesName)
}

// readOldEntries accepts only what writeOldEntries emits.
func (r *Registry) readOldEntries() (oldEntryRecord, diskState) {
	raw, err := os.ReadFile(r.oldEntriesPath())
	if errors.Is(err, fs.ErrNotExist) {
		return oldEntryRecord{}, diskAbsent
	}
	if err != nil {
		return oldEntryRecord{}, diskUnusable
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var record oldEntryRecord
	if decoder.Decode(&record) != nil || record.Version != oldEntriesVersion {
		return oldEntryRecord{}, diskUnusable
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return oldEntryRecord{}, diskUnusable
	}
	return record, diskParsed
}

// mergeOldEntries only ever adds: a forgotten name and a loss are permanent.
func (r *Registry) mergeOldEntries(onDisk oldEntryRecord) {
	for _, name := range onDisk.Forgotten {
		if !slices.Contains(r.old.Forgotten, name) {
			r.old.Forgotten = append(r.old.Forgotten, name)
		}
	}
	r.old.NamesLost = r.old.NamesLost || onDisk.NamesLost
}

// writeOldEntries replaces the record. An unusable one is only ever replaced by
// one that says names were lost.
func (r *Registry) writeOldEntries(dir string) error {
	if !r.old.NamesLost && len(r.old.Forgotten) == 0 {
		return nil
	}
	r.old.Version = oldEntriesVersion
	return writeJSON(dir, r.oldEntriesPath(), "old-entry record", r.old)
}

// containsFold compares names without regard to case, as Windows credential
// targets of older versions did. It is applied on every platform, since it can
// only withhold a mark.
func containsFold(names []string, name string) bool {
	return slices.ContainsFunc(names, func(other string) bool { return strings.EqualFold(other, name) })
}
