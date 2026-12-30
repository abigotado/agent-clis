package auth

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/abigotado/agent-clis/trello-cli/internal/lockfile"

	"github.com/abigotado/agent-clis/trello-cli/internal/errx"
)

const registryVersion = 1

// DefaultAccount is the name the pre-accounts entry belongs to, of which only
// the existence is ever checked, and the name used when a caller logs in without
// choosing one.
const DefaultAccount = "default"

// Registry records which accounts exist and which is the stored default.
//
// It holds names only. Credentials stay in the OS keychain, so this file can
// never become the config file someone accidentally commits with a token in it.
// A keychain cannot be enumerated, which is the only reason this exists.
type Registry struct {
	path   string
	loaded bool
	data   registryFile
	// old is kept in its own file; see oldEntryRecord. Once loaded, its
	// NamesLost also covers a registry or record that cannot be read now.
	old oldEntryRecord
	// removed records names this invocation dropped, so merging with a
	// concurrent writer's copy does not bring them back.
	removed map[string]bool
}

type registryFile struct {
	Version  int      `json:"version"`
	Default  string   `json:"default,omitempty"`
	Accounts []string `json:"accounts"`
	// NoOldEntry lists accounts known to have no item from an older trello-cli.
	// An older binary that rewrites the file drops it, which fails closed and
	// is correct, since its own login writes such an item.
	NoOldEntry []string `json:"noOldEntry,omitempty"`
}

// diskState says how far the file on disk could be trusted.
type diskState int

const (
	diskAbsent diskState = iota
	diskParsed
	// diskUnusable is an unreadable, damaged, or other-version file. It proves
	// nothing about which accounts existed.
	diskUnusable
)

// NewRegistry builds a registry under the user config directory.
//
// A registry that cannot be located is inert rather than fatal, exactly like
// the resolver cache: losing the ability to enumerate accounts must not stop a
// caller who named one explicitly.
func NewRegistry() *Registry {
	dir, err := os.UserConfigDir()
	if err != nil {
		return &Registry{}
	}
	return &Registry{path: filepath.Join(dir, "trello-cli", "accounts.json")}
}

// Path reports the on-disk location, or empty when the registry is inert.
func (r *Registry) Path() string {
	if r == nil {
		return ""
	}
	return r.path
}

// List returns the known account names, sorted.
func (r *Registry) List() []string {
	if r == nil || r.path == "" {
		return nil
	}
	r.load()
	out := append([]string(nil), r.data.Accounts...)
	sort.Strings(out)
	return out
}

// Default returns the stored default account name, if any.
func (r *Registry) Default() string {
	if r == nil || r.path == "" {
		return ""
	}
	r.load()
	return r.data.Default
}

// Has reports whether name is registered.
func (r *Registry) Has(name string) bool {
	for _, a := range r.List() {
		if a == name {
			return true
		}
	}
	return false
}

// NoOldEntry reports whether name is known to have no item from an older
// trello-cli.
func (r *Registry) NoOldEntry(name string) bool {
	if r == nil || r.path == "" {
		return false
	}
	r.load()
	return slices.Contains(r.data.NoOldEntry, name)
}

// OldEntryUnaccounted reports whether removing name must say that an item from
// an older trello-cli may remain. That is so for a registered name without a
// mark, and for an unregistered one when the names that existed are unknown,
// unless it was already reported and forgotten.
func (r *Registry) OldEntryUnaccounted(goos, name string) bool {
	if r == nil || r.path == "" {
		return false
	}
	if r.Has(name) {
		return !r.NoOldEntry(name)
	}
	// Not remembered as reported: an older version may register the other
	// spelling after an earlier report.
	if r.OtherSpelling(goos, name) != "" {
		return true
	}
	return r.old.NamesLost && !slices.Contains(r.old.Forgotten, name)
}

// OtherSpelling returns, on Windows, a registered account that differs from the
// unregistered name only in case and may have an old item. Older versions'
// targets ignored case there, so removing "work" must not pass over the item
// stored for "Work". The current items of the two are separate.
func (r *Registry) OtherSpelling(goos, name string) string {
	if platform(goos) != "windows" || r.Has(name) {
		return ""
	}
	for _, other := range r.List() {
		if strings.EqualFold(other, name) && !r.NoOldEntry(other) {
			return other
		}
	}
	return ""
}

// HasOtherSpelling reports whether a registered account differs from name only
// in case.
func (r *Registry) HasOtherSpelling(name string) bool {
	return slices.ContainsFunc(r.List(), func(other string) bool {
		return other != name && strings.EqualFold(other, name)
	})
}

// Add registers an account, and makes it the default when it is the first one.
func (r *Registry) Add(name string) error {
	return r.add(name, "")
}

// AddNoOldEntry registers an account and records that it has no old item. The
// record is withheld when the file cannot be trusted, or already lists the name
// without it.
func (r *Registry) AddNoOldEntry(name string) error {
	return r.add(name, name)
}

func (r *Registry) add(name, mark string) error {
	if r == nil || r.path == "" {
		return nil
	}
	r.load()
	delete(r.removed, name)
	if !r.Has(name) {
		r.data.Accounts = append(r.data.Accounts, name)
	}
	// The first account becomes the default, so a single-account user never
	// has to think about accounts at all.
	if r.data.Default == "" {
		r.data.Default = name
	}
	return r.save(mark)
}

// RemoveKeepingOldEntry removes an account for which an older trello-cli may
// still have an item, so that a later login cannot mark the name.
func (r *Registry) RemoveKeepingOldEntry(name string) error {
	if r == nil || r.path == "" {
		return nil
	}
	r.load()
	if !slices.Contains(r.old.Forgotten, name) {
		r.old.Forgotten = append(r.old.Forgotten, name)
	}
	return r.Remove(name)
}

// Remove deregisters an account and clears the default if it pointed there.
func (r *Registry) Remove(name string) error {
	if r == nil || r.path == "" {
		return nil
	}
	r.load()
	kept := r.data.Accounts[:0]
	for _, a := range r.data.Accounts {
		if a != name {
			kept = append(kept, a)
		}
	}
	r.data.Accounts = kept
	if r.removed == nil {
		r.removed = map[string]bool{}
	}
	r.removed[name] = true
	if r.data.Default == name {
		r.data.Default = ""
		// Falling back to the only remaining account keeps the tool usable
		// without a second command.
		if len(r.data.Accounts) == 1 {
			r.data.Default = r.data.Accounts[0]
		}
	}
	return r.save("")
}

// SetDefault records which account is used when none is named.
func (r *Registry) SetDefault(name string) error {
	if r == nil || r.path == "" {
		return errx.Internal("no config directory is available to store a default account")
	}
	r.load()
	if !r.Has(name) {
		return errx.NotFound("account", name, candidateAccounts(r.List()))
	}
	r.data.Default = name
	return r.save("")
}

func candidateAccounts(names []string) []errx.Candidate {
	out := make([]errx.Candidate, 0, len(names))
	for _, n := range names {
		out = append(out, errx.Candidate{ID: n, Name: n, Kind: "account"})
	}
	return out
}

func (r *Registry) readDisk() (registryFile, diskState) {
	raw, err := os.ReadFile(r.path)
	if errors.Is(err, fs.ErrNotExist) {
		return registryFile{}, diskAbsent
	}
	if err != nil {
		return registryFile{}, diskUnusable
	}
	var onDisk registryFile
	if json.Unmarshal(raw, &onDisk) != nil || onDisk.Version != registryVersion {
		return registryFile{}, diskUnusable
	}
	return onDisk, diskParsed
}

// merge folds in any account another invocation added since this one loaded.
// Removals are this invocation's intent and are not undone.
func (r *Registry) merge(onDisk registryFile) {
	known := make(map[string]bool, len(r.data.Accounts))
	for _, a := range r.data.Accounts {
		known[a] = true
	}
	for _, a := range onDisk.Accounts {
		// removed holds names this invocation deliberately dropped, so a
		// concurrent writer's copy does not resurrect them.
		if !known[a] && !r.removed[a] {
			r.data.Accounts = append(r.data.Accounts, a)
		}
	}
	if r.data.Default == "" && onDisk.Default != "" && !r.removed[onDisk.Default] {
		r.data.Default = onDisk.Default
	}
}

// oldEntryMarks is the list to write: what the disk says, plus the mark this
// write asks for, minus removals. The copy loaded earlier is deliberately not
// consulted, since another invocation may have withdrawn a mark since.
func (r *Registry) oldEntryMarks(onDisk registryFile, state diskState, mark string) []string {
	marked := make(map[string]bool, len(onDisk.NoOldEntry)+1)
	for _, name := range onDisk.NoOldEntry {
		marked[name] = true
	}
	trusted := state != diskUnusable && !r.old.NamesLost
	if mark != "" && trusted && !containsFold(onDisk.Accounts, mark) &&
		!containsFold(r.old.Forgotten, mark) {
		marked[mark] = true
	}
	var out []string
	for _, name := range r.data.Accounts {
		if marked[name] && !r.removed[name] {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func (r *Registry) load() {
	if r.loaded {
		return
	}
	r.loaded = true
	r.data = registryFile{Version: registryVersion}
	onDisk, state := r.readDisk()
	if state == diskParsed {
		r.data = onDisk
	}
	old, oldState := r.readOldEntries()
	r.old = old
	if state == diskUnusable || oldState == diskUnusable {
		r.old.NamesLost = true
	}
}

// save merges with whatever is on disk, then writes atomically.
//
// Atomic rename alone prevents a torn file, not a lost update: two logins that
// both load an empty registry would each write only their own account, and the
// second would erase the first. That is not a cache miss — the keychain entry
// survives while the name vanishes, so `auth list` hides it and the sole-account
// rung silently starts selecting a different workspace. Merging on write is
// what makes concurrent logins safe.
func (r *Registry) save(mark string) error {
	dir := filepath.Dir(r.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errx.Internal("create %s: %v", dir, err)
	}
	// Merge and write under one lock. Merging alone still loses an update,
	// because the merge is itself a read followed by a write.
	var writeErr error
	lockErr := lockfile.With(r.path, func() error {
		onDisk, state := r.readDisk()
		old, oldState := r.readOldEntries()
		r.merge(onDisk)
		r.mergeOldEntries(old)
		if state == diskUnusable || oldState == diskUnusable {
			r.old.NamesLost = true
		}
		r.data.NoOldEntry = r.oldEntryMarks(onDisk, state, mark)
		r.data.Version = registryVersion
		// The record goes first: replacing a damaged registry before the loss
		// is recorded would leave a clean file behind after a crash.
		if writeErr = r.writeOldEntries(dir); writeErr == nil {
			writeErr = writeJSON(dir, r.path, "account registry", r.data)
		}
		return nil
	})
	if lockErr != nil {
		return errx.Internal("lock account registry: %v", lockErr)
	}
	return writeErr
}

// writeJSON replaces path atomically with value. what names the file in errors.
func writeJSON(dir, path, what string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return errx.Internal("encode %s: %v", what, err)
	}
	tmp, err := os.CreateTemp(dir, ".accounts-*.tmp")
	if err != nil {
		return errx.Internal("create temp file: %v", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return errx.Internal("write %s: %v", what, err)
	}
	if err := tmp.Close(); err != nil {
		return errx.Internal("close %s: %v", what, err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return errx.Internal("chmod %s: %v", what, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return errx.Internal("replace %s: %v", what, err)
	}
	return nil
}
