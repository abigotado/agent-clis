package auth

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

// writeRegistry puts content where NewRegistry will read it.
func writeRegistry(t *testing.T, content string) {
	t.Helper()
	path := NewRegistry().Path()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write registry: %v", err)
	}
}

// writeRecord puts content in the old-entry record next to the registry.
func writeRecord(t *testing.T, content string) {
	t.Helper()
	path := filepath.Join(filepath.Dir(NewRegistry().Path()), "old-entries.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write record: %v", err)
	}
}

// An older binary rewrites the registry without the fields it does not know,
// and never touches the record.
func TestOldEntryRecordSurvivesAnOlderRewrite(t *testing.T) {
	tests := []struct {
		name string
		seed string
		run  func() error
		// name the later login uses.
		later string
	}{
		{
			name:  "a forgotten name stays unmarked",
			seed:  `{"version":1,"accounts":["work"]}`,
			run:   func() error { return NewRegistry().RemoveKeepingOldEntry("work") },
			later: "work",
		},
		{
			name:  "lost names stay lost",
			seed:  "not json",
			run:   func() error { return NewRegistry().Add("work") },
			later: "home",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolateConfigDir(t)
			writeRegistry(t, tt.seed)
			if err := tt.run(); err != nil {
				t.Fatalf("run: %v", err)
			}
			writeRegistry(t, `{"version":1,"accounts":[]}`)

			if err := NewRegistry().AddNoOldEntry(tt.later); err != nil {
				t.Fatalf("AddNoOldEntry: %v", err)
			}
			if NewRegistry().NoOldEntry(tt.later) {
				t.Errorf("%s was marked", tt.later)
			}
		})
	}
}

func TestUntrustedOldEntryRecordNeverYieldsAMark(t *testing.T) {
	tests := []struct {
		name   string
		record string
	}{
		{"not json", "not json"},
		{"truncated", `{"version":1,"forgotten":[`},
		{"another version", `{"version":2}`},
		{"an unknown field", `{"version":1,"extra":true}`},
		{"trailing data", `{"version":1} {}`},
		{"empty file", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolateConfigDir(t)
			writeRegistry(t, `{"version":1,"accounts":[]}`)
			writeRecord(t, tt.record)

			// The second login would mark its name had the record been
			// rewritten clean by the first.
			for _, name := range []string{"first", "second"} {
				if err := NewRegistry().AddNoOldEntry(name); err != nil {
					t.Fatalf("AddNoOldEntry(%s): %v", name, err)
				}
			}
			if got := marksOnDisk(t); len(got) != 0 {
				t.Errorf("noOldEntry = %v, want none", got)
			}
			raw, err := os.ReadFile(filepath.Join(filepath.Dir(NewRegistry().Path()), "old-entries.json"))
			if err != nil {
				t.Fatalf("read record: %v", err)
			}
			var record struct {
				NamesLost bool `json:"namesLost"`
			}
			if err := json.Unmarshal(raw, &record); err != nil || !record.NamesLost {
				t.Errorf("record = %s (%v), want one that says names were lost", raw, err)
			}
		})
	}
}

// marksOnDisk reads the noOldEntry list as another invocation would.
func marksOnDisk(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(NewRegistry().Path())
	if err != nil {
		t.Fatalf("read registry: %v", err)
	}
	var file struct {
		NoOldEntry []string `json:"noOldEntry"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse registry: %v", err)
	}
	return file.NoOldEntry
}

func TestRegistryNoOldEntryMarks(t *testing.T) {
	const (
		oldFormat = `{"version":1,"default":"work","accounts":["work"]}`
		marked    = `{"version":1,"default":"work","accounts":["home","work"],"noOldEntry":["home","work"]}`
	)
	login := func(name string) func(*Registry) error {
		return func(r *Registry) error { return r.AddNoOldEntry(name) }
	}

	tests := []struct {
		name string
		// seed is the file before the registry is built; empty means none.
		seed string
		run  func(*Registry) error
		want []string
	}{
		{name: "first login without a file is marked", run: login("work"), want: []string{"work"}},
		{name: "a name new to a readable file is marked", seed: oldFormat, run: login("home"), want: []string{"home"}},
		{name: "a name the older format already lists is not marked", seed: oldFormat, run: login("work")},
		{name: "a name listed in another case is not marked", seed: `{"version":1,"accounts":["Work"]}`, run: login("work")},
		{
			name: "a name forgotten in another case is not marked",
			seed: `{"version":1,"accounts":["Work"]}`,
			run: func(*Registry) error {
				if err := NewRegistry().RemoveKeepingOldEntry("Work"); err != nil {
					return err
				}
				return NewRegistry().AddNoOldEntry("work")
			},
		},
		{name: "a marked name stays marked on another login", seed: marked, run: login("work"), want: []string{"home", "work"}},
		{name: "a garbage file never yields a mark", seed: "not json", run: login("work")},
		{name: "a truncated file never yields a mark", seed: `{"version":1,"accounts":[`, run: login("work")},
		{name: "a file of another version never yields a mark", seed: `{"version":2,"accounts":[]}`, run: login("work")},
		{name: "plain registration never marks", run: func(r *Registry) error { return r.Add("work") }},
		{name: "registering another name keeps the marks", seed: marked, run: func(r *Registry) error { return r.Add("new") }, want: []string{"home", "work"}},
		{name: "setting the default keeps the marks", seed: marked, run: func(r *Registry) error { return r.SetDefault("home") }, want: []string{"home", "work"}},
		{name: "removing a name drops only its mark", seed: marked, run: func(r *Registry) error { return r.Remove("work") }, want: []string{"home"}},
		{
			name: "a removed name registered again without a login is unmarked",
			seed: marked,
			run: func(r *Registry) error {
				if err := r.Remove("work"); err != nil {
					return err
				}
				return r.Add("work")
			},
			want: []string{"home"},
		},
		{
			name: "a name forgotten with an old item is never marked again",
			seed: oldFormat,
			run: func(*Registry) error {
				if err := NewRegistry().RemoveKeepingOldEntry("work"); err != nil {
					return err
				}
				if err := NewRegistry().AddNoOldEntry("home"); err != nil {
					return err
				}
				return NewRegistry().AddNoOldEntry("work")
			},
			want: []string{"home"},
		},
		{
			name: "the same instance does not mark a name it just forgot",
			seed: oldFormat,
			run: func(r *Registry) error {
				if err := r.RemoveKeepingOldEntry("work"); err != nil {
					return err
				}
				return r.AddNoOldEntry("work")
			},
		},
		{
			name: "nothing is marked after a damaged file was replaced",
			seed: "not json",
			run: func(*Registry) error {
				if err := NewRegistry().AddNoOldEntry("work"); err != nil {
					return err
				}
				return NewRegistry().AddNoOldEntry("home")
			},
		},
		{
			name: "lost names stay lost across a removal",
			seed: `{"version":9}`,
			run: func(*Registry) error {
				if err := NewRegistry().Add("work"); err != nil {
					return err
				}
				if err := NewRegistry().Remove("work"); err != nil {
					return err
				}
				return NewRegistry().AddNoOldEntry("home")
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolateConfigDir(t)
			if tt.seed != "" {
				writeRegistry(t, tt.seed)
			}
			if err := tt.run(NewRegistry()); err != nil {
				t.Fatalf("run: %v", err)
			}
			if got := marksOnDisk(t); !slices.Equal(got, tt.want) {
				t.Errorf("noOldEntry = %v, want %v", got, tt.want)
			}
			reread := NewRegistry()
			for _, name := range reread.List() {
				if got, want := reread.NoOldEntry(name), slices.Contains(tt.want, name); got != want {
					t.Errorf("NoOldEntry(%s) = %v, want %v", name, got, want)
				}
			}
		})
	}
}

// Another invocation can change the file between this one's read and write.
func TestRegistryMarksFollowTheFileNotTheLoadedCopy(t *testing.T) {
	tests := []struct {
		name  string
		start string
		later string
		// record is the sidecar written since loading; empty means none.
		record string
		run    func(*Registry) error
	}{
		{
			name:  "a mark withdrawn since loading is not restored",
			start: `{"version":1,"accounts":["work"],"noOldEntry":["work"]}`,
			later: `{"version":1,"accounts":["work"]}`,
			run:   func(r *Registry) error { return r.Add("home") },
		},
		{
			name:  "a name registered since loading without a mark is not marked",
			start: `{"version":1,"accounts":[]}`,
			later: `{"version":1,"accounts":["work"]}`,
			run:   func(r *Registry) error { return r.AddNoOldEntry("work") },
		},
		{
			name:   "a name forgotten since loading is not marked",
			start:  `{"version":1,"accounts":[]}`,
			later:  `{"version":1,"accounts":[]}`,
			record: `{"version":1,"forgotten":["work"]}`,
			run:    func(r *Registry) error { return r.AddNoOldEntry("work") },
		},
		{
			name:   "names lost since loading stop marking",
			start:  `{"version":1,"accounts":[]}`,
			later:  `{"version":1,"accounts":[]}`,
			record: `{"version":1,"namesLost":true}`,
			run:    func(r *Registry) error { return r.AddNoOldEntry("work") },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolateConfigDir(t)
			writeRegistry(t, tt.start)
			reg := NewRegistry()
			reg.List() // load the earlier snapshot
			writeRegistry(t, tt.later)
			if tt.record != "" {
				writeRecord(t, tt.record)
			}

			if err := tt.run(reg); err != nil {
				t.Fatalf("run: %v", err)
			}
			if got := marksOnDisk(t); len(got) != 0 {
				t.Errorf("noOldEntry = %v, want none", got)
			}
		})
	}
}

func TestUnreadableRegistryNeverYieldsAMark(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("file permissions cannot make the registry unreadable here")
	}
	isolateConfigDir(t)
	writeRegistry(t, `{"version":1,"accounts":["work"]}`)
	if err := os.Chmod(NewRegistry().Path(), 0); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	if err := NewRegistry().AddNoOldEntry("work"); err != nil {
		t.Fatalf("AddNoOldEntry: %v", err)
	}
	if got := marksOnDisk(t); len(got) != 0 {
		t.Errorf("noOldEntry = %v, want none", got)
	}
}

func TestMayKeepOldEntry(t *testing.T) {
	tests := []struct {
		name string
		goos string
		want bool
	}{
		{"linux names items differently", "linux", true},
		{"windows names items differently", "windows", true},
		{"darwin kept the item names", "darwin", false},
		{"unsupported platform stored nothing", "freebsd", false},
		{"empty means the running platform", "", runtime.GOOS == "linux" || runtime.GOOS == "windows"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := MayKeepOldEntry(tt.goos); got != tt.want {
				t.Errorf("MayKeepOldEntry(%q) = %v, want %v", tt.goos, got, tt.want)
			}
		})
	}
}

func TestResolveReportsARegisteredAccountWithNothingStored(t *testing.T) {
	const (
		login = "run 'trello-cli auth login --account work'"
		linux = "unlock the keyring and retry; if it still fails, run 'trello-cli auth login --account work'"
	)
	tests := []struct {
		name    string
		goos    string
		account string
		env     map[string]string
		hint    string
	}{
		{name: "named by flag", goos: "darwin", account: "work", hint: login},
		{name: "named by environment", goos: "windows", env: map[string]string{EnvAccount: "work"}, hint: login},
		{name: "reached as the stored default", goos: "darwin", hint: login},
		{name: "linux suggests unlocking first", goos: "linux", account: "work", hint: linux},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolateConfigDir(t)
			reg := NewRegistry()
			if err := reg.Add("work"); err != nil {
				t.Fatalf("Add: %v", err)
			}
			f := newFixture(tt.goos)
			_, err := Resolver{
				Lookup:   env(tt.env),
				Store:    f.store,
				Registry: reg,
				Account:  tt.account,
				GOOS:     tt.goos,
			}.Resolve(context.Background())
			assertContract(t, err, "KEYRING_RELOGIN_REQUIRED", 5, tt.hint)
		})
	}
}
