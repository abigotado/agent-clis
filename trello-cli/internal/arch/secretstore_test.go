package arch_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const secretstorePackage = "github.com/abigotado/agent-clis/core/secretstore"

// forbiddenStores are the credential backends this module replaced.
var forbiddenStores = []string{"github.com/zalando/go-keyring", "github.com/danieljoos/wincred"}

func isUnder(pkg, root string) bool { return pkg == root || strings.HasPrefix(pkg, root+"/") }

// listed is one package of a production build.
type listed struct {
	cgoFiles []string
	imports  []string
}

// buildGraph lists every package of the production build for the target. Build
// constraints are evaluated by go list, so the answer does not depend on the
// host or on a C toolchain.
func buildGraph(t *testing.T, goos, cgo string) map[string]listed {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", "-f",
		`{{.ImportPath}}|{{join .CgoFiles " "}}|{{join .Imports " "}}`, module+"/...")
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=arm64", "CGO_ENABLED="+cgo, "GOFLAGS=", "GOWORK=off")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list for %s cgo=%s: %v\n%s", goos, cgo, err, stderr.String())
	}
	graph := map[string]listed{}
	for line := range strings.Lines(string(out)) {
		parts := strings.Split(strings.TrimRight(line, "\n"), "|")
		if len(parts) != 3 {
			t.Fatalf("unexpected go list line %q", line)
		}
		graph[parts[0]] = listed{cgoFiles: strings.Fields(parts[1]), imports: strings.Fields(parts[2])}
	}
	if _, ok := graph[module+"/internal/auth"]; !ok {
		t.Fatalf("import graph for %s cgo=%s lacks internal/auth", goos, cgo)
	}
	return graph
}

func TestCredentialStorageGoesThroughSecretstore(t *testing.T) {
	// The command imports core only to disable core dumps.
	allowed := []string{module + "/internal/auth", module + "/cmd/trello-cli"}
	targets := []struct{ name, goos, cgo string }{
		{"darwin with cgo", "darwin", "1"},
		{"darwin without cgo", "darwin", "0"},
		{"linux with cgo", "linux", "1"},
		{"linux without cgo", "linux", "0"},
		{"windows with cgo", "windows", "1"},
		{"windows without cgo", "windows", "0"},
	}
	for _, target := range targets {
		t.Run(target.name, func(t *testing.T) {
			graph := buildGraph(t, target.goos, target.cgo)
			if !slices.Contains(graph[module+"/internal/auth"].imports, secretstorePackage) {
				t.Error("internal/auth does not import core/secretstore")
			}
			for pkg, info := range graph {
				for _, bad := range forbiddenStores {
					if isUnder(pkg, bad) {
						t.Errorf("the build depends on %s", pkg)
					}
				}
				if !strings.HasPrefix(pkg, module+"/") {
					continue
				}
				if len(info.cgoFiles) != 0 {
					t.Errorf("%s has cgo files %v; cgo belongs to core/secretstore", pkg, info.cgoFiles)
				}
				if slices.ContainsFunc(info.imports, func(imp string) bool { return isUnder(imp, secretstorePackage) }) &&
					!slices.Contains(allowed, pkg) {
					t.Errorf("%s imports core/secretstore; go through internal/auth", pkg)
				}
			}
		})
	}
}

// go list sees only the files a build selects. A file behind a custom tag or
// for another platform could still bring back an old backend, so every source
// file is parsed too.
func TestNoSourceFileReachesAnotherCredentialBackend(t *testing.T) {
	root := filepath.Join("..", "..")
	parsed := 0
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		parsed++
		inAuth := filepath.Base(filepath.Dir(path)) == "auth" && !strings.HasSuffix(path, "_test.go")
		for _, spec := range file.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			switch {
			case imp == "C":
				t.Errorf("%s uses cgo", path)
			case slices.ContainsFunc(forbiddenStores, func(bad string) bool { return isUnder(imp, bad) }):
				t.Errorf("%s imports %s", path, imp)
			case inAuth && imp == "os/exec":
				t.Errorf("%s runs a subprocess; credentials go through core/secretstore only", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the module: %v", err)
	}
	if parsed == 0 {
		t.Fatal("no source file was checked")
	}
}
