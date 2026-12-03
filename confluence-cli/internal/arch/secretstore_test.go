package arch_test

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const secretstorePackage = "github.com/abigotado/agent-clis/core/secretstore"

// importGraph lists every package of the production build for the target, one
// per line followed by its direct imports. Build constraints are evaluated by
// go list, so the answer does not depend on the host or on a C toolchain.
func importGraph(t *testing.T, goos, cgo string) map[string][]string {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", "-f", `{{.ImportPath}}{{range .Imports}} {{.}}{{end}}`, module+"/...")
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=arm64", "CGO_ENABLED="+cgo, "GOFLAGS=", "GOWORK=off")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list for %s cgo=%s: %v\n%s", goos, cgo, err, stderr.String())
	}
	graph := map[string][]string{}
	for line := range strings.Lines(string(out)) {
		if fields := strings.Fields(line); len(fields) > 0 {
			graph[fields[0]] = fields[1:]
		}
	}
	if _, ok := graph[module+"/internal/auth"]; !ok {
		t.Fatalf("import graph for %s cgo=%s lacks internal/auth", goos, cgo)
	}
	return graph
}

func isSecretstore(pkg string) bool {
	return pkg == secretstorePackage || strings.HasPrefix(pkg, secretstorePackage+"/")
}

// core also has Linux and Windows backends. Linking it there would enable
// credential storage on platforms that must stay unsupported.
func TestSecretstoreIsAbsentOutsideDarwinCgo(t *testing.T) {
	targets := []struct{ name, goos, cgo string }{
		{"linux without cgo", "linux", "0"},
		{"linux with cgo", "linux", "1"},
		{"windows without cgo", "windows", "0"},
		{"windows with cgo", "windows", "1"},
		{"darwin without cgo", "darwin", "0"},
	}
	for _, target := range targets {
		t.Run(target.name, func(t *testing.T) {
			for pkg := range importGraph(t, target.goos, target.cgo) {
				if isSecretstore(pkg) {
					t.Errorf("build depends on %s; import it only from darwin && cgo files", pkg)
				}
			}
		})
	}
}

func TestSecretstoreIsImportedOnlyByAuthAndCommandOnDarwinCgo(t *testing.T) {
	allowed := []string{module + "/internal/auth", module + "/cmd/confluence-cli"}
	graph := importGraph(t, "darwin", "1")
	if !slices.Contains(graph[module+"/internal/auth"], secretstorePackage) {
		t.Error("internal/auth does not import core/secretstore; the native adapter is not built")
	}
	for pkg, imports := range graph {
		if strings.HasPrefix(pkg, module+"/") && !slices.Contains(allowed, pkg) && slices.ContainsFunc(imports, isSecretstore) {
			t.Errorf("%s imports core/secretstore; go through internal/auth", pkg)
		}
	}
}
