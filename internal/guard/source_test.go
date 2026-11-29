package guard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const modulePrefix = "karui/enclave/"

// Every edge between the enclave's packages is a decision: the browser holds attest, channel and backendauth to
// shared vectors, so they stay free of the server, and only server and the two commands put the pieces together.
// A new edge that is really wanted goes into this table.
var allowedImports = map[string][]string{
	"internal/apps":        {"internal/relay"},
	"internal/attest":      {},
	"internal/backendauth": {},
	"internal/boot":        {},
	"internal/channel":     {},
	"internal/relay":       {},
	"internal/sessions":    {},
	"internal/web":         {"internal/relay"},
	"internal/server": {
		"internal/apps", "internal/attest", "internal/backendauth", "internal/channel",
		"internal/relay", "internal/sessions", "internal/web",
	},
	"cmd/enclave": {"internal/attest", "internal/boot", "internal/server"},
	"cmd/verify":  {"internal/attest", "internal/channel", "internal/server"},
}

func TestPackagesImportOnlyWhatTheyAreAllowed(t *testing.T) {
	seen := map[string]bool{}
	for _, file := range parseSources(t, false) {
		pkg := file.dir
		seen[pkg] = true
		allowed, known := allowedImports[pkg]
		if !known {
			t.Errorf("%s is a new package; add it to allowedImports with the packages it may import", pkg)
			continue
		}
		for _, imp := range file.ast.Imports {
			importPath, _ := strconv.Unquote(imp.Path.Value)
			target, internal := strings.CutPrefix(importPath, modulePrefix)
			if internal && !slices.Contains(allowed, target) {
				t.Errorf("%s imports %s; %s may import only %v", file.path, target, pkg, allowed)
			}
		}
	}
	for pkg := range allowedImports {
		if !seen[pkg] {
			t.Errorf("allowedImports lists %s, which no longer exists; remove it", pkg)
		}
	}
}

// The same words the app's lint refuses (no-warning-comments): a comment that excuses a shortcut keeps the
// shortcut alive, and the next editor copies it.
var excuse = regexp.MustCompile(`(?i)\b(todo|fixme|hack|xxx|workaround|for now|temporary|quick fix)\b`)

func TestCommentsDoNotExcuseShortcuts(t *testing.T) {
	for _, file := range parseSources(t, true) {
		for _, group := range file.ast.Comments {
			for _, comment := range group.List {
				if word := excuse.FindString(comment.Text); word != "" {
					t.Errorf("%s:%d: a comment says %q; fix the shortcut or report it as open work instead of excusing it", file.path, file.fset.Position(comment.Pos()).Line, word)
				}
			}
		}
	}
}

type source struct {
	path, dir string
	fset      *token.FileSet
	ast       *ast.File
}

func parseSources(t *testing.T, withTests bool) []source {
	t.Helper()
	var sources []source
	for _, root := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, root), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
				return err
			}
			if !withTests && strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, parser.ParseComments|parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(repoRoot, path)
			if err != nil {
				return err
			}
			sources = append(sources, source{path: filepath.ToSlash(rel), dir: filepath.ToSlash(filepath.Dir(rel)), fset: fset, ast: file})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	if len(sources) == 0 {
		t.Fatal("no source files found; the test would pass without checking anything")
	}
	return sources
}
