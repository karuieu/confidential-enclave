// Package guard holds architecture tests that read the enclave's own source.
package guard

import (
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

const repoRoot = "../.."

// README.md is the run book for building and verifying the image. AGENTS.md and claude.md point agents to the
// project rules, which a checkout outside the project folder cannot see. Any other prose next to the code repeats
// what the code says and goes stale.
var allowedMarkdown = map[string]bool{"README.md": true, "AGENTS.md": true, "claude.md": true}

func TestRepoKeepsNoUnlistedMarkdown(t *testing.T) {
	found := 0
	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".md") {
			return nil
		}
		found++
		rel, err := filepath.Rel(repoRoot, path)
		if err != nil {
			return err
		}
		if !allowedMarkdown[filepath.ToSlash(rel)] {
			t.Errorf("%s: no new .md in the enclave; put a trap for the next editor in a comment on the code it concerns, and a description of a system in the Obsidian notes", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
	if found == 0 {
		t.Fatal("no .md files found; the test would pass without checking anything")
	}
}
