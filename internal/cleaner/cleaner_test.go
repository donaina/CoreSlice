package cleaner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateRemovablePathGuardrails(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}

	mustBlock := []string{
		"/",
		"/System",
		"/System/Library/Kernels",
		"/System/Volumes/Data/System/Library/AssetsV2",
		"/Applications",
		"/Library",
		"/Library/Keychains/System.keychain",
		"/Users",
		"/bin/zsh",
		"/usr/bin/git",
		"/private/var/db/dslocal",
		"/private/var/vm/swapfile0",
		home,
		filepath.Join(home, "Desktop"),
		filepath.Join(home, "Documents"),
		filepath.Join(home, "Downloads"),
		filepath.Join(home, "Library"),
		filepath.Join(home, ".Trash"),
		filepath.Join(home, ".ssh"),
		filepath.Join(home, ".ssh/id_ed25519"),
		filepath.Join(home, ".gnupg/secring.gpg"),
		filepath.Join(home, "Library/Keychains/login.keychain-db"),
	}

	for _, p := range mustBlock {
		if _, err := ValidateRemovablePath(p); err == nil {
			t.Errorf("expected path %q to be BLOCKED by safety guardrails, but it was allowed", p)
		}
	}

	mustAllow := []string{
		filepath.Join(home, "Library/Caches/com.example.testcache"),
		filepath.Join(home, "Downloads/old-installer.dmg"),
		filepath.Join(home, "projects/demo/node_modules"),
	}

	for _, p := range mustAllow {
		if _, err := ValidateRemovablePath(p); err != nil {
			t.Errorf("expected safe path %q to be allowed, got error: %v", p, err)
		}
	}
}

func TestDeduplicateSelection(t *testing.T) {
	input := []string{
		"/Users/test/proj/node_modules",
		"/Users/test/proj/node_modules/react",
		"/Users/test/proj",
		"/Users/test/other",
	}
	got := deduplicateSelection(input)
	if len(got) != 2 {
		t.Fatalf("expected 2 deduplicated roots, got %v", got)
	}
}
