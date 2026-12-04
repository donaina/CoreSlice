package cleaner

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type ItemResult struct {
	Path  string `json:"path"`
	Trash string `json:"trashPath,omitempty"`
	Bytes int64  `json:"bytes"`
}

type ItemError struct {
	Path  string `json:"path"`
	Error string `json:"error"`
}

type BatchOutcome struct {
	Mode       string       `json:"mode"` // "trash" | "permanent" | "empty_trash"
	Succeeded  []ItemResult `json:"succeeded"`
	Failed     []ItemError  `json:"failed"`
	TotalBytes int64        `json:"totalBytes"`
}

func ValidateRemovablePath(rawPath string) (string, error) {
	if strings.TrimSpace(rawPath) == "" {
		return "", errors.New("empty path")
	}
	clean := filepath.Clean(rawPath)
	if !filepath.IsAbs(clean) {
		return "", errors.New("path must be absolute")
	}

	blockedExact := map[string]bool{
		"/":            true,
		"/System":      true,
		"/Applications": true,
		"/Library":     true,
		"/Users":       true,
		"/Volumes":     true,
		"/bin":         true,
		"/sbin":        true,
		"/usr":         true,
		"/usr/bin":     true,
		"/usr/lib":     true,
		"/usr/sbin":    true,
		"/usr/local":   true,
		"/opt":         true,
		"/private":     true,
		"/private/var": true,
		"/private/etc": true,
		"/etc":         true,
		"/var":         true,
		"/dev":         true,
		"/cores":       true,
	}
	if blockedExact[clean] {
		return "", fmt.Errorf("protected macOS root directory cannot be deleted: %s", clean)
	}

	blockedPrefixes := []string{
		"/System/",
		"/bin/",
		"/sbin/",
		"/usr/bin/",
		"/usr/lib/",
		"/usr/sbin/",
		"/usr/libexec/",
		"/usr/share/",
		"/private/var/db/",
		"/private/var/vm/",
		"/private/etc/",
		"/Library/Apple/",
		"/Library/Extensions/",
		"/Library/Keychains/",
		"/Library/SystemExtensions/",
	}
	for _, pref := range blockedPrefixes {
		if strings.HasPrefix(clean+"/", pref) || strings.HasPrefix(clean, pref) {
			return "", fmt.Errorf("SIP/system protected path cannot be modified: %s", clean)
		}
	}

	home, _ := os.UserHomeDir()
	if home != "" {
		userAnchors := []string{
			home,
			filepath.Join(home, "Desktop"),
			filepath.Join(home, "Documents"),
			filepath.Join(home, "Downloads"),
			filepath.Join(home, "Library"),
			filepath.Join(home, "Movies"),
			filepath.Join(home, "Music"),
			filepath.Join(home, "Pictures"),
			filepath.Join(home, "Public"),
			filepath.Join(home, ".Trash"),
			filepath.Join(home, ".ssh"),
			filepath.Join(home, ".gnupg"),
			filepath.Join(home, "Library/Keychains"),
			filepath.Join(home, "Library/Application Support"),
			filepath.Join(home, "Library/Caches"),
			filepath.Join(home, "Library/Containers"),
		}
		for _, anchor := range userAnchors {
			if clean == anchor {
				return "", fmt.Errorf("cannot delete top-level user anchor folder %s (select items inside it instead)", clean)
			}
		}

		sensitiveUserPrefixes := []string{
			filepath.Join(home, ".ssh") + "/",
			filepath.Join(home, ".gnupg") + "/",
			filepath.Join(home, "Library/Keychains") + "/",
		}
		for _, sp := range sensitiveUserPrefixes {
			if strings.HasPrefix(clean, sp) {
				return "", fmt.Errorf("security-critical credential path is protected: %s", clean)
			}
		}
	}

	// Prevent self-deletion of the running tool workspace
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		if clean == exe || clean == exeDir {
			return "", errors.New("cannot delete running CoreSlice binary")
		}
	}

	return clean, nil
}

func MeasureAllocBytes(path string) int64 {
	var total int64
	var walk func(p string)
	walk = func(p string) {
		var st syscall.Stat_t
		if err := syscall.Lstat(p, &st); err != nil {
			return
		}
		if (st.Mode & syscall.S_IFMT) == syscall.S_IFDIR {
			entries, err := os.ReadDir(p)
			if err != nil {
				return
			}
			for _, e := range entries {
				walk(filepath.Join(p, e.Name()))
			}
			return
		}
		total += st.Blocks * 512
	}
	walk(path)
	return total
}

func MoveToTrash(paths []string) (*BatchOutcome, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil, errors.New("could not determine user home directory for ~/.Trash")
	}
	trashDir := filepath.Join(home, ".Trash")
	if err := os.MkdirAll(trashDir, 0700); err != nil {
		return nil, fmt.Errorf("unable to access ~/.Trash: %w", err)
	}

	out := &BatchOutcome{Mode: "trash"}
	dedup := deduplicateSelection(paths)

	for _, raw := range dedup {
		clean, err := ValidateRemovablePath(raw)
		if err != nil {
			out.Failed = append(out.Failed, ItemError{Path: raw, Error: err.Error()})
			continue
		}
		if _, err := os.Lstat(clean); err != nil {
			out.Failed = append(out.Failed, ItemError{Path: clean, Error: "file or folder no longer exists"})
			continue
		}

		sz := MeasureAllocBytes(clean)
		dest := uniqueTrashDest(trashDir, filepath.Base(clean))

		if err := os.Rename(clean, dest); err != nil {
			out.Failed = append(out.Failed, ItemError{Path: clean, Error: friendlyOSPermissionError(err)})
			continue
		}

		out.Succeeded = append(out.Succeeded, ItemResult{
			Path:  clean,
			Trash: dest,
			Bytes: sz,
		})
		out.TotalBytes += sz
	}

	return out, nil
}

func DeletePermanently(paths []string) (*BatchOutcome, error) {
	out := &BatchOutcome{Mode: "permanent"}
	dedup := deduplicateSelection(paths)

	for _, raw := range dedup {
		clean, err := ValidateRemovablePath(raw)
		if err != nil {
			out.Failed = append(out.Failed, ItemError{Path: raw, Error: err.Error()})
			continue
		}
		if _, err := os.Lstat(clean); err != nil {
			out.Failed = append(out.Failed, ItemError{Path: clean, Error: "file or folder no longer exists"})
			continue
		}

		sz := MeasureAllocBytes(clean)
		if err := os.RemoveAll(clean); err != nil {
			out.Failed = append(out.Failed, ItemError{Path: clean, Error: friendlyOSPermissionError(err)})
			continue
		}

		out.Succeeded = append(out.Succeeded, ItemResult{
			Path:  clean,
			Bytes: sz,
		})
		out.TotalBytes += sz
	}

	return out, nil
}

func EmptyTrash() (*BatchOutcome, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil, errors.New("could not determine user home directory")
	}
	trashDir := filepath.Join(home, ".Trash")
	entries, err := os.ReadDir(trashDir)
	if err != nil {
		return nil, fmt.Errorf("could not read ~/.Trash: %w", err)
	}

	out := &BatchOutcome{Mode: "empty_trash"}
	for _, e := range entries {
		if e.Name() == ".DS_Store" {
			_ = os.Remove(filepath.Join(trashDir, e.Name()))
			continue
		}
		full := filepath.Join(trashDir, e.Name())
		sz := MeasureAllocBytes(full)
		if err := os.RemoveAll(full); err != nil {
			out.Failed = append(out.Failed, ItemError{Path: full, Error: friendlyOSPermissionError(err)})
			continue
		}
		out.Succeeded = append(out.Succeeded, ItemResult{
			Path:  full,
			Bytes: sz,
		})
		out.TotalBytes += sz
	}

	return out, nil
}

func RevealInFinder(rawPath string) error {
	clean := filepath.Clean(rawPath)
	if !filepath.IsAbs(clean) {
		return errors.New("path must be absolute")
	}
	if _, err := os.Lstat(clean); err != nil {
		return fmt.Errorf("path does not exist: %s", clean)
	}
	return exec.Command("open", "-R", clean).Start()
}

func OpenMacOSStorageSettings() error {
	return exec.Command("open", "x-apple.systempreferences:com.apple.settings.Storage").Start()
}

func uniqueTrashDest(trashDir, baseName string) string {
	candidate := filepath.Join(trashDir, baseName)
	if _, err := os.Lstat(candidate); os.IsNotExist(err) {
		return candidate
	}
	ext := filepath.Ext(baseName)
	stem := strings.TrimSuffix(baseName, ext)
	stamp := time.Now().Format("15-04-05")
	for i := 1; i < 1000; i++ {
		var name string
		if i == 1 {
			name = fmt.Sprintf("%s %s%s", stem, stamp, ext)
		} else {
			name = fmt.Sprintf("%s %s-%d%s", stem, stamp, i, ext)
		}
		cand := filepath.Join(trashDir, name)
		if _, err := os.Lstat(cand); os.IsNotExist(err) {
			return cand
		}
	}
	return filepath.Join(trashDir, fmt.Sprintf("%s-%d%s", stem, time.Now().UnixNano(), ext))
}

// deduplicateSelection drops child paths if an ancestor folder is also selected in the same batch.
func deduplicateSelection(paths []string) []string {
	cleaned := make([]string, 0, len(paths))
	seen := make(map[string]bool)
	for _, p := range paths {
		c := filepath.Clean(strings.TrimSpace(p))
		if c != "" && !seen[c] {
			seen[c] = true
			cleaned = append(cleaned, c)
		}
	}
	var result []string
	for _, c := range cleaned {
		hasSelectedAncestor := false
		curr := c
		for {
			parent := filepath.Dir(curr)
			if parent == curr || parent == "/" || parent == "." {
				break
			}
			if seen[parent] {
				hasSelectedAncestor = true
				break
			}
			curr = parent
		}
		if !hasSelectedAncestor {
			result = append(result, c)
		}
	}
	return result
}

func friendlyOSPermissionError(err error) string {
	if os.IsPermission(err) || strings.Contains(strings.ToLower(err.Error()), "operation not permitted") || strings.Contains(strings.ToLower(err.Error()), "permission denied") {
		return "Permission denied by macOS (owned by root or protected by TCC/SIP). Reveal in Finder to delete with Touch ID/admin password."
	}
	return err.Error()
}
