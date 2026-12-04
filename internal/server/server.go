package server

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"

	"coreslice/internal/apfs"
	"coreslice/internal/cleaner"
	"coreslice/internal/scanner"
	"coreslice/internal/smart"
)

type Server struct {
	engine      *scanner.Engine
	webFS       fs.FS
	mu          sync.RWMutex
	lastAPFS    *apfs.ContainerReport
	sessionLog  []cleaner.BatchOutcome
}

func New(engine *scanner.Engine, webFS fs.FS) *Server {
	s := &Server{
		engine: engine,
		webFS:  webFS,
	}
	// Initial APFS inspection
	if rep, err := apfs.Inspect(); err == nil {
		s.lastAPFS = rep
	}
	return s
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/scan/start", s.handleScanStart)
	mux.HandleFunc("/api/overview", s.handleOverview)
	mux.HandleFunc("/api/tree", s.handleTree)
	mux.HandleFunc("/api/large-files", s.handleLargeFiles)
	mux.HandleFunc("/api/clean", s.handleClean)
	mux.HandleFunc("/api/trash/empty", s.handleEmptyTrash)
	mux.HandleFunc("/api/reveal", s.handleReveal)
	mux.HandleFunc("/api/open-storage-settings", s.handleOpenStorageSettings)

	// Serve frontend assets
	fileServer := http.FileServer(http.FS(s.webFS))
	mux.Handle("/", fileServer)

	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) refreshAPFS() *apfs.ContainerReport {
	rep, err := apfs.Inspect()
	if err == nil && rep != nil {
		s.mu.Lock()
		s.lastAPFS = rep
		s.mu.Unlock()
		return rep
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastAPFS
}

func (s *Server) getCachedAPFS() *apfs.ContainerReport {
	s.mu.RLock()
	c := s.lastAPFS
	s.mu.RUnlock()
	if c != nil {
		return c
	}
	return s.refreshAPFS()
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	prog := s.engine.GetProgress()
	container := s.getCachedAPFS()
	writeJSON(w, http.StatusOK, map[string]any{
		"progress":  prog,
		"container": container,
		"hasResult": s.engine.GetResult() != nil,
	})
}

func (s *Server) handleScanStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	go s.refreshAPFS()
	started := s.engine.TriggerScanAsync()
	writeJSON(w, http.StatusOK, map[string]any{
		"started":  started,
		"progress": s.engine.GetProgress(),
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("refreshDisk") == "1" {
		s.refreshAPFS()
	}
	container := s.getCachedAPFS()
	res := s.engine.GetResult()
	prog := s.engine.GetProgress()

	var analysis *smart.AnalysisReport
	var scanSummary map[string]any
	if res != nil {
		analysis = smart.BuildAnalysis(res, container)
		scanSummary = map[string]any{
			"totalAllocBytes":   res.TotalAllocBytes,
			"totalLogicalBytes": res.TotalLogicalBytes,
			"totalFiles":        res.TotalFiles,
			"totalDirs":         res.TotalDirs,
			"permDeniedCount":   res.PermDeniedCount,
			"permDeniedPaths":   res.PermDeniedPaths,
			"durationMs":        res.DurationMs,
			"completedAt":       res.CompletedAt,
		}
	}

	home, _ := os.UserHomeDir()
	s.mu.RLock()
	history := s.sessionLog
	s.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"homeDir":    home,
		"progress":   prog,
		"container":  container,
		"scan":       scanSummary,
		"analysis":   analysis,
		"sessionLog": history,
	})
}

type treeChildEntry struct {
	Name         string `json:"name"`
	Path         string `json:"path"`
	Kind         string `json:"kind"` // "dir" | "file"
	AllocBytes   int64  `json:"allocBytes"`
	LogicalBytes int64  `json:"logicalBytes"`
	FileCount    int64  `json:"fileCount"`
	ModTime      int64  `json:"modTime"`
	PermDenied   bool   `json:"permDenied,omitempty"`
	Removable    bool   `json:"removable"`
}

func (s *Server) handleTree(w http.ResponseWriter, r *http.Request) {
	res := s.engine.GetResult()
	if res == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "scan not ready yet"})
		return
	}

	reqPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if reqPath == "" {
		reqPath = "/"
	} else {
		reqPath = filepath.Clean(reqPath)
	}

	node, ok := res.ByPath[reqPath]
	if !ok {
		// Fallback live stat for small leaf directories below the 256 KB index threshold
		liveItems, totalBytes, err := readLeafDirOnDemand(reqPath)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "directory not found in scan index: " + reqPath})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"path":         reqPath,
			"name":         filepath.Base(reqPath),
			"allocBytes":   totalBytes,
			"logicalBytes": totalBytes,
			"fileCount":    len(liveItems),
			"breadcrumbs":  buildBreadcrumbs(reqPath),
			"entries":      liveItems,
		})
		return
	}

	entries := make([]treeChildEntry, 0, len(node.Children)+len(node.TopFiles))
	for _, ch := range node.Children {
		_, err := cleaner.ValidateRemovablePath(ch.Path)
		entries = append(entries, treeChildEntry{
			Name:         ch.Name,
			Path:         ch.Path,
			Kind:         "dir",
			AllocBytes:   ch.AllocBytes,
			LogicalBytes: ch.LogicalBytes,
			FileCount:    ch.FileCount,
			ModTime:      ch.ModTime,
			PermDenied:   ch.PermDenied,
			Removable:    err == nil,
		})
	}
	for _, f := range node.TopFiles {
		_, err := cleaner.ValidateRemovablePath(f.Path)
		entries = append(entries, treeChildEntry{
			Name:         f.Name,
			Path:         f.Path,
			Kind:         "file",
			AllocBytes:   f.AllocBytes,
			LogicalBytes: f.LogicalBytes,
			FileCount:    1,
			ModTime:      f.ModTime,
			Removable:    err == nil,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].AllocBytes > entries[j].AllocBytes
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"path":         node.Path,
		"name":         node.Name,
		"allocBytes":   node.AllocBytes,
		"logicalBytes": node.LogicalBytes,
		"fileCount":    node.FileCount,
		"dirCount":     node.DirCount,
		"permDenied":   node.PermDenied,
		"breadcrumbs":  buildBreadcrumbs(node.Path),
		"entries":      entries,
	})
}

func readLeafDirOnDemand(dirPath string) ([]treeChildEntry, int64, error) {
	list, err := os.ReadDir(dirPath)
	if err != nil {
		return nil, 0, err
	}
	var items []treeChildEntry
	var sum int64
	for _, d := range list {
		full := filepath.Join(dirPath, d.Name())
		var st syscall.Stat_t
		if err := syscall.Lstat(full, &st); err != nil {
			continue
		}
		kind := "file"
		alloc := st.Blocks * 512
		if d.IsDir() {
			kind = "dir"
			alloc = cleaner.MeasureAllocBytes(full)
		}
		sum += alloc
		_, remErr := cleaner.ValidateRemovablePath(full)
		items = append(items, treeChildEntry{
			Name:         d.Name(),
			Path:         full,
			Kind:         kind,
			AllocBytes:   alloc,
			LogicalBytes: st.Size,
			FileCount:    1,
			ModTime:      st.Mtimespec.Sec,
			Removable:    remErr == nil,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].AllocBytes > items[j].AllocBytes
	})
	return items, sum, nil
}

type crumb struct {
	Label string `json:"label"`
	Path  string `json:"path"`
}

func buildBreadcrumbs(cleanPath string) []crumb {
	crumbs := []crumb{{Label: "Macintosh HD - Data", Path: "/"}}
	if cleanPath == "/" || cleanPath == "" {
		return crumbs
	}
	parts := strings.Split(strings.TrimPrefix(cleanPath, "/"), "/")
	acc := ""
	for _, p := range parts {
		if p == "" {
			continue
		}
		acc += "/" + p
		crumbs = append(crumbs, crumb{Label: p, Path: acc})
	}
	return crumbs
}

func (s *Server) handleLargeFiles(w http.ResponseWriter, r *http.Request) {
	res := s.engine.GetResult()
	if res == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "scan not ready yet"})
		return
	}
	type enrichedFile struct {
		scanner.FileEntry
		Category  string `json:"category"`
		Removable bool   `json:"removable"`
	}
	out := make([]enrichedFile, 0, len(res.LargeFiles))
	for _, f := range res.LargeFiles {
		_, err := cleaner.ValidateRemovablePath(f.Path)
		out = append(out, enrichedFile{
			FileEntry: f,
			Category:  classifyFileExt(f.Ext, f.Path),
			Removable: err == nil,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"files": out,
	})
}

func classifyFileExt(ext, fullPath string) string {
	switch ext {
	case ".mp4", ".mov", ".mkv", ".webm", ".avi", ".m4v":
		return "video"
	case ".dmg", ".pkg", ".iso", ".ipsw":
		return "installer"
	case ".zip", ".tar", ".gz", ".tgz", ".xz", ".7z", ".rar", ".zst":
		return "archive"
	case ".gguf", ".safetensors", ".pt", ".pth", ".onnx", ".bin", ".mlx":
		return "ai_model"
	case ".raw", ".qcow2", ".vmdk", ".vdi", ".img", ".sparseimage":
		return "vm_disk"
	case ".db", ".sqlite", ".sqlite3", ".wal", ".realm", ".parquet":
		return "database"
	case ".mp3", ".wav", ".flac", ".m4a", ".aac":
		return "audio"
	default:
		if strings.HasPrefix(fullPath, "/Applications/") {
			return "app_binary"
		}
		return "other"
	}
}

func (s *Server) handleClean(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Paths     []string `json:"paths"`
		Permanent bool     `json:"permanent"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request JSON"})
		return
	}
	if len(req.Paths) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no paths selected"})
		return
	}

	var outcome *cleaner.BatchOutcome
	var err error
	if req.Permanent {
		outcome, err = cleaner.DeletePermanently(req.Paths)
	} else {
		outcome, err = cleaner.MoveToTrash(req.Paths)
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	for _, item := range outcome.Succeeded {
		s.engine.SubtractRemovedPath(item.Path, item.Bytes)
	}

	if len(outcome.Succeeded) > 0 {
		s.mu.Lock()
		s.sessionLog = append([]cleaner.BatchOutcome{*outcome}, s.sessionLog...)
		if len(s.sessionLog) > 25 {
			s.sessionLog = s.sessionLog[:25]
		}
		s.mu.Unlock()
	}

	container := s.refreshAPFS()
	writeJSON(w, http.StatusOK, map[string]any{
		"outcome":   outcome,
		"container": container,
	})
}

func (s *Server) handleEmptyTrash(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	outcome, err := cleaner.EmptyTrash()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if len(outcome.Succeeded) > 0 {
		s.mu.Lock()
		s.sessionLog = append([]cleaner.BatchOutcome{*outcome}, s.sessionLog...)
		s.mu.Unlock()
	}
	container := s.refreshAPFS()
	writeJSON(w, http.StatusOK, map[string]any{
		"outcome":   outcome,
		"container": container,
	})
}

func (s *Server) handleReveal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if err := cleaner.RevealInFinder(req.Path); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleOpenStorageSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if err := cleaner.OpenMacOSStorageSettings(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
