package scanner

import (
	"container/heap"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	dataMountPoint     = "/System/Volumes/Data"
	maxWorkers         = 48
	maxSpawnGoroutines = 128
	maxTopFilesPerDir  = 50
	maxGlobalLargeFile = 300
	minIndexedDirBytes = 256 * 1024 // Index dirs >= 256 KB anywhere, plus all dirs up to depth 4
)

type FileEntry struct {
	Name         string `json:"name"`
	Path         string `json:"path"`
	AllocBytes   int64  `json:"allocBytes"`
	LogicalBytes int64  `json:"logicalBytes"`
	ModTime      int64  `json:"modTime"`
	Ext          string `json:"ext"`
}

type DirNode struct {
	Name         string       `json:"name"`
	Path         string       `json:"path"`
	AllocBytes   int64        `json:"allocBytes"`
	LogicalBytes int64        `json:"logicalBytes"`
	FileCount    int64        `json:"fileCount"`
	DirCount     int64        `json:"dirCount"`
	ModTime      int64        `json:"modTime"`
	PermDenied   bool         `json:"permDenied,omitempty"`
	Children     []*DirNode   `json:"-"`
	TopFiles     []FileEntry  `json:"-"`
}

type ArtifactCandidate struct {
	Kind         string `json:"kind"` // node_modules, venv, rust_target, next_cache, dart_tool, gradle, pods, derived_data, build_cache
	Name         string `json:"name"`
	ProjectName  string `json:"projectName"`
	Path         string `json:"path"`
	AllocBytes   int64  `json:"allocBytes"`
	LogicalBytes int64  `json:"logicalBytes"`
	FileCount    int64  `json:"fileCount"`
	ModTime      int64  `json:"modTime"`
}

type Progress struct {
	Running           bool    `json:"running"`
	Phase             string  `json:"phase"`
	FilesScanned      int64   `json:"filesScanned"`
	DirsScanned       int64   `json:"dirsScanned"`
	BytesScanned      int64   `json:"bytesScanned"`
	PermDeniedCount   int64   `json:"permDeniedCount"`
	CurrentPath       string  `json:"currentPath"`
	ElapsedMs         int64   `json:"elapsedMs"`
	LastCompletedUnix int64   `json:"lastCompletedUnix"`
}

type Result struct {
	Root              *DirNode            `json:"-"`
	ByPath            map[string]*DirNode `json:"-"`
	LargeFiles        []FileEntry         `json:"largeFiles"`
	Artifacts         []ArtifactCandidate `json:"artifacts"`
	PermDeniedPaths   []string            `json:"permDeniedPaths"`
	PermDeniedCount   int64               `json:"permDeniedCount"`
	TotalAllocBytes   int64               `json:"totalAllocBytes"`
	TotalLogicalBytes int64               `json:"totalLogicalBytes"`
	TotalFiles        int64               `json:"totalFiles"`
	TotalDirs         int64               `json:"totalDirs"`
	DurationMs        int64               `json:"durationMs"`
	CompletedAt       time.Time           `json:"completedAt"`
}

// min-heap for top N largest files
type fileMinHeap []FileEntry

func (h fileMinHeap) Len() int           { return len(h) }
func (h fileMinHeap) Less(i, j int) bool { return h[i].AllocBytes < h[j].AllocBytes }
func (h fileMinHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *fileMinHeap) Push(x any)        { *h = append(*h, x.(FileEntry)) }
func (h *fileMinHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

type inodeShard struct {
	mu   sync.Mutex
	seen map[uint64]struct{}
}

type Engine struct {
	mu          sync.RWMutex
	running     atomic.Bool
	startedAt   time.Time
	filesCount  atomic.Int64
	dirsCount   atomic.Int64
	bytesCount  atomic.Int64
	permDenied  atomic.Int64
	currentPath atomic.Value // string
	phase       atomic.Value // string
	result      *Result
	firmlinks   []firmlinkPair
}

type firmlinkPair struct {
	dataRel   string // e.g. "System/Library/AssetsV2" or "Users"
	canonical string // e.g. "/System/Library/AssetsV2" or "/Users"
}

func NewEngine() *Engine {
	e := &Engine{
		firmlinks: loadFirmlinks(),
	}
	e.currentPath.Store("")
	e.phase.Store("idle")
	return e
}

func loadFirmlinks() []firmlinkPair {
	// Map top-level single-segment firmlinks + /usr so every parent/child path is strictly consistent (filepath.Dir(child) == parent),
	// while keeping /System/Volumes/Data/System/... explicit so mutable Data-volume OS assets (AssetsV2) are never confused with sealed /System.
	return []firmlinkPair{
		{canonical: "/Users", dataRel: "Users"},
		{canonical: "/Applications", dataRel: "Applications"},
		{canonical: "/Library", dataRel: "Library"},
		{canonical: "/private", dataRel: "private"},
		{canonical: "/opt", dataRel: "opt"},
		{canonical: "/usr", dataRel: "usr"},
		{canonical: "/cores", dataRel: "cores"},
	}
}

func (e *Engine) DataPathToCanonical(physPath string) string {
	if physPath == dataMountPoint {
		return "/"
	}
	rel := strings.TrimPrefix(physPath, dataMountPoint+"/")
	if rel == physPath {
		return physPath
	}
	for _, fl := range e.firmlinks {
		if rel == fl.dataRel {
			return fl.canonical
		}
		if strings.HasPrefix(rel, fl.dataRel+"/") {
			suffix := strings.TrimPrefix(rel, fl.dataRel)
			return fl.canonical + suffix
		}
	}
	return physPath
}

func (e *Engine) GetProgress() Progress {
	running := e.running.Load()
	var elapsed int64
	if running {
		elapsed = time.Since(e.startedAt).Milliseconds()
	} else {
		e.mu.RLock()
		if e.result != nil {
			elapsed = e.result.DurationMs
		}
		e.mu.RUnlock()
	}
	var lastComp int64
	e.mu.RLock()
	if e.result != nil {
		lastComp = e.result.CompletedAt.Unix()
	}
	e.mu.RUnlock()

	cp, _ := e.currentPath.Load().(string)
	ph, _ := e.phase.Load().(string)

	return Progress{
		Running:           running,
		Phase:             ph,
		FilesScanned:      e.filesCount.Load(),
		DirsScanned:       e.dirsCount.Load(),
		BytesScanned:      e.bytesCount.Load(),
		PermDeniedCount:   e.permDenied.Load(),
		CurrentPath:       cp,
		ElapsedMs:         elapsed,
		LastCompletedUnix: lastComp,
	}
}

func (e *Engine) GetResult() *Result {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.result
}

func (e *Engine) TriggerScanAsync() bool {
	if !e.running.CompareAndSwap(false, true) {
		return false
	}
	go func() {
		defer e.running.Store(false)
		e.runFullScan()
	}()
	return true
}

func (e *Engine) RunScanSync() *Result {
	if !e.running.CompareAndSwap(false, true) {
		for e.running.Load() {
			time.Sleep(100 * time.Millisecond)
		}
		return e.GetResult()
	}
	defer e.running.Store(false)
	return e.runFullScan()
}

func classifyArtifactDir(name string, parentCanon string) (string, bool) {
	switch name {
	case "node_modules":
		return "node_modules", true
	case ".venv", "venv":
		return "venv", true
	case ".next":
		return "next_cache", true
	case ".nuxt", ".svelte-kit", ".turbo", ".parcel-cache":
		return "web_build_cache", true
	case ".dart_tool":
		return "dart_tool", true
	case "Pods":
		return "cocoapods", true
	case "DerivedData":
		if strings.Contains(parentCanon, "Xcode") {
			return "derived_data", true
		}
	case "target":
		// Check if Cargo.toml exists in parent
		if _, err := os.Stat(filepath.Join(parentCanon, "Cargo.toml")); err == nil {
			return "rust_target", true
		}
	case "build":
		// Check if pubspec.yaml or build.gradle exists in parent
		if _, err := os.Stat(filepath.Join(parentCanon, "pubspec.yaml")); err == nil {
			return "flutter_build", true
		}
		if _, err := os.Stat(filepath.Join(parentCanon, "build.gradle")); err == nil {
			return "gradle_build", true
		}
	}
	return "", false
}

func (e *Engine) runFullScan() *Result {
	start := time.Now()
	e.startedAt = start
	e.filesCount.Store(0)
	e.dirsCount.Store(0)
	e.bytesCount.Store(0)
	e.permDenied.Store(0)
	e.phase.Store("scanning")

	scanRoot := dataMountPoint
	var rootStat syscall.Stat_t
	if err := syscall.Lstat(scanRoot, &rootStat); err != nil {
		scanRoot = "/"
		_ = syscall.Lstat(scanRoot, &rootStat)
	}
	targetDev := rootStat.Dev

	var shards [32]inodeShard
	for i := range shards {
		shards[i].seen = make(map[uint64]struct{}, 1024)
	}

	var largeMu sync.Mutex
	largeHeap := &fileMinHeap{}
	heap.Init(largeHeap)

	var artMu sync.Mutex
	var artifacts []ArtifactCandidate

	var permMu sync.Mutex
	var permPaths []string

	sem := make(chan struct{}, maxWorkers)
	var activeGoroutines atomic.Int32

	var scanDir func(physPath string, depth int, insideArtifact bool) *DirNode
	scanDir = func(physPath string, depth int, insideArtifact bool) *DirNode {
		canonPath := e.DataPathToCanonical(physPath)
		name := filepath.Base(canonPath)
		if canonPath == "/" {
			name = "Macintosh HD - Data"
		}

		node := &DirNode{
			Name: name,
			Path: canonPath,
		}

		// Acquire worker token ONLY while reading directory entries + statting local entries
		sem <- struct{}{}
		dCount := e.dirsCount.Add(1)
		if dCount%500 == 0 {
			e.currentPath.Store(canonPath)
		}

		dirEntries, err := os.ReadDir(physPath)
		if err != nil && len(dirEntries) == 0 {
			<-sem
			if os.IsPermission(err) {
				node.PermDenied = true
				e.permDenied.Add(1)
				if depth <= 4 {
					permMu.Lock()
					if len(permPaths) < 80 {
						permPaths = append(permPaths, canonPath)
					}
					permMu.Unlock()
				}
			}
			return node
		}

		var subPhys []string
		var localFiles []FileEntry
		var localAlloc, localLogical, localFileCount int64
		var latestMod int64

		for _, dEntry := range dirEntries {
			typ := dEntry.Type()
			// Skip symlinks, sockets, pipes, and device nodes immediately without any Lstat syscall!
			if typ&os.ModeSymlink != 0 || (typ != 0 && !typ.IsDir() && !typ.IsRegular()) {
				continue
			}

			entryName := dEntry.Name()
			childPhys := physPath + "/" + entryName
			if physPath == "/" {
				childPhys = "/" + entryName
			}

			if typ.IsDir() {
				// Skip virtual/external mount roots explicitly
				if childPhys == "/dev" || childPhys == "/net" || childPhys == "/home" ||
					childPhys == "/System/Volumes/Data/Volumes" || childPhys == "/Volumes" ||
					strings.HasPrefix(childPhys, "/System/Volumes/VM") ||
					strings.HasPrefix(childPhys, "/System/Volumes/Preboot") ||
					strings.HasPrefix(childPhys, "/System/Volumes/Update") {
					continue
				}
				// Verify mount boundary on shallow dirs (where submounts like /private/var/vm live)
				if depth <= 4 {
					var dst syscall.Stat_t
					if err := syscall.Lstat(childPhys, &dst); err != nil || dst.Dev != targetDev {
						continue
					}
				}
				subPhys = append(subPhys, childPhys)
				continue
			}

			var st syscall.Stat_t
			if err := syscall.Lstat(childPhys, &st); err != nil {
				continue
			}

			if st.Dev != targetDev || (st.Mode&syscall.S_IFMT) != syscall.S_IFREG {
				continue
			}

			mtime := st.Mtimespec.Sec
			if mtime > latestMod {
				latestMod = mtime
			}

			// Hardlink deduplication for multi-linked files
			if st.Nlink > 1 {
				shard := &shards[st.Ino%32]
				shard.mu.Lock()
				if _, exists := shard.seen[st.Ino]; exists {
					shard.mu.Unlock()
					continue
				}
				shard.seen[st.Ino] = struct{}{}
				shard.mu.Unlock()
			}

			alloc := st.Blocks * 512
			logical := st.Size
			localAlloc += alloc
			localLogical += logical
			localFileCount++

			childCanon := e.DataPathToCanonical(childPhys)
			ext := strings.ToLower(filepath.Ext(entryName))

			// Maintain local top files if non-trivial
			if len(localFiles) < maxTopFilesPerDir || alloc > localFiles[len(localFiles)-1].AllocBytes {
				fe := FileEntry{
					Name:         entryName,
					Path:         childCanon,
					AllocBytes:   alloc,
					LogicalBytes: logical,
					ModTime:      mtime,
					Ext:          ext,
				}
				localFiles = append(localFiles, fe)
				if len(localFiles) > maxTopFilesPerDir*2 {
					sort.Slice(localFiles, func(i, j int) bool {
						return localFiles[i].AllocBytes > localFiles[j].AllocBytes
					})
					localFiles = localFiles[:maxTopFilesPerDir]
				}
			}

			// Global top large files (> 25 MB threshold to avoid lock contention on millions of tiny files!)
			if alloc >= 25*1024*1024 {
				fe := FileEntry{
					Name:         entryName,
					Path:         childCanon,
					AllocBytes:   alloc,
					LogicalBytes: logical,
					ModTime:      mtime,
					Ext:          ext,
				}
				largeMu.Lock()
				if largeHeap.Len() < maxGlobalLargeFile {
					heap.Push(largeHeap, fe)
				} else if alloc > (*largeHeap)[0].AllocBytes {
					(*largeHeap)[0] = fe
					heap.Fix(largeHeap, 0)
				}
				largeMu.Unlock()
			}
		}

		// Release worker token BEFORE recursing into subdirectories (prevents deadlock!)
		<-sem

		if localFileCount > 0 {
			e.filesCount.Add(localFileCount)
			e.bytesCount.Add(localAlloc)
		}

		if len(localFiles) > 0 {
			sort.Slice(localFiles, func(i, j int) bool {
				return localFiles[i].AllocBytes > localFiles[j].AllocBytes
			})
			if len(localFiles) > maxTopFilesPerDir {
				localFiles = localFiles[:maxTopFilesPerDir]
			}
			node.TopFiles = localFiles
		}

		node.AllocBytes = localAlloc
		node.LogicalBytes = localLogical
		node.FileCount = localFileCount
		node.ModTime = latestMod

		if len(subPhys) == 0 {
			return node
		}

		childNodes := make([]*DirNode, len(subPhys))
		processChild := func(idx int, sp string) {
			childBase := filepath.Base(sp)
			artKind, isArt := "", false
			if !insideArtifact {
				artKind, isArt = classifyArtifactDir(childBase, canonPath)
			}
			cNode := scanDir(sp, depth+1, insideArtifact || isArt)
			childNodes[idx] = cNode
			if isArt && cNode.AllocBytes >= 2*1024*1024 {
				artMu.Lock()
				artifacts = append(artifacts, ArtifactCandidate{
					Kind:         artKind,
					Name:         childBase,
					ProjectName:  filepath.Base(canonPath),
					Path:         cNode.Path,
					AllocBytes:   cNode.AllocBytes,
					LogicalBytes: cNode.LogicalBytes,
					FileCount:    cNode.FileCount,
					ModTime:      cNode.ModTime,
				})
				artMu.Unlock()
			}
		}

		if len(subPhys) == 1 {
			processChild(0, subPhys[0])
		} else {
			var wg sync.WaitGroup
			// Fan out across any depth whenever worker headroom exists; execute final child inline
			for idx := 0; idx < len(subPhys)-1; idx++ {
				if activeGoroutines.Load() < maxSpawnGoroutines {
					activeGoroutines.Add(1)
					wg.Add(1)
					idxCopy, spCopy := idx, subPhys[idx]
					go func() {
						defer func() {
							activeGoroutines.Add(-1)
							wg.Done()
						}()
						processChild(idxCopy, spCopy)
					}()
				} else {
					processChild(idx, subPhys[idx])
				}
			}
			processChild(len(subPhys)-1, subPhys[len(subPhys)-1])
			wg.Wait()
		}

		var keptChildren []*DirNode
		for _, c := range childNodes {
			if c == nil {
				continue
			}
			node.AllocBytes += c.AllocBytes
			node.LogicalBytes += c.LogicalBytes
			node.FileCount += c.FileCount
			node.DirCount += 1 + c.DirCount
			if c.ModTime > node.ModTime {
				node.ModTime = c.ModTime
			}
			if depth <= 4 || c.AllocBytes >= minIndexedDirBytes || c.PermDenied {
				keptChildren = append(keptChildren, c)
			}
		}

		sort.Slice(keptChildren, func(i, j int) bool {
			return keptChildren[i].AllocBytes > keptChildren[j].AllocBytes
		})
		node.Children = keptChildren
		return node
	}

	root := scanDir(scanRoot, 0, false)

	e.phase.Store("indexing")
	// Re-organize virtual path hierarchy if firmlinks created multi-segment canonical paths (e.g. /System/Library/AssetsV2 or /usr/local)
	byPath := make(map[string]*DirNode, 32768)
	normalizeVirtualTree(root, byPath)

	// Extract sorted large files
	largeList := make([]FileEntry, largeHeap.Len())
	for i := len(largeList) - 1; i >= 0; i-- {
		largeList[i] = heap.Pop(largeHeap).(FileEntry)
	}

	sort.Slice(artifacts, func(i, j int) bool {
		return artifacts[i].AllocBytes > artifacts[j].AllocBytes
	})

	sort.Strings(permPaths)

	res := &Result{
		Root:              root,
		ByPath:            byPath,
		LargeFiles:        largeList,
		Artifacts:         artifacts,
		PermDeniedPaths:   permPaths,
		PermDeniedCount:   e.permDenied.Load(),
		TotalAllocBytes:   root.AllocBytes,
		TotalLogicalBytes: root.LogicalBytes,
		TotalFiles:        root.FileCount,
		TotalDirs:         root.DirCount,
		DurationMs:        time.Since(start).Milliseconds(),
		CompletedAt:       time.Now(),
	}

	e.mu.Lock()
	e.result = res
	e.mu.Unlock()
	e.phase.Store("ready")
	e.currentPath.Store("")
	return res
}

// normalizeVirtualTree indexes all nodes in byPath and ensures intermediate firmlink parents (like /System, /System/Library, /usr) are connected cleanly.
func normalizeVirtualTree(root *DirNode, byPath map[string]*DirNode) {
	byPath["/"] = root
	var indexRec func(n *DirNode)
	indexRec = func(n *DirNode) {
		byPath[n.Path] = n
		for _, c := range n.Children {
			indexRec(c)
		}
	}
	for _, c := range root.Children {
		indexRec(c)
	}

	// Ensure intermediate nodes exist for any deep firmlinked children attached under root/System or root/usr
	ensureParentChain := func(child *DirNode) {
		parentPath := filepath.Dir(child.Path)
		if parentPath == "/" || parentPath == "." {
			return
		}
		if existing, ok := byPath[parentPath]; ok {
			// Check if child is already in existing.Children
			found := false
			for _, ec := range existing.Children {
				if ec.Path == child.Path {
					found = true
					break
				}
			}
			if !found {
				existing.Children = append(existing.Children, child)
				sort.Slice(existing.Children, func(i, j int) bool {
					return existing.Children[i].AllocBytes > existing.Children[j].AllocBytes
				})
			}
		}
	}
	for _, node := range byPath {
		if node.Path != "/" {
			ensureParentChain(node)
		}
	}
}

// SubtractRemovedPath updates the in-memory tree immediately after an item is moved to Trash or deleted.
func (e *Engine) SubtractRemovedPath(removedPath string, freedBytes int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.result == nil {
		return
	}
	clean := filepath.Clean(removedPath)

	// Determine exact bytes from tree if available
	deltaAlloc := freedBytes
	var deltaLogical int64 = freedBytes
	var deltaFiles int64 = 1

	if node, ok := e.result.ByPath[clean]; ok {
		deltaAlloc = node.AllocBytes
		deltaLogical = node.LogicalBytes
		deltaFiles = node.FileCount
		delete(e.result.ByPath, clean)
		// Also delete descendants from ByPath
		prefix := clean + "/"
		for k := range e.result.ByPath {
			if strings.HasPrefix(k, prefix) {
				delete(e.result.ByPath, k)
			}
		}
	}

	// Walk up parent chain to subtract bytes and remove child/file entries
	curr := clean
	for {
		parent := filepath.Dir(curr)
		pNode, ok := e.result.ByPath[parent]
		if ok {
			pNode.AllocBytes -= deltaAlloc
			if pNode.AllocBytes < 0 {
				pNode.AllocBytes = 0
			}
			pNode.LogicalBytes -= deltaLogical
			if pNode.LogicalBytes < 0 {
				pNode.LogicalBytes = 0
			}
			pNode.FileCount -= deltaFiles
			if pNode.FileCount < 0 {
				pNode.FileCount = 0
			}
			// Remove from Children if curr == clean
			if curr == clean {
				filtered := pNode.Children[:0]
				for _, ch := range pNode.Children {
					if ch.Path != clean {
						filtered = append(filtered, ch)
					}
				}
				pNode.Children = filtered

				filteredFiles := pNode.TopFiles[:0]
				for _, tf := range pNode.TopFiles {
					if tf.Path != clean {
						filteredFiles = append(filteredFiles, tf)
					}
				}
				pNode.TopFiles = filteredFiles
			}
		}
		if parent == "/" || parent == curr || parent == "." {
			break
		}
		curr = parent
	}

	e.result.TotalAllocBytes = e.result.Root.AllocBytes
	e.result.TotalLogicalBytes = e.result.Root.LogicalBytes

	// Filter from LargeFiles
	lf := e.result.LargeFiles[:0]
	for _, f := range e.result.LargeFiles {
		if f.Path != clean && !strings.HasPrefix(f.Path, clean+"/") {
			lf = append(lf, f)
		}
	}
	e.result.LargeFiles = lf

	// Filter from Artifacts
	arts := e.result.Artifacts[:0]
	for _, a := range e.result.Artifacts {
		if a.Path != clean && !strings.HasPrefix(a.Path, clean+"/") {
			arts = append(arts, a)
		}
	}
	e.result.Artifacts = arts
}
