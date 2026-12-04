package smart

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"coreslice/internal/apfs"
	"coreslice/internal/scanner"
)

type SmartItem struct {
	Name         string `json:"name"`
	Sublabel     string `json:"sublabel"`
	Path         string `json:"path"`
	AllocBytes   int64  `json:"allocBytes"`
	LogicalBytes int64  `json:"logicalBytes"`
	FileCount    int64  `json:"fileCount"`
	ModTime      int64  `json:"modTime"`
	Safety       string `json:"safety"` // "safe" | "recreatable" | "review" | "caution" | "protected"
	Removable    bool   `json:"removable"`
	Guidance     string `json:"guidance,omitempty"`
}

type CleanupGroup struct {
	ID          string      `json:"id"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	Safety      string      `json:"safety"`
	TotalBytes  int64       `json:"totalBytes"`
	ItemCount   int         `json:"itemCount"`
	Items       []SmartItem `json:"items"`
}

type XRayBucket struct {
	ID          string      `json:"id"`
	Title       string      `json:"title"`
	CategoryTag string      `json:"categoryTag"` // "OS Core" | "Swap" | "Apple Assets" | "System Data" | "Snapshots" | "Permissions"
	Bytes       int64       `json:"bytes"`
	Status      string      `json:"status"` // "protected" | "reclaimable_action" | "cleanable" | "reboot_reclaims"
	Summary     string      `json:"summary"`
	ActionHint  string      `json:"actionHint"`
	DrillPath   string      `json:"drillPath,omitempty"`
	SubItems    []SmartItem `json:"subItems,omitempty"`
}

type AnalysisReport struct {
	SafeCleanableBytes   int64          `json:"safeCleanableBytes"`
	ReviewCleanableBytes int64          `json:"reviewCleanableBytes"`
	TotalSystemXRayBytes int64          `json:"totalSystemXRayBytes"`
	Groups               []CleanupGroup `json:"groups"`
	XRay                 []XRayBucket   `json:"xray"`
}

func BuildAnalysis(res *scanner.Result, container *apfs.ContainerReport) *AnalysisReport {
	report := &AnalysisReport{}
	if res == nil {
		return report
	}

	home, _ := os.UserHomeDir()
	claimed := make(map[string]bool)

	isClaimedOrChild := func(p string) bool {
		clean := filepath.Clean(p)
		if claimed[clean] {
			return true
		}
		curr := clean
		for {
			parent := filepath.Dir(curr)
			if parent == curr || parent == "/" || parent == "." {
				break
			}
			if claimed[parent] {
				return true
			}
			curr = parent
		}
		return false
	}

	markClaimed := func(p string) {
		claimed[filepath.Clean(p)] = true
	}

	// 1. Developer Package & Toolchain Caches (check BEFORE generic ~/Library/Caches so Homebrew/pip/Google dev caches land in Pkg Caches cleanly)
	var pkgItems []SmartItem
	pkgTargets := []struct {
		path  string
		label string
	}{
		{filepath.Join(home, ".npm"), "npm Package Cache (~/.npm)"},
		{filepath.Join(home, "Library/pnpm/store"), "pnpm Content-Addressable Store"},
		{filepath.Join(home, "Library/Caches/pnpm"), "pnpm Metadata Cache"},
		{filepath.Join(home, ".yarn"), "Yarn Cache (~/.yarn)"},
		{filepath.Join(home, ".bun/install/cache"), "Bun Install Cache"},
		{filepath.Join(home, ".pub-cache"), "Dart / Flutter Pub Cache (~/.pub-cache)"},
		{filepath.Join(home, "Library/Caches/Homebrew"), "Homebrew Downloaded Bottles & Cache"},
		{filepath.Join(home, "Library/Caches/pip"), "Python pip Wheel Cache"},
		{filepath.Join(home, ".cache/uv"), "uv Python Package Cache"},
		{filepath.Join(home, "Library/Caches/uv"), "uv macOS Cache"},
		{filepath.Join(home, ".gradle/caches"), "Gradle Build & Dependency Cache"},
		{filepath.Join(home, ".gradle/wrapper/dists"), "Gradle Downloaded Distributions"},
		{filepath.Join(home, "go/pkg/mod/cache"), "Go Module Download Cache"},
		{filepath.Join(home, "Library/Caches/go-build"), "Go Compiler Build Cache"},
		{filepath.Join(home, "Library/Caches/CocoaPods"), "CocoaPods Specs & Pod Cache"},
		{filepath.Join(home, ".cargo/registry"), "Rust Cargo Crate Registry Cache"},
		{filepath.Join(home, "Library/Caches/ms-playwright"), "Playwright Downloaded Browser Binaries"},
		{filepath.Join(home, "Library/Caches/Cypress"), "Cypress Test Runner Binaries"},
		{filepath.Join(home, "Library/Caches/Google/AndroidStudio"), "Android Studio Cache"},
	}

	for _, pt := range pkgTargets {
		if node, ok := res.ByPath[pt.path]; ok && node.AllocBytes >= 1024*1024 && !isClaimedOrChild(pt.path) {
			markClaimed(pt.path)
			pkgItems = append(pkgItems, SmartItem{
				Name:         pt.label,
				Sublabel:     shortenHome(pt.path, home),
				Path:         pt.path,
				AllocBytes:   node.AllocBytes,
				LogicalBytes: node.LogicalBytes,
				FileCount:    node.FileCount,
				ModTime:      node.ModTime,
				Safety:       "safe",
				Removable:    true,
			})
		}
	}

	// 2. User & App Caches (~/Library/Caches/* and ~/.cache/*)
	var cacheItems []SmartItem
	collectChildrenAsItems := func(parentPath string, sublabelPrefix string, safety string, minBytes int64, dest *[]SmartItem) {
		pNode, ok := res.ByPath[parentPath]
		if !ok {
			return
		}
		for _, ch := range pNode.Children {
			if ch.AllocBytes < minBytes || isClaimedOrChild(ch.Path) || ch.PermDenied {
				continue
			}
			// Skip system-protected CloudKit / Apple FamilyCircle caches that TCC blocks anyway
			if strings.HasPrefix(ch.Name, "com.apple.HomeKit") || ch.Name == "CloudKit" || ch.Name == "FamilyCircle" {
				continue
			}
			markClaimed(ch.Path)
			*dest = append(*dest, SmartItem{
				Name:         friendlyBundleName(ch.Name),
				Sublabel:     sublabelPrefix + " · " + shortenHome(ch.Path, home),
				Path:         ch.Path,
				AllocBytes:   ch.AllocBytes,
				LogicalBytes: ch.LogicalBytes,
				FileCount:    ch.FileCount,
				ModTime:      ch.ModTime,
				Safety:       safety,
				Removable:    true,
			})
		}
	}

	collectChildrenAsItems(filepath.Join(home, "Library/Caches"), "User App Cache", "safe", 2*1024*1024, &cacheItems)
	collectChildrenAsItems(filepath.Join(home, ".cache"), "CLI / XDG Cache", "safe", 2*1024*1024, &cacheItems)

	// 3. Project Build Artifacts & node_modules
	var artItems []SmartItem
	for _, art := range res.Artifacts {
		if art.AllocBytes < 5*1024*1024 || isClaimedOrChild(art.Path) {
			continue
		}
		// Skip artifacts inside /Applications or /Library or ~/.nvm global modules!
		if strings.HasPrefix(art.Path, "/Applications/") ||
			strings.HasPrefix(art.Path, "/Library/") ||
			strings.Contains(art.Path, "/.nvm/") ||
			strings.Contains(art.Path, "/Library/Application Support/") {
			continue
		}
		markClaimed(art.Path)
		kindLabel := artifactKindLabel(art.Kind)
		artItems = append(artItems, SmartItem{
			Name:         art.ProjectName + " / " + art.Name,
			Sublabel:     kindLabel + " · " + shortenHome(art.Path, home),
			Path:         art.Path,
			AllocBytes:   art.AllocBytes,
			LogicalBytes: art.LogicalBytes,
			FileCount:    art.FileCount,
			ModTime:      art.ModTime,
			Safety:       "recreatable",
			Removable:    true,
		})
	}

	// 4. Xcode, Simulators & Apple Developer
	var appleDevItems []SmartItem
	xcodePaths := []struct {
		path   string
		label  string
		safety string
	}{
		{filepath.Join(home, "Library/Developer/Xcode/DerivedData"), "Xcode DerivedData (Build Intermediates)", "safe"},
		{filepath.Join(home, "Library/Developer/Xcode/iOS DeviceSupport"), "Xcode iOS DeviceSupport Symbols", "safe"},
		{filepath.Join(home, "Library/Developer/Xcode/watchOS DeviceSupport"), "Xcode watchOS DeviceSupport Symbols", "safe"},
		{filepath.Join(home, "Library/Developer/Xcode/Archives"), "Xcode App Archives (.xcarchive)", "review"},
		{filepath.Join(home, "Library/Developer/CoreSimulator/Caches"), "iOS Simulator Caches", "safe"},
		{filepath.Join(home, "Library/Developer/CoreSimulator/Devices"), "iOS Simulator Virtual Devices", "review"},
		{filepath.Join(home, "Library/Developer/XCTestDevices"), "XCTest Simulator Clones", "safe"},
	}
	for _, xp := range xcodePaths {
		if node, ok := res.ByPath[xp.path]; ok && node.AllocBytes >= 2*1024*1024 && !isClaimedOrChild(xp.path) {
			markClaimed(xp.path)
			appleDevItems = append(appleDevItems, SmartItem{
				Name:         xp.label,
				Sublabel:     shortenHome(xp.path, home),
				Path:         xp.path,
				AllocBytes:   node.AllocBytes,
				LogicalBytes: node.LogicalBytes,
				FileCount:    node.FileCount,
				ModTime:      node.ModTime,
				Safety:       xp.safety,
				Removable:    true,
			})
		}
	}
	// Also inspect /Library/Developer/* (like CommandLineTools, CoreSimulator, SDKs)
	if libDev, ok := res.ByPath["/Library/Developer"]; ok {
		for _, ch := range libDev.Children {
			if ch.AllocBytes >= 5*1024*1024 && !isClaimedOrChild(ch.Path) {
				markClaimed(ch.Path)
				rem := !strings.Contains(ch.Path, "CommandLineTools")
				guidance := ""
				safety := "review"
				if strings.Contains(ch.Path, "CommandLineTools") {
					safety = "caution"
					guidance = "macOS Command Line Tools (git, clang, SDKs). Keep if you compile code locally; owned by root."
					rem = false
				}
				appleDevItems = append(appleDevItems, SmartItem{
					Name:         "/Library/Developer/" + ch.Name,
					Sublabel:     "System-wide Apple Developer directory",
					Path:         ch.Path,
					AllocBytes:   ch.AllocBytes,
					LogicalBytes: ch.LogicalBytes,
					FileCount:    ch.FileCount,
					ModTime:      ch.ModTime,
					Safety:       safety,
					Removable:    rem,
					Guidance:     guidance,
				})
			}
		}
	}

	// 5. Logs, Diagnostics & Crash Reports
	var logItems []SmartItem
	collectChildrenAsItems(filepath.Join(home, "Library/Logs"), "User Application Log", "safe", 1024*1024, &logItems)
	collectChildrenAsItems("/Library/Logs", "System Log", "safe", 2*1024*1024, &logItems)
	collectChildrenAsItems("/cores", "Crash Core Dump", "safe", 1024*1024, &logItems)

	// 6. Forgotten Installers & Archives in Downloads / Desktop
	var installerItems []SmartItem
	installerExts := map[string]string{
		".dmg":  "macOS Disk Image Installer",
		".pkg":  "macOS Package Installer",
		".iso":  "Disk ISO Image",
		".ipsw": "Apple Firmware Restore Image",
		".zip":  "ZIP Archive",
		".gz":   "Compressed Tarball / Gzip",
		".tgz":  "Compressed Tarball",
		".xz":   "XZ Archive",
		".rar":  "RAR Archive",
		".7z":   "7-Zip Archive",
	}
	scanDirsForInstallers := []string{
		filepath.Join(home, "Downloads"),
		filepath.Join(home, "Desktop"),
	}
	for _, dirPath := range scanDirsForInstallers {
		if dNode, ok := res.ByPath[dirPath]; ok {
			for _, f := range dNode.TopFiles {
				if kindDesc, match := installerExts[f.Ext]; match && f.AllocBytes >= 5*1024*1024 && !isClaimedOrChild(f.Path) {
					markClaimed(f.Path)
					installerItems = append(installerItems, SmartItem{
						Name:         f.Name,
						Sublabel:     kindDesc + " · " + shortenHome(filepath.Dir(f.Path), home),
						Path:         f.Path,
						AllocBytes:   f.AllocBytes,
						LogicalBytes: f.LogicalBytes,
						FileCount:    1,
						ModTime:      f.ModTime,
						Safety:       "review",
						Removable:    true,
					})
				}
			}
		}
	}
	// Also catch any huge .dmg/.pkg/.ipsw/.iso from global LargeFiles anywhere under $HOME
	for _, f := range res.LargeFiles {
		if !strings.HasPrefix(f.Path, home+"/") || strings.HasPrefix(f.Path, filepath.Join(home, "Library")+"/") {
			continue
		}
		if f.Ext == ".dmg" || f.Ext == ".pkg" || f.Ext == ".ipsw" || f.Ext == ".iso" {
			if !isClaimedOrChild(f.Path) {
				markClaimed(f.Path)
				installerItems = append(installerItems, SmartItem{
					Name:         f.Name,
					Sublabel:     installerExts[f.Ext] + " · " + shortenHome(filepath.Dir(f.Path), home),
					Path:         f.Path,
					AllocBytes:   f.AllocBytes,
					LogicalBytes: f.LogicalBytes,
					FileCount:    1,
					ModTime:      f.ModTime,
					Safety:       "review",
					Removable:    true,
				})
			}
		}
	}

	// 7. Heavy App Support, Containers & Local Toolchains
	var appDataItems []SmartItem
	collectChildrenAsItems(filepath.Join(home, "Library/Application Support"), "Application Support Data", "caution", 25*1024*1024, &appDataItems)
	collectChildrenAsItems(filepath.Join(home, "Library/Containers"), "Sandboxed App Container", "caution", 25*1024*1024, &appDataItems)
	collectChildrenAsItems(filepath.Join(home, "Library/Group Containers"), "Shared App Group Container", "caution", 25*1024*1024, &appDataItems)

	dotToolchains := []struct {
		path string
		desc string
	}{
		{filepath.Join(home, ".nvm"), "Node Version Manager (Installed Node versions)"},
		{filepath.Join(home, ".gemini"), "Gemini / Antigravity Local Plugins & Brain Data"},
		{filepath.Join(home, ".docker"), "Docker Desktop Images & VM Disk"},
		{filepath.Join(home, ".orbstack"), "OrbStack Containers & Linux VM"},
		{filepath.Join(home, ".ollama"), "Ollama Local LLM Weights"},
		{filepath.Join(home, ".lmstudio"), "LM Studio Local LLM Weights"},
		{filepath.Join(home, ".android"), "Android SDK / Virtual Devices (AVDs)"},
		{filepath.Join(home, ".rustup"), "Rustup Installed Toolchains"},
		{filepath.Join(home, ".local"), "User Local CLI Binaries & Share (~/.local)"},
	}
	for _, dt := range dotToolchains {
		if node, ok := res.ByPath[dt.path]; ok && node.AllocBytes >= 25*1024*1024 && !isClaimedOrChild(dt.path) {
			markClaimed(dt.path)
			appDataItems = append(appDataItems, SmartItem{
				Name:         filepath.Base(dt.path) + " (" + dt.desc + ")",
				Sublabel:     shortenHome(dt.path, home),
				Path:         dt.path,
				AllocBytes:   node.AllocBytes,
				LogicalBytes: node.LogicalBytes,
				FileCount:    node.FileCount,
				ModTime:      node.ModTime,
				Safety:       "caution",
				Removable:    true,
			})
		}
	}

	appendGroup := func(id, title, desc, safety string, items []SmartItem) {
		if len(items) == 0 {
			return
		}
		sort.Slice(items, func(i, j int) bool {
			return items[i].AllocBytes > items[j].AllocBytes
		})
		var total int64
		for _, it := range items {
			total += it.AllocBytes
			if it.Removable {
				if it.Safety == "safe" || it.Safety == "recreatable" {
					report.SafeCleanableBytes += it.AllocBytes
				} else if it.Safety == "review" {
					report.ReviewCleanableBytes += it.AllocBytes
				}
			}
		}
		report.Groups = append(report.Groups, CleanupGroup{
			ID:          id,
			Title:       title,
			Description: desc,
			Safety:      safety,
			TotalBytes:  total,
			ItemCount:   len(items),
			Items:       items,
		})
	}

	appendGroup("caches", "Application & User Caches", "Temporary cached web assets, thumbnails, and runtime data in ~/Library/Caches and ~/.cache. Apps recreate needed files automatically.", "safe", cacheItems)
	appendGroup("pkg_caches", "Package Manager & Compiler Caches", "Downloaded tarballs, wheels, bottles, and build caches from npm, Homebrew, pip/uv, Flutter/Pub, Go, Gradle, and Playwright.", "safe", pkgItems)
	appendGroup("dev_artifacts", "Project node_modules & Build Outputs", "Dependency folders and build artifacts inside local coding projects. Safe to remove for inactive projects (reinstallable anytime).", "recreatable", artItems)
	appendGroup("apple_dev", "Xcode, Simulators & Apple SDKs", "Xcode DerivedData, DeviceSupport debug symbols, Simulator devices, and /Library/Developer toolchains.", "review", appleDevItems)
	appendGroup("installers", "Installers & Archives (.dmg, .pkg, .zip)", "Disk images, installers, and compressed archives sitting in Downloads, Desktop, or your home folder.", "review", installerItems)
	appendGroup("logs", "Logs, Crash Reports & Core Dumps", "Diagnostic logs and crash dumps in ~/Library/Logs, /Library/Logs, and /cores.", "safe", logItems)
	appendGroup("app_data", "Heavy App Support, Containers & Runtimes", "Large databases, local AI models, Node/SDK managers (~/.nvm, ~/.gemini), and app containers. Inspect contents before trashing.", "caution", appDataItems)

	// Build the "macOS & System Data" 80GB X-Ray Breakdown!
	report.XRay = buildSystemXRay(res, container, home)
	for _, b := range report.XRay {
		report.TotalSystemXRayBytes += b.Bytes
	}

	return report
}

func buildSystemXRay(res *scanner.Result, container *apfs.ContainerReport, home string) []XRayBucket {
	var buckets []XRayBucket

	// 1. Sealed macOS OS + Preboot + Recovery
	if container != nil {
		osCore := container.SystemBytes + container.PrebootBytes + container.RecoveryBytes
		if osCore > 0 {
			buckets = append(buckets, XRayBucket{
				ID:          "os_sealed",
				Title:       "Sealed macOS System + Preboot + Recovery Volumes",
				CategoryTag: "OS Core",
				Bytes:       osCore,
				Status:      "protected",
				Summary:     "Read-only cryptographically sealed macOS operating system volume (" + fmtGB(container.SystemBytes) + "), Preboot (" + fmtGB(container.PrebootBytes) + "), and RecoveryOS (" + fmtGB(container.RecoveryBytes) + ").",
				ActionHint:  "Required by macOS to boot and protected by System Integrity Protection (SIP). Cannot and should not be deleted.",
			})
		}
	}

	// 2. Mutable OS MobileAssets on Data Volume (/System/Volumes/Data/System)
	if dataSys, ok := res.ByPath["/System/Volumes/Data/System"]; ok && dataSys.AllocBytes > 0 {
		var sub []SmartItem
		if assetsNode, ok := res.ByPath["/System/Volumes/Data/System/Library/AssetsV2"]; ok {
			for _, ch := range assetsNode.Children {
				if ch.AllocBytes < 10*1024*1024 {
					continue
				}
				sub = append(sub, SmartItem{
					Name:         friendlyAssetV2Name(ch.Name),
					Sublabel:     ch.Name,
					Path:         ch.Path,
					AllocBytes:   ch.AllocBytes,
					LogicalBytes: ch.LogicalBytes,
					FileCount:    ch.FileCount,
					ModTime:      ch.ModTime,
					Safety:       "protected",
					Removable:    false,
					Guidance:     assetV2Guidance(ch.Name),
				})
			}
		}
		buckets = append(buckets, XRayBucket{
			ID:          "assets_v2",
			Title:       "macOS Dynamic System Assets (AssetsV2: Simulator Runtimes, OTA Updates, Siri)",
			CategoryTag: "Apple Assets",
			Bytes:       dataSys.AllocBytes,
			Status:      "reclaimable_action",
			Summary:     "Apple stores iOS Simulator runtimes, downloaded macOS software update payloads, Siri neural voices, and aerial wallpapers inside /System/Volumes/Data/System/Library/AssetsV2 — which macOS lumps into 'macOS' storage!",
			ActionHint:  "Protected by SIP from direct file deletion. To remove Simulator Runtimes (e.g. 9.7 GB iOSSimulatorRuntime), open System Settings > General > Storage > Developer (or Xcode > Settings > Components). Staged MacSoftwareUpdate assets clear after completing macOS update.",
			DrillPath:   "/System/Volumes/Data/System/Library/AssetsV2",
			SubItems:    sub,
		})
	}

	// 3. Virtual Memory Swap (/System/Volumes/VM)
	if container != nil && container.VMBytes > 0 {
		buckets = append(buckets, XRayBucket{
			ID:          "vm_swap",
			Title:       "APFS Virtual Memory Swapfiles (/System/Volumes/VM)",
			CategoryTag: "Swap",
			Bytes:       container.VMBytes,
			Status:      "reboot_reclaims",
			Summary:     "Dedicated APFS VM volume holding active kernel swapfiles when RAM pressure exceeds physical memory.",
			ActionHint:  "macOS manages swapfiles automatically. Restarting your Mac or closing memory-heavy browsers/IDEs immediately drops this back near 0–1 GB.",
		})
	}

	// 4. User ~/Library (Apple counts ALL of ~/Library as "System Data"!)
	if userLib, ok := res.ByPath[filepath.Join(home, "Library")]; ok && userLib.AllocBytes > 0 {
		var sub []SmartItem
		for idx, ch := range userLib.Children {
			if idx >= 10 || ch.AllocBytes < 10*1024*1024 {
				break
			}
			sub = append(sub, SmartItem{
				Name:         "~/Library/" + ch.Name,
				Sublabel:     "User Library subfolder",
				Path:         ch.Path,
				AllocBytes:   ch.AllocBytes,
				LogicalBytes: ch.LogicalBytes,
				FileCount:    ch.FileCount,
				ModTime:      ch.ModTime,
				Safety:       "review",
				Removable:    false,
			})
		}
		buckets = append(buckets, XRayBucket{
			ID:          "user_library",
			Title:       "User ~/Library (Caches, Containers, Application Support, Developer)",
			CategoryTag: "System Data",
			Bytes:       userLib.AllocBytes,
			Status:      "cleanable",
			Summary:     "macOS Storage Settings counts almost everything inside ~/Library as 'System Data' rather than Apps or Documents.",
			ActionHint:  "Use the Smart Cleanup tab to safely clear Caches, Logs, and Xcode data, or click Drill Into Folder to inspect Application Support & Containers.",
			DrillPath:   filepath.Join(home, "Library"),
			SubItems:    sub,
		})
	}

	// 5. Hidden Home Dotfiles & CLI Toolchains (~/.*)
	if homeNode, ok := res.ByPath[home]; ok {
		var dotTotal int64
		var dotSubs []SmartItem
		for _, ch := range homeNode.Children {
			if strings.HasPrefix(ch.Name, ".") && ch.Name != ".Trash" {
				dotTotal += ch.AllocBytes
				if ch.AllocBytes >= 15*1024*1024 && len(dotSubs) < 12 {
					dotSubs = append(dotSubs, SmartItem{
						Name:         "~/" + ch.Name,
						Sublabel:     "Hidden dotfile directory in Home",
						Path:         ch.Path,
						AllocBytes:   ch.AllocBytes,
						LogicalBytes: ch.LogicalBytes,
						FileCount:    ch.FileCount,
						ModTime:      ch.ModTime,
						Safety:       "caution",
						Removable:    false,
					})
				}
			}
		}
		if dotTotal > 0 {
			buckets = append(buckets, XRayBucket{
				ID:          "home_dotfiles",
				Title:       "Hidden Home Dotfiles & Dev Toolchains (~/.*)",
				CategoryTag: "System Data",
				Bytes:       dotTotal,
				Status:      "cleanable",
				Summary:     "Hidden folders in your home directory (like ~/.nvm, ~/.gemini, ~/.npm, ~/.cache, ~/.pub-cache, ~/.local) are invisible in Finder by default and counted as 'System Data' by macOS.",
				ActionHint:  "Package caches inside ~/.npm, ~/.cache, and ~/.pub-cache are safe to clean; SDK folders like ~/.nvm hold installed runtimes.",
				DrillPath:   home,
				SubItems:    dotSubs,
			})
		}
	}

	// 6. System-wide /Library, /private, /usr/local, /opt
	var unixSysBytes int64
	var unixSubs []SmartItem
	for _, p := range []string{"/Library", "/private", "/usr", "/opt"} {
		if n, ok := res.ByPath[p]; ok && n.AllocBytes > 0 {
			unixSysBytes += n.AllocBytes
			unixSubs = append(unixSubs, SmartItem{
				Name:         p,
				Sublabel:     "System-wide Data directory",
				Path:         n.Path,
				AllocBytes:   n.AllocBytes,
				LogicalBytes: n.LogicalBytes,
				FileCount:    n.FileCount,
				ModTime:      n.ModTime,
				Safety:       "caution",
				Removable:    false,
			})
		}
	}
	if unixSysBytes > 0 {
		buckets = append(buckets, XRayBucket{
			ID:          "system_library_unix",
			Title:       "System-Wide /Library, /private/var, /usr/local & /opt",
			CategoryTag: "System Data",
			Bytes:       unixSysBytes,
			Status:      "reclaimable_action",
			Summary:     "Includes /Library/Developer (CommandLineTools & Simulators), Homebrew/Unix packages in /usr/local or /opt, and macOS temp caches in /private/var.",
			ActionHint:  "Inspect /Library or /usr/local in the Folder Explorer to see installed system-wide frameworks and CLI packages.",
			DrillPath:   "/Library",
			SubItems:    unixSubs,
		})
	}

	// 7. Staged OS Updates & APFS Snapshots + Unindexed Root/TCC Protected Blocks
	if container != nil {
		unaccounted := container.DataBytes - res.TotalAllocBytes + container.UpdateBytes
		if unaccounted < 0 {
			unaccounted = container.UpdateBytes
		}
		snapSummary := "No local snapshots detected."
		if len(container.Snapshots) > 0 {
			names := make([]string, 0, len(container.Snapshots))
			for _, s := range container.Snapshots {
				names = append(names, s.Name)
			}
			snapSummary = "Active APFS snapshots (" + strings.Join(names, ", ") + ") retain blocks on the Data volume alongside Spotlight index (.Spotlight-V100) and root/TCC-protected folders."
		}
		if unaccounted > 50*1024*1024 || len(container.Snapshots) > 0 {
			buckets = append(buckets, XRayBucket{
				ID:          "snapshots_and_protected",
				Title:       "APFS Snapshots, Staged Update Delta & Root/TCC Protected Space",
				CategoryTag: "Snapshots",
				Bytes:       unaccounted,
				Status:      "reclaimable_action",
				Summary:     snapSummary,
				ActionHint:  "If com.apple.os.update-* snapshots are present, check System Settings > General > Software Update and finish/restart any pending macOS update to release pinned snapshot blocks. Granting Terminal 'Full Disk Access' also reveals TCC-protected Mail/Messages/Safari folders.",
			})
		}
	}

	sort.Slice(buckets, func(i, j int) bool {
		return buckets[i].Bytes > buckets[j].Bytes
	})
	return buckets
}

func shortenHome(p, home string) string {
	if home != "" && strings.HasPrefix(p, home) {
		rest := strings.TrimPrefix(p, home)
		if rest == "" {
			return "~"
		}
		return "~" + rest
	}
	return p
}

func friendlyBundleName(raw string) string {
	known := map[string]string{
		"com.google.Chrome":                   "Google Chrome",
		"Google":                              "Google Apps (Chrome / Drive / SDK)",
		"com.apple.Safari":                    "Apple Safari",
		"com.spotify.client":                  "Spotify",
		"com.microsoft.VSCode":                "VS Code",
		"com.microsoft.VSCode.ShipIt":         "VS Code Auto-Updater",
		"com.tinyspeck.slackmacgap":           "Slack",
		"com.tinyspeck.slackmacgap.ShipIt":    "Slack Auto-Updater",
		"com.hnc.Discord":                     "Discord",
		"com.apple.dt.Xcode":                  "Xcode",
		"org.mozilla.firefox":                 "Firefox",
		"company.thebrowser.Browser":          "Arc Browser",
		"com.brave.Browser":                   "Brave Browser",
		"com.Linear":                          "Linear",
		"notion.id":                           "Notion",
		"com.figma.Desktop":                   "Figma",
		"us.zoom.xos":                         "Zoom",
		"Homebrew":                            "Homebrew",
		"GeoServices":                         "Apple Maps GeoServices",
		"SiriTTS":                             "Siri Text-to-Speech",
	}
	if v, ok := known[raw]; ok {
		return v + " (" + raw + ")"
	}
	return raw
}

func artifactKindLabel(kind string) string {
	switch kind {
	case "node_modules":
		return "Node.js Dependencies"
	case "venv":
		return "Python Virtual Environment"
	case "rust_target":
		return "Rust Cargo Target Build"
	case "next_cache":
		return "Next.js Build Cache"
	case "web_build_cache":
		return "Frontend Bundler Cache"
	case "dart_tool":
		return "Dart / Flutter Tool Cache"
	case "flutter_build":
		return "Flutter Build Output"
	case "gradle_build":
		return "Gradle Build Output"
	case "cocoapods":
		return "iOS CocoaPods Dependencies"
	case "derived_data":
		return "Xcode DerivedData"
	default:
		return "Build Artifact"
	}
}

func friendlyAssetV2Name(raw string) string {
	switch {
	case strings.Contains(raw, "iOSSimulatorRuntime"):
		return "iOS Simulator Runtime Images"
	case strings.Contains(raw, "watchOSSimulatorRuntime"):
		return "watchOS Simulator Runtime Images"
	case strings.Contains(raw, "tvOSSimulatorRuntime"):
		return "tvOS Simulator Runtime Images"
	case strings.Contains(raw, "xrOSSimulatorRuntime"):
		return "visionOS Simulator Runtime Images"
	case strings.Contains(raw, "MacSoftwareUpdate"):
		return "Staged macOS OTA Software Update Payload"
	case strings.Contains(raw, "DesktopPicture"):
		return "macOS Aerial Video Wallpapers & Screen Savers"
	case strings.Contains(raw, "Siri"):
		return "Siri On-Device Speech & Understanding Models"
	case strings.Contains(raw, "LinguisticData"):
		return "macOS Dictation & Linguistic Models"
	default:
		return strings.TrimPrefix(raw, "com_apple_MobileAsset_")
	}
}

func assetV2Guidance(raw string) string {
	if strings.Contains(raw, "SimulatorRuntime") {
		return "Removable via System Settings > General > Storage > Developer, or Xcode > Settings > Components."
	}
	if strings.Contains(raw, "MacSoftwareUpdate") {
		return "Downloaded macOS update asset. Installing the pending macOS update or restarting clears it."
	}
	return "Managed by macOS MobileAsset daemon (SIP-protected)."
}

func fmtGB(b int64) string {
	gb := float64(b) / 1e9
	if gb >= 1.0 {
		return strings.TrimRight(strings.TrimRight(formatFloat1(gb), "0"), ".") + " GB"
	}
	mb := float64(b) / 1e6
	return formatFloat1(mb) + " MB"
}

func formatFloat1(v float64) string {
	whole := int64(v)
	tenths := int64((v - float64(whole)) * 10)
	if tenths < 0 {
		tenths = -tenths
	}
	return itoa(whole) + "." + itoa(tenths)
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := false
	if n < 0 {
		neg = true
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
