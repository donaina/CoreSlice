# CoreSlice — macOS Storage & System Data Inspector

A fast, zero-dependency native Go + Web dashboard built specifically for macOS APFS drives. CoreSlice scans physical APFS block allocations (`st_blocks * 512`), avoids APFS firmlink double-counting, deconstructs opaque **"macOS"** and **"System Data"** buckets, and lets you safely move unneeded files/caches to `~/.Trash` or permanently delete them.

## Quick Start

```bash
cd /Users/ayoola/.gemini/antigravity/scratch/mac-space-lens
./run.sh
```

Or run manually:

```bash
./coreslice -port 4377 -open
```

Then open **http://127.0.0.1:4377** in your browser.

## Capabilities

1. **Physical APFS Container Gauge**: Live readout of all APFS volumes (`Data`, `System`, `VM Swap`, `Preboot`, `Recovery`, `Update`), local snapshots (`tmutil`), and `~/.Trash`.
2. **Smart Cleanup**: Non-overlapping detection of User & App Caches (`~/Library/Caches`, `~/.cache`), Package Manager caches (`npm`, `pnpm`, `Homebrew`, `pip`/`uv`, `pub-cache`, `Gradle`, `Go`, `Playwright`), stale project `node_modules` / `.venv` / build outputs, Xcode DerivedData & Simulators, logs, and `.dmg`/`.pkg` installers.
3. **“macOS / System Data” X-Ray**: Breaks down why macOS reports 80+ GB of System/macOS files — separating Sealed OS volumes, `/System/Volumes/Data/System/Library/AssetsV2` (e.g. Simulator Runtimes & OTA updates), VM Swap, `~/Library`, hidden home dotfiles (`~/.*`), and APFS snapshots.
4. **Folder Explorer & Squarified Treemap**: Instant interactive drill-down across the entire Data volume with physical vs. logical sparse-file sizing and one-click **Reveal in Finder**.
5. **Large Files Radar**: Top 300 largest individual files (`>= 25 MB`) filterable by type.
6. **Safety Guardrails**: Moves items to macOS `~/.Trash` by default (with one-click **Empty Trash** when ready to reclaim blocks) and blocks SIP/system/credential paths (`Keychains`, `.ssh`, `.gnupg`, `/System`, user root anchors).
