package main

import (
	"embed"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os/exec"

	"coreslice/internal/apfs"
	"coreslice/internal/scanner"
	"coreslice/internal/server"
	"coreslice/internal/smart"
)

//go:embed web/*
var embeddedWeb embed.FS

func main() {
	port := flag.Int("port", 4377, "Local HTTP port to listen on")
	openBrowser := flag.Bool("open", false, "Automatically open dashboard in default browser")
	noAutoScan := flag.Bool("no-scan", false, "Skip starting automatic disk scan on boot")
	reportOnly := flag.Bool("report", false, "Run a full scan and print a summary report to stdout, then exit")
	flag.Parse()

	if *reportOnly {
		runCLIReport()
		return
	}

	webSub, err := fs.Sub(embeddedWeb, "web")
	if err != nil {
		log.Fatalf("failed to load embedded web UI: %v", err)
	}

	engine := scanner.NewEngine()
	if !*noAutoScan {
		engine.TriggerScanAsync()
	}

	srv := server.New(engine, webSub)
	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	url := fmt.Sprintf("http://%s", addr)

	fmt.Printf("\n  CoreSlice — macOS Storage & APFS System Data Inspector\n")
	fmt.Printf("  Listening locally on %s\n\n", url)

	if *openBrowser {
		_ = exec.Command("open", url).Start()
	}

	if err := http.ListenAndServe(addr, srv.Handler()); err != nil {
		log.Fatalf("server exited: %v", err)
	}
}

func fmtBytes(b int64) string {
	if b >= 1e9 {
		return fmt.Sprintf("%.2f GB", float64(b)/1e9)
	}
	if b >= 1e6 {
		return fmt.Sprintf("%.1f MB", float64(b)/1e6)
	}
	return fmt.Sprintf("%d KB", b/1000)
}

func runCLIReport() {
	container, _ := apfs.Inspect()
	if container != nil {
		fmt.Printf("=== APFS Container (%s / %s) ===\n", container.ContainerRef, container.PhysicalDisk)
		fmt.Printf("Total: %s | Used: %s (%.1f%%) | Free: %s | Trash: %s\n",
			fmtBytes(container.CapacityCeiling),
			fmtBytes(container.CapacityUsed),
			container.UsedPercent,
			fmtBytes(container.CapacityFree),
			fmtBytes(container.TrashBytes),
		)
	}

	engine := scanner.NewEngine()
	res := engine.RunScanSync()
	fmt.Printf("\n=== Scan Completed in %.2fs ===\n", float64(res.DurationMs)/1000.0)
	fmt.Printf("Indexed %d files across %d directories (%s allocated on Data volume)\n",
		res.TotalFiles, res.TotalDirs, fmtBytes(res.TotalAllocBytes))

	analysis := smart.BuildAnalysis(res, container)
	fmt.Printf("\n=== Smart Cleanup Categories (Safe+Recreate: %s | Review: %s) ===\n",
		fmtBytes(analysis.SafeCleanableBytes), fmtBytes(analysis.ReviewCleanableBytes))
	for _, g := range analysis.Groups {
		fmt.Printf("- %-42s %10s (%d items, %s)\n", g.Title, fmtBytes(g.TotalBytes), g.ItemCount, g.Safety)
		for i := 0; i < len(g.Items) && i < 4; i++ {
			it := g.Items[i]
			fmt.Printf("    • %-38s %10s  %s\n", it.Name, fmtBytes(it.AllocBytes), it.Path)
		}
	}

	fmt.Printf("\n=== 'macOS & System Data' X-Ray Breakdown ===\n")
	for _, x := range analysis.XRay {
		fmt.Printf("- %-58s %10s [%s]\n", x.Title, fmtBytes(x.Bytes), x.Status)
	}
}
