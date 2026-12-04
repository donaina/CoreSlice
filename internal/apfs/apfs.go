package apfs

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type VolumeInfo struct {
	DeviceIdentifier string   `json:"deviceIdentifier"`
	Name             string   `json:"name"`
	Roles            []string `json:"roles"`
	RolePrimary      string   `json:"rolePrimary"`
	CapacityInUse    int64    `json:"capacityInUse"`
	FileVault        bool     `json:"fileVault"`
}

type SnapshotInfo struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"` // "os_update" | "time_machine" | "other"
	Deletable  bool   `json:"deletable"`
	Note       string `json:"note"`
}

type ContainerReport struct {
	ContainerRef     string         `json:"containerRef"`
	PhysicalDisk     string         `json:"physicalDisk"`
	CapacityCeiling  int64          `json:"capacityCeiling"`
	CapacityFree     int64          `json:"capacityFree"`
	CapacityUsed     int64          `json:"capacityUsed"`
	UsedPercent      float64        `json:"usedPercent"`
	Volumes          []VolumeInfo   `json:"volumes"`
	DataBytes        int64          `json:"dataBytes"`
	SystemBytes      int64          `json:"systemBytes"`
	VMBytes          int64          `json:"vmBytes"`
	PrebootBytes     int64          `json:"prebootBytes"`
	RecoveryBytes    int64          `json:"recoveryBytes"`
	UpdateBytes      int64          `json:"updateBytes"`
	TrashBytes       int64          `json:"trashBytes"`
	TrashItemCount   int            `json:"trashItemCount"`
	TrashPath        string         `json:"trashPath"`
	Snapshots        []SnapshotInfo `json:"snapshots"`
	InspectedAt      time.Time      `json:"inspectedAt"`
}

type diskutilPlist struct {
	Containers []struct {
		ContainerReference      string `json:"ContainerReference"`
		DesignatedPhysicalStore string `json:"DesignatedPhysicalStore"`
		CapacityCeiling         int64  `json:"CapacityCeiling"`
		CapacityFree            int64  `json:"CapacityFree"`
		Volumes                 []struct {
			DeviceIdentifier string   `json:"DeviceIdentifier"`
			Name             string   `json:"Name"`
			Roles            []string `json:"Roles"`
			CapacityInUse    int64    `json:"CapacityInUse"`
			FileVault        bool     `json:"FileVault"`
		} `json:"Volumes"`
	} `json:"Containers"`
}

func Inspect() (*ContainerReport, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	report := &ContainerReport{
		InspectedAt: time.Now(),
	}

	home, _ := os.UserHomeDir()
	if home != "" {
		trashPath := filepath.Join(home, ".Trash")
		report.TrashPath = trashPath
		report.TrashBytes, report.TrashItemCount = measureDirQuick(trashPath)
	}

	// Run diskutil apfs list -plist -> plutil -convert json
	plistBytes, err := exec.CommandContext(ctx, "diskutil", "apfs", "list", "-plist").Output()
	if err == nil && len(plistBytes) > 0 {
		plCmd := exec.CommandContext(ctx, "plutil", "-convert", "json", "-o", "-", "-")
		plCmd.Stdin = bytes.NewReader(plistBytes)
		jsonBytes, err := plCmd.Output()
		if err == nil {
			var parsed diskutilPlist
			if json.Unmarshal(jsonBytes, &parsed) == nil && len(parsed.Containers) > 0 {
				// Pick the container that holds the Data/System volume (largest or with Data role)
				chosenIdx := 0
				for idx, c := range parsed.Containers {
					for _, v := range c.Volumes {
						for _, r := range v.Roles {
							if r == "Data" || r == "System" {
								chosenIdx = idx
								break
							}
						}
					}
				}
				c := parsed.Containers[chosenIdx]
				report.ContainerRef = c.ContainerReference
				report.PhysicalDisk = c.DesignatedPhysicalStore
				report.CapacityCeiling = c.CapacityCeiling
				report.CapacityFree = c.CapacityFree
				report.CapacityUsed = c.CapacityCeiling - c.CapacityFree
				if c.CapacityCeiling > 0 {
					report.UsedPercent = float64(report.CapacityUsed) * 100.0 / float64(c.CapacityCeiling)
				}
				for _, v := range c.Volumes {
					primary := "Other"
					if len(v.Roles) > 0 {
						primary = v.Roles[0]
					}
					report.Volumes = append(report.Volumes, VolumeInfo{
						DeviceIdentifier: v.DeviceIdentifier,
						Name:             v.Name,
						Roles:            v.Roles,
						RolePrimary:      primary,
						CapacityInUse:    v.CapacityInUse,
						FileVault:        v.FileVault,
					})
					switch primary {
					case "Data":
						report.DataBytes += v.CapacityInUse
					case "System":
						report.SystemBytes += v.CapacityInUse
					case "VM":
						report.VMBytes += v.CapacityInUse
					case "Preboot":
						report.PrebootBytes += v.CapacityInUse
					case "Recovery":
						report.RecoveryBytes += v.CapacityInUse
					case "Update":
						report.UpdateBytes += v.CapacityInUse
					}
				}
			}
		}
	}

	// Fallback if diskutil didn't populate ceiling
	if report.CapacityCeiling == 0 {
		var st syscall.Statfs_t
		if err := syscall.Statfs("/System/Volumes/Data", &st); err == nil {
			report.CapacityCeiling = int64(st.Blocks) * int64(st.Bsize)
			report.CapacityFree = int64(st.Bavail) * int64(st.Bsize)
			report.CapacityUsed = report.CapacityCeiling - report.CapacityFree
			report.DataBytes = report.CapacityUsed
			if report.CapacityCeiling > 0 {
				report.UsedPercent = float64(report.CapacityUsed) * 100.0 / float64(report.CapacityCeiling)
			}
		}
	}

	// List local APFS snapshots
	snapCtx, snapCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer snapCancel()
	snapOut, err := exec.CommandContext(snapCtx, "tmutil", "listlocalsnapshots", "/").Output()
	if err == nil {
		lines := strings.Split(string(snapOut), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "Snapshots for") {
				continue
			}
			s := SnapshotInfo{Name: line}
			switch {
			case strings.Contains(line, "com.apple.os.update"):
				s.Kind = "os_update"
				s.Deletable = false
				s.Note = "Staged macOS Software Update snapshot. Cleared automatically after completing or restarting for macOS update in System Settings > General > Software Update."
			case strings.Contains(line, "com.apple.TimeMachine"):
				s.Kind = "time_machine"
				s.Deletable = true
				s.Note = "Time Machine local APFS snapshot retaining deleted blocks. Safe to thin/purge to reclaim space immediately."
			default:
				s.Kind = "other"
				s.Deletable = false
				s.Note = "APFS volume snapshot."
			}
			report.Snapshots = append(report.Snapshots, s)
		}
	}

	return report, nil
}

func measureDirQuick(root string) (int64, int) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0, 0
	}
	var total int64
	count := len(entries)
	var walk func(p string)
	walk = func(p string) {
		var st syscall.Stat_t
		if err := syscall.Lstat(p, &st); err != nil {
			return
		}
		if (st.Mode & syscall.S_IFMT) == syscall.S_IFDIR {
			sub, err := os.ReadDir(p)
			if err != nil {
				return
			}
			for _, e := range sub {
				walk(filepath.Join(p, e.Name()))
			}
			return
		}
		total += st.Blocks * 512
	}
	for _, e := range entries {
		walk(filepath.Join(root, e.Name()))
	}
	return total, count
}
