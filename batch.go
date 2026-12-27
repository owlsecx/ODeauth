package main

// batch.go — directory batch analysis and a CI severity gate.
// Shared across the Owl Wireless "hook engine" tools (ODeauth / OHandshake /
// OKarma). Offline only: it reuses hookAnalyze on each capture file.

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Batch & CI-gate flags.
var (
	flagBatch  string
	flagFailOn string
)

// batchCaptureExts are the file extensions batch mode will pick up.
var batchCaptureExts = map[string]bool{
	".pcap": true, ".pcapng": true, ".cap": true, ".hex": true,
	".nmea": true, ".log": true, ".txt": true, ".ppi": true,
}

// failRank maps a --fail-on keyword to a severity rank. 0 = disabled, -1 = invalid.
func failRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "none":
		return 0
	case "low":
		return sevRank(SevLow)
	case "medium", "med":
		return sevRank(SevMedium)
	case "high":
		return sevRank(SevHigh)
	case "critical", "crit":
		return sevRank(SevCritical)
	}
	return -1
}

// gateExit returns 2 if any finding meets/exceeds the --fail-on threshold,
// otherwise 0 (also 0 when the gate is disabled).
func gateExit(rep *Report, failOn string) int {
	fr := failRank(failOn)
	if fr <= 0 {
		return 0
	}
	for _, f := range rep.Findings {
		if sevRank(f.Severity) >= fr {
			return 2
		}
	}
	return 0
}

// runBatch analyzes every capture in dir, prints an aggregate posture table,
// optionally writes a per-file report into outDir, and returns an exit code
// (2 if the --fail-on gate trips on any file, else 0).
func runBatch(dir, format, outDir, failOn string) int {
	if failRank(failOn) < 0 {
		errMsg("--fail-on must be one of: critical|high|medium|low|none")
		return 2
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		errMsg("--batch requires a directory: " + dir)
		return 2
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		errMsg(err.Error())
		return 2
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if batchCaptureExts[strings.ToLower(filepath.Ext(e.Name()))] {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(files)
	if len(files) == 0 {
		warnMsg("No capture files found in " + dir)
		return 0
	}
	if outDir != "" {
		if err := os.MkdirAll(outDir, 0755); err != nil {
			errMsg(err.Error())
			return 2
		}
	}
	sectionHeader(fmt.Sprintf("%s — Batch analysis (%d files)", APPNAME, len(files)))
	rows := [][]string{}
	gate, okN, badN := 0, 0, 0
	for _, fp := range files {
		rep, err := hookAnalyze(fp)
		if err != nil {
			rows = append(rows, []string{filepath.Base(fp), "ERR", "-", "-", "-", "-", "-"})
			badN++
			continue
		}
		rep.computeGrade()
		rep.sortFindings()
		c := rep.countBySeverity()
		rows = append(rows, []string{
			filepath.Base(fp),
			rep.Grade,
			fmt.Sprintf("%.0f", rep.Score),
			fmt.Sprintf("%d", c[SevCritical]),
			fmt.Sprintf("%d", c[SevHigh]),
			fmt.Sprintf("%d", c[SevMedium]),
			fmt.Sprintf("%d", c[SevLow]),
		})
		okN++
		if gateExit(rep, failOn) != 0 {
			gate = 2
		}
		if outDir != "" {
			base := strings.TrimSuffix(filepath.Base(fp), filepath.Ext(fp))
			if out, e := renderReport(rep, format); e == nil {
				_ = os.WriteFile(filepath.Join(outDir, base+"."+format), []byte(out), 0644)
			}
		}
	}
	table([]string{"FILE", "GRADE", "SCORE", "C", "H", "M", "L"}, rows)
	fmt.Println()
	okMsg(fmt.Sprintf("Analyzed %d file(s); %d failed to parse.", okN, badN))
	if outDir != "" {
		abs, _ := filepath.Abs(outDir)
		okMsg("Per-file reports written to: " + abs)
	}
	if gate != 0 {
		warnMsg("--fail-on " + failOn + ": threshold met — exiting non-zero for CI.")
	}
	return gate
}
