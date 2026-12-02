package main

import (
	"fmt"
	"strconv"
	"strings"
)

type menuAction struct {
	label string
	desc  string
	run   func()
}

// standardInteractive drives the menu-based cyan owl TUI loop.
func standardInteractive() {
	for {
		acts := hookActions()
		items := make([]menuItem, 0, len(acts)+1)
		for i, a := range acts {
			items = append(items, menuItem{key: fmt.Sprintf("%02d", i+1), name: a.label, desc: a.desc, clr: CY + B})
		}
		sel := strings.TrimSpace(menu(TAGLINE, items))
		if sel == "00" || sel == "0" || strings.EqualFold(sel, "q") || strings.EqualFold(sel, "exit") {
			clear()
			banner()
			okMsg("Session closed. Authorized testing only — stay ethical.")
			return
		}
		if strings.EqualFold(sel, "h") || strings.EqualFold(sel, "help") || sel == "?" {
			tuiHelp()
			continue
		}
		n, err := strconv.Atoi(sel)
		if err != nil {
			continue
		}
		if n >= 1 && n <= len(acts) {
			clear()
			banner()
			acts[n-1].run()
			pause()
			continue
		}
	}
}

// ---------------------------------------------------------------------------
//  Interactive helpers shared by tools
// ---------------------------------------------------------------------------

// promptExistingPath asks for a file path and validates it exists.
func promptExistingPath(label string) (string, bool) {
	p := prompt(label)
	p = strings.TrimSpace(p)
	if p == "" {
		warnMsg("No path entered.")
		return "", false
	}
	if !fileExists(p) {
		errMsg("File not found: " + p)
		return "", false
	}
	return p, true
}

// interactiveExport writes lastReport in a chosen format.
func interactiveExport() {
	if lastReport == nil {
		warnMsg("No report yet. Run an analysis or the demo first.")
		return
	}
	sectionHeader("Export Report")
	f := chooseFormat(prompt("format txt|md|json|csv|sarif"))
	out := prompt("output file (blank = screen)")
	writeOrShow(lastReport, f, strings.TrimSpace(out))
}

// showLastReport renders the last report to the TUI.
func showLastReport() {
	if lastReport == nil {
		warnMsg("No report yet. Run an analysis or the demo first.")
		return
	}
	sectionHeader("Last Report — " + lastReport.Target)
	for _, k := range summaryKeys(lastReport.Summary) {
		kvRow(k, lastReport.Summary[k])
	}
	fmt.Println()
	printFindingsTable(lastReport)
	gradeBanner(lastReport)
}

// runDemoInteractive runs the synthetic demo inside the TUI.
func runDemoInteractive() {
	sectionHeader("Synthetic Demo")
	info("Generating self-contained sample data...")
	rep := hookDemo()
	rep.computeGrade()
	rep.sortFindings()
	lastReport = rep
	okMsg("Demo analysis complete.")
	fmt.Println()
	for _, k := range summaryKeys(rep.Summary) {
		kvRow(k, rep.Summary[k])
	}
	fmt.Println()
	printFindingsTable(rep)
	gradeBanner(rep)
}

// analyzeInteractive prompts for a file and runs the tool's analyzer.
func analyzeInteractive() {
	sectionHeader("Analyze Input File")
	p, ok := promptExistingPath("path to capture/log file")
	if !ok {
		return
	}
	info("Analyzing " + p + " ...")
	rep, err := hookAnalyze(p)
	if err != nil {
		errMsg(err.Error())
		return
	}
	rep.computeGrade()
	rep.sortFindings()
	lastReport = rep
	okMsg("Analysis complete.")
	fmt.Println()
	for _, k := range summaryKeys(rep.Summary) {
		kvRow(k, rep.Summary[k])
	}
	fmt.Println()
	printFindingsTable(rep)
	gradeBanner(rep)
}
