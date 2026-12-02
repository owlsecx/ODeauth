package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
//  Grading engine (A+ .. F) based on a 0..100 posture/quality score.
// ---------------------------------------------------------------------------

func gradeFromScore(score float64) string {
	switch {
	case score >= 97:
		return "A+"
	case score >= 93:
		return "A"
	case score >= 90:
		return "A-"
	case score >= 87:
		return "B+"
	case score >= 83:
		return "B"
	case score >= 80:
		return "B-"
	case score >= 77:
		return "C+"
	case score >= 73:
		return "C"
	case score >= 70:
		return "C-"
	case score >= 67:
		return "D+"
	case score >= 63:
		return "D"
	case score >= 60:
		return "D-"
	default:
		return "F"
	}
}

func gradeColor(g string) string {
	switch {
	case strings.HasPrefix(g, "A"):
		return GRN + B
	case strings.HasPrefix(g, "B"):
		return GRN
	case strings.HasPrefix(g, "C"):
		return YLW
	case strings.HasPrefix(g, "D"):
		return R
	default:
		return R + B
	}
}

func gradeLabel(g string) string {
	switch {
	case strings.HasPrefix(g, "A"):
		return "Excellent posture"
	case strings.HasPrefix(g, "B"):
		return "Good posture, minor gaps"
	case strings.HasPrefix(g, "C"):
		return "Fair, several weaknesses"
	case strings.HasPrefix(g, "D"):
		return "Poor, material exposure"
	default:
		return "Critical exposure"
	}
}

// ---------------------------------------------------------------------------
//  Severity model
// ---------------------------------------------------------------------------

const (
	SevInfo     = "INFO"
	SevLow      = "LOW"
	SevMedium   = "MEDIUM"
	SevHigh     = "HIGH"
	SevCritical = "CRITICAL"
)

func sevRank(s string) int {
	switch strings.ToUpper(s) {
	case SevCritical:
		return 5
	case SevHigh:
		return 4
	case SevMedium:
		return 3
	case SevLow:
		return 2
	case SevInfo:
		return 1
	}
	return 0
}

func sevColor(s string) string {
	switch strings.ToUpper(s) {
	case SevCritical:
		return R + B
	case SevHigh:
		return R
	case SevMedium:
		return YLW
	case SevLow:
		return W
	default:
		return GY
	}
}

func scoreToSeverity(score float64) string {
	switch {
	case score >= 9.0:
		return SevCritical
	case score >= 7.0:
		return SevHigh
	case score >= 4.0:
		return SevMedium
	case score >= 0.1:
		return SevLow
	default:
		return SevInfo
	}
}

// sarifLevel maps severity to SARIF result levels.
func sarifLevel(s string) string {
	switch strings.ToUpper(s) {
	case SevCritical, SevHigh:
		return "error"
	case SevMedium:
		return "warning"
	case SevLow:
		return "note"
	}
	return "none"
}

// ============================================================================
//  Findings + Report model and 5-format export engine
// ============================================================================

type Finding struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Score       float64  `json:"score"`
	Entity      string   `json:"entity"`
	Detail      string   `json:"detail"`
	Remediation string   `json:"remediation"`
	MITRE       []string `json:"mitre,omitempty"`
}

type Report struct {
	Tool      string            `json:"tool"`
	Version   string            `json:"version"`
	Target    string            `json:"target"`
	Generated string            `json:"generated"`
	Grade     string            `json:"grade"`
	Score     float64           `json:"score"`
	Summary   map[string]string `json:"summary"`
	Findings  []Finding         `json:"findings"`
	Data      interface{}       `json:"data,omitempty"` // tool-specific structured detail (JSON export)
	TextBody  string            `json:"-"`
}

func newReport(target string) *Report {
	return &Report{
		Tool:      APPNAME,
		Version:   VERSION,
		Target:    target,
		Generated: time.Now().UTC().Format(time.RFC3339),
		Summary:   map[string]string{},
	}
}

func (rep *Report) add(f Finding) {
	if f.Severity == "" {
		f.Severity = scoreToSeverity(f.Score)
	}
	rep.Findings = append(rep.Findings, f)
}

func (rep *Report) sortFindings() {
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		ri, rj := sevRank(rep.Findings[i].Severity), sevRank(rep.Findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return rep.Findings[i].Score > rep.Findings[j].Score
	})
}

func (rep *Report) countBySeverity() map[string]int {
	m := map[string]int{}
	for _, f := range rep.Findings {
		m[strings.ToUpper(f.Severity)]++
	}
	return m
}

// computeGrade derives a posture grade from finding severities.
func (rep *Report) computeGrade() {
	penalty := 0.0
	for _, f := range rep.Findings {
		switch strings.ToUpper(f.Severity) {
		case SevCritical:
			penalty += 22
		case SevHigh:
			penalty += 12
		case SevMedium:
			penalty += 6
		case SevLow:
			penalty += 2
		}
	}
	score := clamp(100-penalty, 0, 100)
	rep.Score = score
	rep.Grade = gradeFromScore(score)
}

func summaryKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// ---------------------------------------------------------------------------
//  Export: TXT
// ---------------------------------------------------------------------------

func exportTXT(rep *Report) string {
	var sb strings.Builder
	w := 72
	sb.WriteString(hr(w) + "\n")
	sb.WriteString(fmt.Sprintf("%s  —  %s\n", APPNAME, TAGLINE))
	sb.WriteString("Author: khaled.s.haddad    Website: owlsec.org\n")
	sb.WriteString(hr(w) + "\n")
	sb.WriteString(fmt.Sprintf("Target     : %s\n", rep.Target))
	sb.WriteString(fmt.Sprintf("Generated  : %s\n", rep.Generated))
	sb.WriteString(fmt.Sprintf("Version    : %s\n", rep.Version))
	sb.WriteString(fmt.Sprintf("Posture    : %s  (score %.1f/100 — %s)\n", rep.Grade, rep.Score, gradeLabel(rep.Grade)))
	sb.WriteString(hr(w) + "\n\n")
	if len(rep.Summary) > 0 {
		sb.WriteString("SUMMARY\n")
		for _, k := range summaryKeys(rep.Summary) {
			sb.WriteString(fmt.Sprintf("  %-24s %s\n", k+":", rep.Summary[k]))
		}
		sb.WriteString("\n")
	}
	if rep.TextBody != "" {
		sb.WriteString(rep.TextBody)
		sb.WriteString("\n")
	}
	counts := rep.countBySeverity()
	sb.WriteString(fmt.Sprintf("FINDINGS (%d)  [C:%d H:%d M:%d L:%d I:%d]\n",
		len(rep.Findings), counts[SevCritical], counts[SevHigh],
		counts[SevMedium], counts[SevLow], counts[SevInfo]))
	sb.WriteString(hr(w) + "\n")
	for i, f := range rep.Findings {
		sb.WriteString(fmt.Sprintf("[%d] (%s) %s\n", i+1, f.Severity, f.Title))
		if f.Entity != "" {
			sb.WriteString(fmt.Sprintf("    Entity : %s\n", f.Entity))
		}
		if f.Detail != "" {
			sb.WriteString(fmt.Sprintf("    Detail : %s\n", f.Detail))
		}
		if len(f.MITRE) > 0 {
			sb.WriteString(fmt.Sprintf("    MITRE  : %s\n", strings.Join(f.MITRE, ", ")))
		}
		if f.Remediation != "" {
			sb.WriteString(fmt.Sprintf("    Fix    : %s\n", f.Remediation))
		}
		sb.WriteString("\n")
	}
	sb.WriteString(hr(w) + "\n")
	sb.WriteString("Authorized testing only. Generated by " + APPNAME + " v" + VERSION + ".\n")
	return sb.String()
}

// ---------------------------------------------------------------------------
//  Export: Markdown
// ---------------------------------------------------------------------------

func exportMD(rep *Report) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# %s — Report\n\n", APPNAME))
	sb.WriteString(fmt.Sprintf("*%s*\n\n", TAGLINE))
	sb.WriteString(fmt.Sprintf("- **Target:** %s\n", rep.Target))
	sb.WriteString(fmt.Sprintf("- **Generated:** %s\n", rep.Generated))
	sb.WriteString(fmt.Sprintf("- **Version:** %s\n", rep.Version))
	sb.WriteString(fmt.Sprintf("- **Posture:** `%s` (score %.1f/100 — %s)\n\n", rep.Grade, rep.Score, gradeLabel(rep.Grade)))
	if len(rep.Summary) > 0 {
		sb.WriteString("## Summary\n\n")
		sb.WriteString("| Metric | Value |\n|---|---|\n")
		for _, k := range summaryKeys(rep.Summary) {
			sb.WriteString(fmt.Sprintf("| %s | %s |\n", k, rep.Summary[k]))
		}
		sb.WriteString("\n")
	}
	if rep.TextBody != "" {
		sb.WriteString("## Details\n\n```\n")
		sb.WriteString(rep.TextBody)
		sb.WriteString("\n```\n\n")
	}
	sb.WriteString(fmt.Sprintf("## Findings (%d)\n\n", len(rep.Findings)))
	sb.WriteString("| # | Severity | Title | Entity | MITRE |\n|---|---|---|---|---|\n")
	for i, f := range rep.Findings {
		sb.WriteString(fmt.Sprintf("| %d | %s | %s | %s | %s |\n",
			i+1, f.Severity, mdEsc(f.Title), mdEsc(f.Entity), strings.Join(f.MITRE, " ")))
	}
	sb.WriteString("\n")
	for i, f := range rep.Findings {
		sb.WriteString(fmt.Sprintf("### %d. %s (%s)\n\n", i+1, f.Title, f.Severity))
		if f.Entity != "" {
			sb.WriteString(fmt.Sprintf("- **Entity:** %s\n", f.Entity))
		}
		if f.Detail != "" {
			sb.WriteString(fmt.Sprintf("- **Detail:** %s\n", f.Detail))
		}
		if f.Remediation != "" {
			sb.WriteString(fmt.Sprintf("- **Remediation:** %s\n", f.Remediation))
		}
		if len(f.MITRE) > 0 {
			sb.WriteString(fmt.Sprintf("- **MITRE ATT&CK:** %s\n", strings.Join(f.MITRE, ", ")))
		}
		sb.WriteString("\n")
	}
	sb.WriteString("\n---\n*Authorized testing only. " + APPNAME + " v" + VERSION + " — owlsec.org*\n")
	return sb.String()
}

func mdEsc(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

// ---------------------------------------------------------------------------
//  Export: JSON
// ---------------------------------------------------------------------------

func exportJSON(rep *Report) string {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(b)
}

// ---------------------------------------------------------------------------
//  Export: CSV
// ---------------------------------------------------------------------------

func exportCSV(rep *Report) string {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.Write([]string{"index", "severity", "score", "title", "entity", "detail", "mitre", "remediation"})
	for i, f := range rep.Findings {
		w.Write([]string{
			strconv.Itoa(i + 1),
			f.Severity,
			fmt.Sprintf("%.1f", f.Score),
			f.Title,
			f.Entity,
			f.Detail,
			strings.Join(f.MITRE, " "),
			f.Remediation,
		})
	}
	w.Flush()
	return buf.String()
}

// ---------------------------------------------------------------------------
//  Export: SARIF 2.1.0
// ---------------------------------------------------------------------------

func exportSARIF(rep *Report) string {
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifProps struct {
		Severity string   `json:"severity,omitempty"`
		Score    float64  `json:"score,omitempty"`
		MITRE    []string `json:"mitre,omitempty"`
		Entity   string   `json:"entity,omitempty"`
	}
	type sarifRule struct {
		ID               string     `json:"id"`
		Name             string     `json:"name"`
		ShortDescription sarifMsg   `json:"shortDescription"`
		FullDescription  sarifMsg   `json:"fullDescription"`
		HelpURI          string     `json:"helpUri,omitempty"`
		Properties       sarifProps `json:"properties"`
	}
	type sarifArtifactLoc struct {
		URI string `json:"uri"`
	}
	type sarifRegion struct {
		StartLine int `json:"startLine"`
	}
	type sarifPhysLoc struct {
		ArtifactLocation sarifArtifactLoc `json:"artifactLocation"`
		Region           sarifRegion      `json:"region"`
	}
	type sarifLoc struct {
		PhysicalLocation sarifPhysLoc `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID     string     `json:"ruleId"`
		Level      string     `json:"level"`
		Message    sarifMsg   `json:"message"`
		Locations  []sarifLoc `json:"locations"`
		Properties sarifProps `json:"properties"`
	}
	type sarifDriver struct {
		Name           string      `json:"name"`
		Version        string      `json:"version"`
		InformationURI string      `json:"informationUri"`
		Rules          []sarifRule `json:"rules"`
	}
	type sarifToolBlock struct {
		Driver sarifDriver `json:"driver"`
	}
	type sarifRun struct {
		Tool    sarifToolBlock `json:"tool"`
		Results []sarifResult  `json:"results"`
	}
	type sarifDoc struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}

	ruleIdx := map[string]bool{}
	var rules []sarifRule
	var results []sarifResult
	for i, f := range rep.Findings {
		rid := f.ID
		if rid == "" {
			rid = fmt.Sprintf("%s-RULE-%d", APPNAME, i+1)
		}
		if !ruleIdx[rid] {
			ruleIdx[rid] = true
			rules = append(rules, sarifRule{
				ID:               rid,
				Name:             f.Title,
				ShortDescription: sarifMsg{Text: f.Title},
				FullDescription:  sarifMsg{Text: f.Detail},
				HelpURI:          "https://owlsec.org",
				Properties:       sarifProps{Severity: f.Severity, Score: f.Score, MITRE: f.MITRE},
			})
		}
		entity := f.Entity
		if entity == "" {
			entity = rep.Target
		}
		results = append(results, sarifResult{
			RuleID:  rid,
			Level:   sarifLevel(f.Severity),
			Message: sarifMsg{Text: f.Detail},
			Locations: []sarifLoc{{PhysicalLocation: sarifPhysLoc{
				ArtifactLocation: sarifArtifactLoc{URI: entity},
				Region:           sarifRegion{StartLine: 1},
			}}},
			Properties: sarifProps{Severity: f.Severity, Score: f.Score, MITRE: f.MITRE, Entity: f.Entity},
		})
	}
	doc := sarifDoc{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifToolBlock{Driver: sarifDriver{
				Name:           APPNAME,
				Version:        VERSION,
				InformationURI: "https://owlsec.org",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(b)
}

// renderReport returns the report in the requested format.
func renderReport(rep *Report, format string) (string, error) {
	switch strings.ToLower(format) {
	case "txt", "text", "":
		return exportTXT(rep), nil
	case "md", "markdown":
		return exportMD(rep), nil
	case "json":
		return exportJSON(rep), nil
	case "csv":
		return exportCSV(rep), nil
	case "sarif":
		return exportSARIF(rep), nil
	}
	return "", fmt.Errorf("unknown format %q (use txt|md|json|csv|sarif)", format)
}

// writeReport emits to stdout or a file.
func writeReport(rep *Report, format, outPath string) error {
	out, err := renderReport(rep, format)
	if err != nil {
		return err
	}
	if outPath == "" {
		fmt.Print(out)
		if !strings.HasSuffix(out, "\n") {
			fmt.Println()
		}
		return nil
	}
	if err := os.WriteFile(outPath, []byte(out), 0644); err != nil {
		return err
	}
	abs, _ := filepath.Abs(outPath)
	okMsg("Report written: " + abs + " (" + format + ")")
	return nil
}

// ============================================================================
//  HOW TO USE renderer (mandatory help view) + CLI plumbing
// ============================================================================

type howSection struct {
	Title string
	Lines []string
}

// renderHowto prints the full HOW TO USE screen with the cyan owl UI.
func renderHowto(secs []howSection) {
	clear()
	banner()
	for _, s := range secs {
		sectionHeader(s.Title)
		for _, ln := range s.Lines {
			if strings.HasPrefix(ln, "#") {
				fmt.Println("  " + col(strings.TrimPrefix(ln, "#"), YLW+B))
			} else if strings.HasPrefix(ln, "- ") {
				bullet(strings.TrimPrefix(ln, "- "))
			} else if ln == "" {
				fmt.Println()
			} else {
				fmt.Println("  " + col(ln, W))
			}
		}
	}
	fmt.Println()
	line(64)
	fmt.Println("  " + col("Authorized testing only — written permission required.", OR+B))
}

// legalWarningLines is the standard LEGAL & ETHICAL WARNING block shared by all
// tools (each tool appends protocol-specific notes).
func legalWarningLines() []string {
	return []string{
		"This tool is for AUTHORIZED security testing and education ONLY.",
		"",
		"- Use ONLY on networks, devices and spectrum you own or have",
		"  EXPLICIT WRITTEN PERMISSION to assess.",
		"- Interception, jamming, deauthentication or spoofing of radio",
		"  networks without authorization is ILLEGAL in most jurisdictions",
		"  (e.g. CFAA, Computer Misuse Act, Wireless Telegraphy Act, RF",
		"  regulatory law) and may carry criminal penalties.",
		"- This build operates OFFLINE on capture/log files you supply; it",
		"  does not transmit, inject, or control any radio hardware.",
		"- You are solely responsible for lawful, ethical use. The author",
		"  (khaled.s.haddad) and owlsec.org accept NO liability for misuse.",
	}
}

func navigationLines(items []string) []string {
	out := []string{"Use the number keys shown in the main menu:"}
	out = append(out, "")
	for i, it := range items {
		out = append(out, fmt.Sprintf("- [%02d] %s", i+1, it))
	}
	out = append(out, "- [00] Exit the program")
	out = append(out, "")
	out = append(out, "Press Enter at any [↩] prompt to return to the menu.")
	return out
}

// ---------------------------------------------------------------------------
//  CLI helpers
// ---------------------------------------------------------------------------

func printVersion() {
	fmt.Printf("%s v%s — %s\n", APPNAME, VERSION, SUITE)
	fmt.Println("Author : khaled.s.haddad")
	fmt.Println("Website: owlsec.org")
	fmt.Println("Build  : Go stdlib, static (CGO disabled) — " + SUITE)
}

// severitySummaryLine renders a compact finding tally.
func severitySummaryLine(rep *Report) string {
	c := rep.countBySeverity()
	return fmt.Sprintf("Critical:%d High:%d Medium:%d Low:%d Info:%d",
		c[SevCritical], c[SevHigh], c[SevMedium], c[SevLow], c[SevInfo])
}

// printFindingsTable renders findings to the interactive TUI.
func printFindingsTable(rep *Report) {
	if len(rep.Findings) == 0 {
		info("No findings for this run.")
		return
	}
	rows := [][]string{}
	for i, f := range rep.Findings {
		rows = append(rows, []string{
			strconv.Itoa(i + 1),
			f.Severity,
			truncStr(f.Title, 34),
			truncStr(f.Entity, 20),
			strings.Join(f.MITRE, " "),
		})
	}
	table([]string{"#", "SEVERITY", "FINDING", "ENTITY", "MITRE"}, rows)
}

// gradeBanner prints the posture grade with color.
func gradeBanner(rep *Report) {
	rep.computeGrade()
	g := rep.Grade
	fmt.Println()
	fmt.Println("  " + col(" POSTURE GRADE ", gradeColor(g)+"\033[7m") + "  " +
		col(g, gradeColor(g)) + col(fmt.Sprintf("   score %.1f/100 — %s", rep.Score, gradeLabel(g)), GY))
}

// writeOrShow writes the report (file or stdout) and reports status in the TUI.
func writeOrShow(rep *Report, format, out string) {
	if err := writeReport(rep, format, out); err != nil {
		errMsg(err.Error())
	}
}

// chooseFormat validates a format string.
func chooseFormat(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "txt", "md", "json", "csv", "sarif":
		return s
	}
	return "txt"
}
