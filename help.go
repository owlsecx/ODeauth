package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"ODeauth reads Wi-Fi capture files (pcap / pcapng) offline and detects deauthentication and disassociation attacks. It measures the peak frame rate, broadcast deauths and micro-bursts, and identifies the attacking sources and the victims. It also flags spoofed MAC addresses (sequence numbers and two signal levels from one MAC), checks whether the network uses PMF (802.11w), groups frames into attack waves and maps them to channels.",
	"It never transmits anything. It only reads files you give it.",
}

var owlHelpFlow = []string{
	"Type the number of an option (1 or 01) and press Enter. Start with [01] and give it a capture file, or try [02] to see a full example without one. Every screen ends with \"Press Enter to continue\" and returns here. [H] opens this help, [0] or q quits.",
	"The capture must contain 802.11 management frames, so record in monitor mode (for example with airodump-ng, tcpdump -I or Wireshark).",
}

var owlHelpMenu = []owlHelpItem{
	{"01", "Analyze capture: give the path of a .pcap / .pcapng file. Prints a summary (frames, peak rate, sources, victims, PMF status ...), a findings table and an A+..F grade. The result is kept for [05] and [06]."},
	{"02", "Run synthetic demo: analyzes a built-in fake flood so you can see every type of finding. No file needed."},
	{"03", "Reason code reference: table of IEEE 802.11 reason codes (e.g. 7 = class 3 frame from a non-associated station). Attack tools usually use a fixed code."},
	{"04", "Deauth frame lab: shows the bytes of a sample deauth frame field by field (hex dump) for learning. Use --reason N on the command line to choose the reason code. Nothing is sent."},
	{"05", "Show last report: prints the most recent analysis again."},
	{"06", "Export report: choose txt, md, json, csv or sarif and an output file (blank = print to screen)."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "A few deauths are normal (clients leaving). Dozens per second, broadcast deauths or bursts under 2 ms point to an attack tool."},
	{"*", "If the access point requires PMF (802.11w), forged deauths have no effect. ODeauth tells you whether PMF is on."},
	{"*", "--window N changes the flood-rate window and --wave-gap N the pause that splits attack waves (see next page)."},
	{"*", "Use only on networks you own or are allowed to test. The legal notes are on page 3."},
}

func owlHelpCLI() {
	printUsage()
	pause()
	renderHowto(hookHowto())
}
