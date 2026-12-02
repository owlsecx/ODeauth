package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"path/filepath"
	"strings"
)

// dxSelfTest exercises the parser, analyzer and detector against crafted and
// synthetic inputs. It returns (pass, fail) counts and prints one line each.
func dxSelfTest() (int, int) {
	pass, fail := 0, 0
	check := func(name string, cond bool) {
		if cond {
			pass++
			okMsg(name)
		} else {
			fail++
			errMsg("FAIL: " + name)
		}
	}
	if b, err := parseMAC("3c:07:54:11:22:33"); err == nil {
		check("parseMAC/macStr round-trip", macStr(b) == "3c:07:54:11:22:33")
	} else {
		check("parseMAC basic", false)
	}
	check("macIsBroadcast(ff:...)", macIsBroadcast([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}))
	check("vendor OUI lookup (Cisco)", lookupVendorStr("00:1a:2b:aa:bb:cc") == "Cisco")
	check("reason 7 text", dxReason(7) == "Class 3 frame from non-associated STA")
	check("reason unknown fallback", strings.Contains(dxReason(250), "250"))

	fr := dxBuildDeauth(
		[]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		[]byte{0x00, 0x1a, 0x2b, 0xaa, 0xbb, 0xcc},
		[]byte{0x00, 0x1a, 0x2b, 0xaa, 0xbb, 0xcc}, 7, false)
	if f, err := parseDot11(fr); err == nil {
		check("parseDot11 type=Management", f.Type == TypeMgmt)
		check("parseDot11 subtype=Deauth", f.Subtype == MgmtDeauth)
		check("deauth reason round-trip", len(f.Body) >= 2 && int(binary.LittleEndian.Uint16(f.Body[0:2])) == 7)
	} else {
		check("parseDot11 crafted deauth", false)
	}

	rt := []byte{0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00}
	if _, payload := parseRadiotap(append(rt, fr...)); true {
		check("radiotap header stripped", len(payload) == len(fr))
	}

	g, n := dxBurstMetrics([]dxEvent{{TsSec: 1, TsUsec: 0}, {TsSec: 1, TsUsec: 1000}})
	check("dxBurstMetrics gap in ms", g > 0.9 && g < 1.1 && n == 1)

	check("dxSeqDelta wraps 4095->0 forward", dxSeqDelta(4095, 0) == 1)
	check("dxSeqDelta detects regression", dxSeqDelta(100, 90) == -10)
	{
		// A frozen counter is spoofed; a monotonically incrementing counter is
		// a genuine station and must not be flagged.
		var spoof, legit []dxEvent
		for i := 0; i < 20; i++ {
			spoof = append(spoof, dxEvent{Src: "aa:aa:aa:aa:aa:aa", Seq: 0})
			legit = append(legit, dxEvent{Src: "bb:bb:bb:bb:bb:bb", Seq: 100 + i})
		}
		ss := dxSeqAnalysis(spoof)
		check("seq-analysis flags frozen counter", len(ss) == 1 && ss[0].Verdict == "static")
		check("seq-analysis clears incrementing counter", len(dxSeqAnalysis(legit)) == 0)
		// Retries legitimately repeat the counter and must be ignored.
		var retries []dxEvent
		for i := 0; i < 20; i++ {
			retries = append(retries, dxEvent{Src: "cc:cc:cc:cc:cc:cc", Seq: 7, Retry: true})
		}
		check("seq-analysis ignores retransmissions", len(dxSeqAnalysis(retries)) == 0)
	}
	{
		// Victim↔BSSID correlation: the heaviest (BSS,victim) pair surfaces,
		// and a source hitting two BSSIDs (≥3 frames each) is flagged.
		var ev []dxEvent
		for i := 0; i < 6; i++ {
			ev = append(ev, dxEvent{Src: "b1", Dst: "v1", BSSID: "b1"})
		}
		for i := 0; i < 4; i++ {
			ev = append(ev, dxEvent{Src: "s9", Dst: "v2", BSSID: "b1"})
			ev = append(ev, dxEvent{Src: "s9", Dst: "v3", BSSID: "b2"})
		}
		r := &dxResult{ByBSSID: map[string]int{}, Events: ev}
		dxCorrelate(r)
		check("correlate surfaces top victim link", len(r.Links) > 0 && r.Links[0].Victim == "v1" && r.Links[0].BSSID == "b1" && r.Links[0].TopSrc == "b1")
		check("correlate flags multi-BSSID source", len(r.MultiBSSID) == 1 && r.MultiBSSID[0].Src == "s9" && len(r.MultiBSSID[0].BSSIDs) == 2)
	}

	{
		// RSSI split: two interleaved bands are flagged; a client walking away
		// (one gradual shift) and a steady radio are not.
		var split, walk, steady []dxEvent
		for i := 0; i < 30; i++ {
			sig := -70
			if i%3 == 0 {
				sig = -40
			}
			split = append(split, dxEvent{Src: "aa", Signal: sig, HasSignal: true})
			walk = append(walk, dxEvent{Src: "bb", Signal: -40 - i*2, HasSignal: true})
			steady = append(steady, dxEvent{Src: "cc", Signal: -55 + i%3, HasSignal: true})
		}
		rs := dxRSSIAnalysis(split)
		check("rssi flags interleaved signal bands", len(rs) == 1 && rs[0].Split)
		check("rssi clears client walking away", !dxRSSIAnalysis(walk)[0].Split)
		check("rssi clears steady radio", !dxRSSIAnalysis(steady)[0].Split)
	}
	{
		ev := []dxEvent{{TsSec: 0}, {TsSec: 0, TsUsec: 100000}, {TsSec: 10}, {TsSec: 10, TsUsec: 100000}, {TsSec: 30}}
		w := dxWaves(ev, 5)
		check("waves split on silence gaps", len(w) == 3 && w[0].Frames == 2 && w[2].Frames == 1)
		check("wave offsets relative to start", len(w) == 3 && w[1].StartSec == 10 && w[2].StartSec == 30)
	}
	check("2.4GHz overlapping channels merge (6/7)", !dxChanDistinct(2437, 2442))
	check("2.4GHz non-overlapping channels distinct (1/6)", dxChanDistinct(2412, 2437))
	check("5GHz channels distinct (36/40)", dxChanDistinct(5180, 5200))
	{
		ap := []byte{0x00, 0x1a, 0x2b, 0x01, 0x02, 0x03}
		f3, _ := parseDot11(craftBeaconSec(ap, "sae", 36, "WPA3-SAE"))
		f2, _ := parseDot11(craftBeaconSec(ap, "psk", 6, "WPA2-PSK"))
		b3, ok3 := dxParseBSSInfo(f3)
		b2, ok2 := dxParseBSSInfo(f2)
		check("beacon RSN: WPA3-SAE requires PMF", ok3 && b3.MFPReq && b3.Security == "WPA3-SAE")
		check("beacon RSN: WPA2-PSK without PMF", ok2 && !b2.MFPCap && b2.Channel == 6)
		// 6 GHz without a beacon still implies mandatory PMF.
		r := &dxResult{BSSInfo: map[string]dxBSSInfo{}, Events: []dxEvent{{BSSID: "b6", FreqMHz: 5975}}}
		p := dxPMFPosture(r)
		check("6 GHz BSS posture = PMF required", len(p) == 1 && p[0].PMF == "required" && p[0].Unprotected == 1)
	}
	{
		// A protected deauth keeps its encrypted reason out of the histogram.
		fr := dxBuildDeauth([]byte{1, 2, 3, 4, 5, 6}, []byte{0, 0x1a, 0x2b, 1, 1, 1}, []byte{0, 0x1a, 0x2b, 1, 1, 1}, 7, false)
		fr[1] |= 0x40 // protected-frame bit
		if cf, err := parseCaptureBytes(dxWrapPcap([][]byte{fr}, 1, 0)); err == nil {
			r := dxAnalyzeCap(cf, "pmf")
			check("protected deauth counted, reason skipped", r.ProtectedN == 1 && len(r.ByReason) == 0)
		} else {
			check("protected deauth capture parse", false)
		}
	}

	if cf, err := parseCaptureBytes(dxSynthCapture()); err == nil {
		res := dxAnalyzeCap(cf, "selftest")
		check("analyzer counts deauths", res.DeauthN >= 75)
		check("analyzer sees broadcast deauth", res.Broadcast >= 60)
		check("flood peak-rate detected", res.PeakRate >= 10)
		check("micro-bursts flagged", res.MicroBursts >= 10)
		rep := dxBuildReport(res)
		rep.computeGrade()
		check("flood finding emitted", dxHasFinding(rep, "ODEAUTH-FLOOD"))
		check("broadcast finding emitted", dxHasFinding(rep, "ODEAUTH-BROADCAST"))
		check("injection finding emitted", dxHasFinding(rep, "ODEAUTH-INJECT"))
		check("mac-spoof finding emitted", dxHasFinding(rep, "ODEAUTH-SPOOF-SEQSTATIC"))
		check("correlation builds targeting links", len(res.Links) >= 1)
		check("single BSSID seen in synth", len(res.ByBSSID) == 1)
		check("radiotap signal read per frame", len(res.RSSI) == 1 && res.RSSI[0].Samples == res.DeauthN+res.DisassocN)
		check("beacon posture recorded (PMF off)", len(res.Posture) == 1 && res.Posture[0].PMF == "off" && res.Posture[0].SSID == "OwlLab-Corp")
		check("three attack waves found", len(res.Waves) == 3)
		check("channel hop 6 -> 11 found", len(res.ChanHops) == 1 && dxIntsJoin(res.ChanHops[0].Channels) == "6, 11")
		check("rssi-spoof finding emitted", dxHasFinding(rep, "ODEAUTH-SPOOF-RSSI"))
		check("pmf-off finding emitted", dxHasFinding(rep, "ODEAUTH-PMF-OFF"))
		check("waves finding emitted", dxHasFinding(rep, "ODEAUTH-WAVES"))
		check("chanhop finding emitted", dxHasFinding(rep, "ODEAUTH-CHANHOP"))
		check("grade below A (findings present)", rep.Grade != "A+" && rep.Grade != "A")
	} else {
		check("synthetic capture parse", false)
	}
	return pass, fail
}

func dxAnalyzePath(path string) (*Report, error) {
	cf, err := loadCapture(path)
	if err != nil {
		return nil, err
	}
	res := dxAnalyzeCap(cf, filepath.Base(path))
	return dxBuildReport(res), nil
}

func dxDemoReport() *Report {
	cf, err := parseCaptureBytes(dxSynthCapture())
	if err != nil {
		r := newReport("synthetic-demo")
		r.add(Finding{Title: "demo error", Detail: err.Error(), Severity: SevInfo})
		return r
	}
	res := dxAnalyzeCap(cf, "synthetic-demo")
	return dxBuildReport(res)
}

func dxHowto() []howSection {
	notes := append(legalWarningLines(),
		"",
		"Transmitting deauthentication frames against networks you do not",
		"own or control is a DoS attack and is illegal without authorization.")
	return []howSection{
		{"LEGAL & ETHICAL WARNING", notes},
		{"HOW TO USE", []string{
			"ODeauth analyzes captures for deauth/disassoc floods and provides an",
			"offline frame-dissection lab for authorized testing.",
			"",
			"1. Detector:  ODeauth --input capture.pcap",
			"2. Review peak rate, broadcast deauths, micro-bursts, sources, victims,",
			"   attack waves, channels, signal per source and PMF posture.",
			"3. Reason table:  menu → 'Reason code reference'.",
			"4. Lab view:  ODeauth --reason 7   then menu → 'Deauth frame lab'.",
			"5. Export:  --format sarif --output deauth.sarif",
			"6. Validate:  ODeauth --input capture.pcap --validate   (exit 0/1).",
			"7. Self-test: ODeauth --selftest   |   Demo: ODeauth --demo.",
		}},
		{"REQUIREMENTS", []string{
			"- A pcap/pcapng containing 802.11 management frames.",
			"- Offline only: no radio transmission is performed.",
			"- --reason N selects the reason code used by the lab builder.",
		}},
		{"PROTOCOL NOTES", []string{
			"- Deauth subtype 0x0C, disassoc 0x0A, both carry a 2-byte reason.",
			"- Flood detection uses a sliding peak rate (--window N seconds).",
			"- Micro-burst detection flags frame pairs under 2 ms apart, the",
			"  cadence of tool-driven injection rather than hand-driven clients.",
			"- MAC-spoof detection reads the 802.11 sequence counter: a genuine",
			"  radio increments it per frame, so a frozen or incoherent stream",
			"  from one source MAC exposes an impersonated address.",
			"- Victim↔BSSID correlation maps each targeted client to its BSS and",
			"  attacking source; a source spanning multiple BSSIDs is a rogue tell.",
			"- RSSI spoof detection: one MAC whose frames split into two",
			"  interleaved signal bands has two transmitters behind it.",
			"- PMF posture reads each targeted BSS's beacon (RSN MFPC/MFPR):",
			"  without 802.11w the deauths work; with PMF required they are forged.",
			"- Attack timeline groups frames into waves (--wave-gap N seconds).",
			"- Channel analysis maps frames to channel/band from radiotap and",
			"  flags a source on non-overlapping channels (overlap-aware on 2.4GHz).",
			"- Broadcast deauth (ff:ff:...) disconnects an entire BSS at once.",
			"- 802.11w (PMF) cryptographically protects these frames.",
		}},
	}
}

func dxActions() []menuAction {
	return []menuAction{
		{"Analyze capture (flood detector)", "Scan a pcap/pcapng for deauth floods", analyzeInteractive},
		{"Run synthetic demo", "Built-in sample flood, no capture needed", runDemoInteractive},
		{"Reason code reference", "IEEE 802.11 deauth/disassoc reason table", dxShowReasonTable},
		{"Deauth frame lab (offline)", "Dissect a crafted frame, no transmission", dxCraftLab},
		{"Show last report", "Re-display the most recent analysis", showLastReport},
		{"Export report", "Write txt/md/json/csv/sarif to a file", interactiveExport},
	}
}

func dxRegisterFlags(fs *flag.FlagSet) {
	fs.IntVar(&dxFlagReason, "reason", 7, "reason code for the deauth lab builder")
	fs.IntVar(&dxFlagWindow, "window", 1, "sliding window (seconds) for flood rate")
	fs.IntVar(&dxFlagWaveGap, "wave-gap", 5, "silence (seconds) that separates attack waves")
}

func dxUsageExtra() {
	fmt.Println("      --reason N        Reason code for the offline deauth lab (default 7)")
	fmt.Println("      --window N        Flood-rate sliding window in seconds (default 1)")
	fmt.Println("      --wave-gap N      Silence in seconds that splits attack waves (default 5)")
}

func init() {
	hookHowto = dxHowto
	hookDemo = dxDemoReport
	hookAnalyze = dxAnalyzePath
	hookActions = dxActions
	hookRegisterFlags = dxRegisterFlags
	hookUsageExtra = dxUsageExtra
	hookSelfTest = dxSelfTest
}
