package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// dxSparkline renders event density across the capture span as block glyphs.
func dxSparkline(events []dxEvent, width int) string {
	if len(events) == 0 || width < 1 {
		return ""
	}
	t0, t1 := dxEvTime(events[0]), dxEvTime(events[len(events)-1])
	span := t1 - t0
	buckets := make([]int, width)
	for _, e := range events {
		i := 0
		if span > 0 {
			i = int((dxEvTime(e) - t0) / span * float64(width-1))
		}
		buckets[i]++
	}
	peak := 0
	for _, c := range buckets {
		if c > peak {
			peak = c
		}
	}
	glyphs := []rune(" ▁▂▃▄▅▆▇█")
	var sb strings.Builder
	for _, c := range buckets {
		g := 0
		if c > 0 {
			g = 1 + c*(len(glyphs)-2)/peak
		}
		sb.WriteRune(glyphs[g])
	}
	return sb.String()
}

func dxIntsJoin(xs []int) string {
	s := make([]string, len(xs))
	for i, x := range xs {
		s[i] = strconv.Itoa(x)
	}
	return strings.Join(s, ", ")
}

func dxBuildReport(res *dxResult) *Report {
	rep := newReport(res.Target)
	rep.Summary["Total Frames"] = strconv.Itoa(res.TotalFrames)
	rep.Summary["Deauth Frames"] = strconv.Itoa(res.DeauthN)
	rep.Summary["Disassoc Frames"] = strconv.Itoa(res.DisassocN)
	rep.Summary["Broadcast Deauths"] = strconv.Itoa(res.Broadcast)
	rep.Summary["Peak Rate (fps)"] = fmt.Sprintf("%.1f", res.PeakRate)
	rep.Summary["Rate Window (s)"] = strconv.Itoa(res.WindowSec)
	rep.Summary["Distinct Sources"] = strconv.Itoa(len(res.BySrc))
	rep.Summary["BSSIDs Seen"] = strconv.Itoa(len(res.ByBSSID))
	rep.Summary["Micro-bursts <2ms"] = strconv.Itoa(res.MicroBursts)
	if len(res.SpoofSrc) > 0 {
		rep.Summary["Spoofed Sources"] = strconv.Itoa(len(res.SpoofSrc))
	}
	if res.MinGapMs > 0 {
		rep.Summary["Min Frame Gap"] = fmt.Sprintf("%.2f ms", res.MinGapMs)
	}
	if len(res.Waves) > 0 {
		rep.Summary["Attack Waves"] = strconv.Itoa(len(res.Waves))
		rep.Summary["Attack Span"] = fmt.Sprintf("%.1f s", res.Waves[len(res.Waves)-1].EndSec)
	}
	if res.ProtectedN > 0 {
		rep.Summary["Protected Frames"] = strconv.Itoa(res.ProtectedN)
	}
	if len(res.ByFreq) > 0 {
		chs := []int{}
		for f := range res.ByFreq {
			chs = append(chs, f)
		}
		sort.Ints(chs)
		for i, f := range chs {
			chs[i] = freqToChannel(f)
		}
		rep.Summary["Channels"] = dxIntsJoin(chs)
		bands := []string{}
		for b, n := range res.ByBand {
			bands = append(bands, fmt.Sprintf("%s x%d", b, n))
		}
		sort.Strings(bands)
		rep.Summary["Bands"] = strings.Join(bands, ", ")
	}
	if len(res.Posture) > 0 {
		pc := map[string]int{}
		for _, p := range res.Posture {
			pc[p.PMF]++
		}
		parts := []string{}
		for _, k := range []string{"off", "optional", "required", "in-use", "unknown"} {
			if pc[k] > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", k, pc[k]))
			}
		}
		rep.Summary["PMF Posture"] = strings.Join(parts, " · ")
	}
	sigMin, sigMax, haveSig := 0, 0, false
	for _, r := range res.RSSI {
		if !haveSig || r.Min < sigMin {
			sigMin = r.Min
		}
		if !haveSig || r.Max > sigMax {
			sigMax = r.Max
		}
		haveSig = true
	}
	if haveSig {
		rep.Summary["Signal Range"] = fmt.Sprintf("%d .. %d dBm", sigMin, sigMax)
	}

	if res.PeakRate >= 10 {
		rep.add(Finding{
			ID: "ODEAUTH-FLOOD", Title: "Deauthentication flood detected", Severity: SevCritical, Score: 9.0,
			Entity: res.Target, Detail: fmt.Sprintf("Peak deauth/disassoc rate of %.1f frames/s far exceeds normal management traffic; consistent with an active denial-of-service.", res.PeakRate),
			Remediation: "Enable 802.11w (PMF); investigate the source MAC; consider WIDS alerting.",
			MITRE:       []string{"T1498", "T1499", "T1557.002"},
		})
	} else if res.PeakRate >= 3 {
		rep.add(Finding{
			ID: "ODEAUTH-ELEVATED", Title: "Elevated deauth activity", Severity: SevHigh, Score: 7.0,
			Entity: res.Target, Detail: fmt.Sprintf("Peak rate %.1f fps suggests targeted deauth bursts.", res.PeakRate),
			Remediation: "Review source and victim MACs; enable PMF.", MITRE: []string{"T1498"},
		})
	}
	if res.Broadcast > 0 {
		rep.add(Finding{
			ID: "ODEAUTH-BROADCAST", Title: "Broadcast deauthentication frames", Severity: SevHigh, Score: 7.5,
			Entity: res.Target, Detail: fmt.Sprintf("%d broadcast deauths (ff:ff:ff:ff:ff:ff) observed; these disconnect all clients of a BSS at once.", res.Broadcast),
			Remediation: "PMF prevents broadcast deauth spoofing; enable WPA3 or 802.11w.", MITRE: []string{"T1498", "T1557.002"},
		})
	}
	// Machine-speed cadence — a strong injection signature independent of volume.
	if res.MicroBursts >= 10 {
		rep.add(Finding{
			ID: "ODEAUTH-INJECT", Title: "Machine-speed deauth bursts (injection signature)", Severity: SevHigh, Score: 7.5,
			Entity:      res.Target,
			Detail:      fmt.Sprintf("%d adjacent frame pairs arrived under 2 ms apart (min gap %.2f ms). Hand-driven stations do not emit deauth/disassoc at this cadence; the pattern is characteristic of tool-driven management-frame injection.", res.MicroBursts, res.MinGapMs),
			Remediation: "Enable 802.11w (PMF) so spoofed management frames are rejected; locate the transmitter with WIDS / spectrum tooling.",
			MITRE:       []string{"T1498", "T1557.002"},
		})
	}
	// A single addressed client taking a sustained, targeted disconnect storm.
	if res.TopVictim != "" && res.TopVictimN >= 15 {
		ctx := ""
		for _, l := range res.Links { // Links are sorted; first match = dominant BSS
			if l.Victim == res.TopVictim {
				ctx = fmt.Sprintf(" on BSS %s, predominantly sourced from %s (vendor %s)", l.BSSID, l.TopSrc, lookupVendorStr(l.TopSrc))
				break
			}
		}
		rep.add(Finding{
			ID: "ODEAUTH-VICTIM", Title: "Targeted client disconnect storm", Severity: SevHigh, Score: 7.0,
			Entity:      res.TopVictim,
			Detail:      fmt.Sprintf("Client %s (vendor %s) received %d addressed deauth/disassoc frames%s — a sustained, targeted disconnect rather than incidental management traffic.", res.TopVictim, lookupVendorStr(res.TopVictim), res.TopVictimN, ctx),
			Remediation: "Confirm whether the client roamed legitimately; if not, treat as a targeted DoS and enable PMF.",
			MITRE:       []string{"T1498"},
		})
	}
	// Reason-code profile corroborating spoofing (informational on its own).
	if total := res.DeauthN + res.DisassocN; total > 0 {
		if r7 := res.ByReason[7]; r7 > 0 && float64(r7)/float64(total) >= 0.5 {
			rep.add(Finding{
				ID: "ODEAUTH-REASON7", Title: "Reason-code profile matches common deauth tools", Severity: SevInfo, Score: 1.0,
				Entity:      res.Target,
				Detail:      fmt.Sprintf("%d of %d frames carry reason 7 (Class 3 frame from non-associated STA), the default many off-the-shelf deauth utilities emit. Not conclusive alone, but it corroborates spoofing when paired with burst or volume signals.", r7, total),
				Remediation: "Weigh alongside the peak-rate and micro-burst findings; benign roaming rarely concentrates on a single reason code.",
				MITRE:       []string{"T1557.002"},
			})
		}
	}
	// top attackers
	for _, kv := range dxTopN(res.BySrc, 5) {
		if kv.v >= 5 {
			rep.add(Finding{
				ID: "ODEAUTH-SOURCE", Title: "High-volume deauth source", Severity: SevMedium, Score: 5.5,
				Entity: kv.k, Detail: fmt.Sprintf("Source %s transmitted %d deauth/disassoc frames (vendor %s).", kv.k, kv.v, lookupVendorStr(kv.k)),
				Remediation: "Correlate with rogue AP / attacker toolkit; block at WIPS.", MITRE: []string{"T1498"},
			})
		}
	}
	// MAC-spoof detection via 802.11 sequence-number behaviour. Independent of
	// volume/cadence: it catches impersonation even at a low frame rate.
	for _, s := range res.SpoofSrc {
		if s.Verdict == "static" {
			rep.add(Finding{
				ID: "ODEAUTH-SPOOF-SEQSTATIC", Title: "Spoofed source MAC (frozen sequence counter)", Severity: SevHigh, Score: 8.0,
				Entity: s.Src,
				Detail: fmt.Sprintf("Source %s (vendor %s) sent %d non-retransmitted deauth/disassoc frames that share sequence number %d (%.0f%% identical). A genuine 802.11 transmitter increments its sequence counter per frame; a frozen counter is a hallmark of tool-driven injection spoofing this source address.",
					s.Src, lookupVendorStr(s.Src), s.Frames, s.TopSeq, s.TopShare*100),
				Remediation: "Treat the source MAC as impersonated; enable 802.11w (PMF) so spoofed management frames are rejected, and locate the transmitter with WIDS.",
				MITRE:       []string{"T1557.002", "T1498"},
			})
		} else {
			rep.add(Finding{
				ID: "ODEAUTH-SPOOF-SEQANOM", Title: "Spoofed source MAC (incoherent sequence stream)", Severity: SevHigh, Score: 7.5,
				Entity: s.Src,
				Detail: fmt.Sprintf("Source %s (vendor %s): %d frames carry only %d distinct sequence numbers with %.0f%% of adjacent frames stepping the counter backward. A single genuine radio cannot produce this; the pattern indicates the MAC is impersonated by a separate injector running alongside the real station.",
					s.Src, lookupVendorStr(s.Src), s.Frames, s.Distinct, s.RegShare*100),
				Remediation: "Correlate against the genuine AP's live sequence counter; enable PMF and raise a WIPS alert on the impersonated BSSID.",
				MITRE:       []string{"T1557.002", "T1498"},
			})
		}
	}
	// Correlation: a single source MAC transmitting under multiple BSSIDs.
	for _, mb := range res.MultiBSSID {
		sev, score := SevMedium, 5.5
		if len(mb.BSSIDs) >= 3 {
			sev, score = SevHigh, 7.5
		}
		rep.add(Finding{
			ID: "ODEAUTH-MULTIBSS", Title: "Source MAC spans multiple BSSIDs", Severity: sev, Score: score,
			Entity: mb.Src,
			Detail: fmt.Sprintf("Source %s (vendor %s) transmitted %d deauth/disassoc frames under %d distinct BSSIDs (%s). A legitimate access point owns a single BSSID; one source addressing several BSSes is consistent with a rogue injector spraying multiple networks or spoofing several APs.",
				mb.Src, lookupVendorStr(mb.Src), mb.Frames, len(mb.BSSIDs), strings.Join(mb.BSSIDs, ", ")),
			Remediation: "Treat the source as a rogue injector; locate it with WIDS and enable PMF on the affected BSSes.",
			MITRE:       []string{"T1557.002", "T1498"},
		})
	}
	// Two transmitters behind one MAC: the signal splits into interleaved bands.
	for _, r := range res.RSSI {
		if !r.Split {
			continue
		}
		rep.add(Finding{
			ID: "ODEAUTH-SPOOF-RSSI", Title: "Spoofed source MAC (two signal bands)", Severity: SevHigh, Score: 7.5,
			Entity: r.Src,
			Detail: fmt.Sprintf("Frames from %s (vendor %s) arrive in two separate signal bands — %d frames near %.0f dBm and %d near %.0f dBm (gap %d dB) — switching between them %d times. One stationary radio holds a single band; interleaved bands mean a second transmitter is impersonating this address.",
				r.Src, lookupVendorStr(r.Src), r.HighN, r.HighMean, r.LowN, r.LowMean, r.Gap, r.Transitions),
			Remediation: "The weaker or stronger band (whichever is not the known device) is the impersonator; locate it by signal with WIDS, and enable PMF so its frames are rejected.",
			MITRE:       []string{"T1557.002", "T1498"},
		})
	}
	// 802.11w posture of each targeted BSS — the deciding factor in whether the
	// observed frames actually disconnect anyone. Capped to the 5 busiest BSSes.
	for i, p := range res.Posture {
		if i >= 5 {
			break
		}
		name := p.BSSID
		if p.SSID != "" {
			name = fmt.Sprintf("%s (%q, %s)", p.BSSID, p.SSID, p.Security)
		}
		switch {
		case p.PMF == "off":
			rep.add(Finding{
				ID: "ODEAUTH-PMF-OFF", Title: "Targeted BSS has no 802.11w protection", Severity: SevHigh, Score: 7.0,
				Entity:      p.BSSID,
				Detail:      fmt.Sprintf("BSS %s received %d deauth/disassoc frames and does not support Protected Management Frames (%s). Its clients accept unauthenticated deauths, so the observed frames are effective disconnects.", name, p.Frames, p.Basis),
				Remediation: "Enable 802.11w: set PMF to required (WPA3-SAE mandates it); on WPA2 set at least 'optional'. Move open networks to OWE.",
				MITRE:       []string{"T1498", "T1557.002"},
			})
		case p.PMF == "optional" && p.Unprotected > 0:
			rep.add(Finding{
				ID: "ODEAUTH-PMF-OPTIONAL", Title: "PMF optional on targeted BSS", Severity: SevMedium, Score: 5.0,
				Entity:      p.BSSID,
				Detail:      fmt.Sprintf("BSS %s advertises PMF as capable but not required (%s). Clients that negotiated PMF drop the %d unprotected frames observed; legacy clients without PMF are still disconnected.", name, p.Basis, p.Unprotected),
				Remediation: "Set PMF to required once all clients support it (or split legacy clients onto a separate SSID).",
				MITRE:       []string{"T1498"},
			})
		case p.PMF == "required" && p.Unprotected > 0:
			rep.add(Finding{
				ID: "ODEAUTH-PMF-FORGED", Title: "Forged deauths against a PMF-required BSS", Severity: SevLow, Score: 3.0,
				Entity:      p.BSSID,
				Detail:      fmt.Sprintf("BSS %s requires PMF (%s), yet %d unprotected deauth/disassoc frames were sent under its BSSID. A PMF-required AP never sends these unprotected, so they are forged; associated clients discard them and the attack is mitigated.", name, p.Basis, p.Unprotected),
				Remediation: "No client impact expected; still locate the source, since the attempt shows hostile intent on this network.",
				MITRE:       []string{"T1557.002"},
			})
		}
	}
	// Recurring waves: an attacker returning after silence, not one burst.
	if len(res.Waves) >= 3 {
		rep.add(Finding{
			ID: "ODEAUTH-WAVES", Title: "Recurring deauth attack waves", Severity: SevMedium, Score: 5.0,
			Entity:      res.Target,
			Detail:      fmt.Sprintf("Activity came in %d separate waves (gaps over %d s of silence) across %.1f s. Repeated bursts point to a persistent or scripted attacker rather than a one-off event.", len(res.Waves), res.WaveGap, res.Waves[len(res.Waves)-1].EndSec),
			Remediation: "Use the wave timestamps to line up with WIDS/AP logs and physical access records; enable PMF.",
			MITRE:       []string{"T1498"},
		})
	}
	// Channel hopping: one source chasing victims across non-overlapping channels.
	for _, h := range res.ChanHops {
		bc := ""
		if h.Beacon > 0 {
			bc = fmt.Sprintf(" Its BSS advertises channel %d, so frames on the other channels are off-channel.", h.Beacon)
		}
		rep.add(Finding{
			ID: "ODEAUTH-CHANHOP", Title: "Deauth source hops channels", Severity: SevMedium, Score: 6.0,
			Entity:      h.Src,
			Detail:      fmt.Sprintf("Source %s (vendor %s) sent %d deauth/disassoc frames across %d non-overlapping channels (%s). An access point radio stays on one channel; a source following victims across channels is behaving like an attack tool.%s", h.Src, lookupVendorStr(h.Src), h.Frames, len(h.Channels), dxIntsJoin(h.Channels), bc),
			Remediation: "Treat the source as hostile; enable PMF on every band and correlate with WIDS sensors on each channel.",
			MITRE:       []string{"T1498", "T1557.002"},
		})
	}
	rep.Data = struct {
		Waves    []dxWave       `json:"waves"`
		Posture  []dxPosture    `json:"pmf_posture"`
		RSSI     []dxRSSIStat   `json:"signal_by_source,omitempty"`
		Freqs    map[int]int    `json:"frames_by_freq_mhz,omitempty"`
		Bands    map[string]int `json:"frames_by_band,omitempty"`
		ChanHops []dxChanHop    `json:"channel_hops,omitempty"`
	}{res.Waves, res.Posture, res.RSSI, res.ByFreq, res.ByBand, res.ChanHops}
	rep.TextBody = dxTextBody(res)
	return rep
}

// dxHasFinding reports whether a report contains a finding with the given ID.
func dxHasFinding(rep *Report, id string) bool {
	for _, f := range rep.Findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

type kvp struct {
	k string
	v int
}

func dxTopN(m map[string]int, n int) []kvp {
	out := []kvp{}
	for k, v := range m {
		out = append(out, kvp{k, v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].v > out[j].v })
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func dxTextBody(res *dxResult) string {
	var sb strings.Builder
	sb.WriteString("REASON CODE DISTRIBUTION\n")
	codes := []int{}
	for c := range res.ByReason {
		codes = append(codes, c)
	}
	sort.Ints(codes)
	for _, c := range codes {
		sb.WriteString(fmt.Sprintf("  %3d  %-45s x%d\n", c, dxReason(c), res.ByReason[c]))
	}
	sb.WriteString("\nTOP SOURCES\n")
	for _, kv := range dxTopN(res.BySrc, 10) {
		sb.WriteString(fmt.Sprintf("  %-18s %-14s x%d\n", kv.k, lookupVendorStr(kv.k), kv.v))
	}
	sb.WriteString("\nTOP VICTIMS\n")
	for _, kv := range dxTopN(res.ByVictim, 10) {
		sb.WriteString(fmt.Sprintf("  %-18s x%d\n", kv.k, kv.v))
	}
	sb.WriteString("\nTARGETING MAP (BSS -> victim <- source)\n")
	if len(res.Links) == 0 {
		sb.WriteString("  (no addressed victims; traffic was broadcast-only)\n")
	}
	for i, l := range res.Links {
		if i >= 10 {
			break
		}
		sb.WriteString(fmt.Sprintf("  %-18s -> %-18s <- %-18s x%d\n", l.BSSID, l.Victim, l.TopSrc, l.Count))
	}
	if len(res.Waves) > 0 {
		sb.WriteString(fmt.Sprintf("\nATTACK TIMELINE (%d wave(s), split on >%ds silence)\n", len(res.Waves), res.WaveGap))
		sb.WriteString("  |" + dxSparkline(res.Events, 48) + "|\n")
		for i, w := range res.Waves {
			if i >= 15 {
				sb.WriteString(fmt.Sprintf("  ... %d more wave(s) in JSON export\n", len(res.Waves)-i))
				break
			}
			ch := ""
			if len(w.Channels) > 0 {
				ch = "  ch " + dxIntsJoin(w.Channels)
			}
			sb.WriteString(fmt.Sprintf("  #%-2d +%7.1fs -> +%7.1fs  %6.1fs  %5d fr  %6.1f fps  bcast %-4d src %s  rsn %d%s\n",
				w.N, w.StartSec, w.EndSec, w.Duration, w.Frames, w.Rate, w.Broadcast, w.TopSrc, w.TopReason, ch))
		}
	}
	if len(res.ByFreq) > 0 {
		sb.WriteString("\nCHANNELS / BANDS\n")
		fs := []int{}
		for f := range res.ByFreq {
			fs = append(fs, f)
		}
		sort.Ints(fs)
		for _, f := range fs {
			sb.WriteString(fmt.Sprintf("  ch %-4d %-7s %5d MHz  x%d\n", freqToChannel(f), bandForFreq(f), f, res.ByFreq[f]))
		}
		for _, h := range res.ChanHops {
			sb.WriteString(fmt.Sprintf("  hop: %-18s across ch %s (%d frames)\n", h.Src, dxIntsJoin(h.Channels), h.Frames))
		}
	}
	if len(res.RSSI) > 0 {
		sb.WriteString("\nSIGNAL BY SOURCE (dBm)\n")
		for i, r := range res.RSSI {
			if i >= 10 {
				break
			}
			note := ""
			if r.Split {
				note = fmt.Sprintf("  SPLIT %.0f / %.0f dBm, %d switches", r.HighMean, r.LowMean, r.Transitions)
			}
			sb.WriteString(fmt.Sprintf("  %-18s n=%-5d min %4d  mean %6.1f  max %4d%s\n", r.Src, r.Samples, r.Min, r.Mean, r.Max, note))
		}
	}
	if len(res.Posture) > 0 {
		sb.WriteString("\nPMF / 802.11w POSTURE (targeted BSSes)\n")
		for i, p := range res.Posture {
			if i >= 10 {
				break
			}
			ssid := p.SSID
			if ssid == "" {
				ssid = "-"
			}
			sb.WriteString(fmt.Sprintf("  %-18s %-16s %-15s PMF %-8s unprot %-5d prot %-5d (%s)\n",
				p.BSSID, truncStr(ssid, 16), p.Security, p.PMF, p.Unprotected, p.Protected, p.Basis))
		}
	}
	return sb.String()
}

// ---- lab generator action -------------------------------------------------

func dxShowReasonTable() {
	sectionHeader("802.11 Reason Codes")
	codes := []int{}
	for c := range dxReasonCodes {
		codes = append(codes, c)
	}
	sort.Ints(codes)
	rows := [][]string{}
	for _, c := range codes {
		rows = append(rows, []string{strconv.Itoa(c), dxReasonCodes[c]})
	}
	table([]string{"CODE", "MEANING"}, rows)
}
