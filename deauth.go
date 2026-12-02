package main

import (
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"strings"
)

// ============================================================================
//  ODeauth — 802.11 deauth/disassoc frame lab + flood detector (offline)
// ============================================================================

// IEEE 802.11 reason codes (Table 9-49).
var dxReasonCodes = map[int]string{
	0:  "Reserved",
	1:  "Unspecified reason",
	2:  "Previous auth no longer valid",
	3:  "Deauth: STA leaving / left IBSS or ESS",
	4:  "Disassoc due to inactivity",
	5:  "Disassoc: AP out of resources",
	6:  "Class 2 frame from non-authenticated STA",
	7:  "Class 3 frame from non-associated STA",
	8:  "Disassoc: STA leaving BSS",
	9:  "STA requesting (re)assoc not authenticated",
	10: "Disassoc: power capability unacceptable",
	11: "Disassoc: supported channels unacceptable",
	12: "Disassoc: BSS transition management",
	13: "Invalid element / information element",
	14: "Message integrity code (MIC) failure",
	15: "4-Way Handshake timeout",
	16: "Group Key Handshake timeout",
	17: "Handshake element mismatch",
	18: "Invalid group cipher",
	19: "Invalid pairwise cipher",
	20: "Invalid AKMP",
	21: "Unsupported RSN element version",
	22: "Invalid RSN element capabilities",
	23: "802.1X authentication failed",
	24: "Cipher suite rejected by policy",
	25: "TDLS unreachable",
	26: "TDLS unspecified",
	32: "Disassoc: QoS unspecified",
	33: "Disassoc: QoS AP lacks bandwidth",
	34: "Disassoc: excessive frame loss / poor channel",
	35: "Disassoc: STA transmitting outside TXOP limit",
	36: "Requested from peer (leaving)",
	37: "Requested: do not want mechanism",
	38: "Requested: setup required / timeout",
	39: "Requested: timeout",
	45: "Peer cipher suite unsupported",
}

func dxReason(code int) string {
	if s, ok := dxReasonCodes[code]; ok {
		return s
	}
	return fmt.Sprintf("Vendor/reserved reason %d", code)
}

type dxEvent struct {
	Idx        int
	TsSec      uint32
	TsUsec     uint32
	IsDisassoc bool
	Src        string
	Dst        string
	BSSID      string
	Reason     int
	Broadcast  bool
	Seq        int  // 802.11 sequence number (0..4095)
	Retry      bool // retry bit — retransmissions legitimately repeat Seq
	Protected  bool // 802.11w-protected frame (body encrypted, reason unreadable)
	Signal     int  // radiotap antenna signal in dBm (valid when HasSignal)
	HasSignal  bool
	FreqMHz    int // radiotap channel frequency (0 when absent)
}

// dxBSSInfo is the security posture a BSS advertised in its beacons / probe
// responses, used to judge whether 802.11w (PMF) protects it from deauth.
type dxBSSInfo struct {
	BSSID    string `json:"bssid"`
	SSID     string `json:"ssid"`
	Security string `json:"security"`
	Channel  int    `json:"channel"`
	MFPCap   bool   `json:"pmf_capable"`
	MFPReq   bool   `json:"pmf_required"`
}

// dxPosture is the PMF verdict for one BSS that was targeted by deauth/disassoc.
type dxPosture struct {
	BSSID       string `json:"bssid"`
	SSID        string `json:"ssid,omitempty"`
	Security    string `json:"security,omitempty"`
	PMF         string `json:"pmf"` // required | optional | off | unknown
	Basis       string `json:"basis"`
	Frames      int    `json:"frames"`
	Unprotected int    `json:"unprotected"`
	Protected   int    `json:"protected"`
}

// dxRSSIStat summarises the received signal of one source MAC. A single
// stationary radio lands in one tight signal band; frames from one MAC that
// split into two well-separated, time-interleaved bands come from two
// transmitters — the genuine station and an impersonator.
type dxRSSIStat struct {
	Src         string  `json:"src"`
	Samples     int     `json:"samples"`
	Min         int     `json:"min_dbm"`
	Max         int     `json:"max_dbm"`
	Mean        float64 `json:"mean_dbm"`
	Split       bool    `json:"split"`
	LowMean     float64 `json:"low_mean_dbm,omitempty"`
	HighMean    float64 `json:"high_mean_dbm,omitempty"`
	LowN        int     `json:"low_n,omitempty"`
	HighN       int     `json:"high_n,omitempty"`
	Gap         int     `json:"gap_db,omitempty"`
	Transitions int     `json:"transitions,omitempty"`
}

// dxWave is one burst of deauth/disassoc activity, separated from the next by
// at least the --wave-gap of silence.
type dxWave struct {
	N         int     `json:"wave"`
	StartSec  float64 `json:"start_offset_s"`
	EndSec    float64 `json:"end_offset_s"`
	Duration  float64 `json:"duration_s"`
	Frames    int     `json:"frames"`
	Rate      float64 `json:"rate_fps"`
	Broadcast int     `json:"broadcast"`
	TopSrc    string  `json:"top_src"`
	TopReason int     `json:"top_reason"`
	Channels  []int   `json:"channels,omitempty"`
}

// dxChanHop records a source MAC seen on more than one non-overlapping channel.
type dxChanHop struct {
	Src      string `json:"src"`
	Channels []int  `json:"channels"`
	Frames   int    `json:"frames"`
	Beacon   int    `json:"beacon_channel,omitempty"` // channel its BSS advertises, if known
}

type dxResult struct {
	Target      string
	Events      []dxEvent
	TotalFrames int
	DeauthN     int
	DisassocN   int
	BySrc       map[string]int
	ByVictim    map[string]int
	ByReason    map[int]int
	Broadcast   int
	WindowSec   int
	PeakRate    float64
	MinGapMs    float64 // smallest inter-frame gap among deauth/disassoc events
	MicroBursts int     // adjacent frame pairs spaced < 2 ms apart (injection tell)
	TopVictim   string  // addressed MAC receiving the most frames
	TopVictimN  int
	SpoofSrc    []dxSeqStat          // per-source sequence-number spoofing analysis
	ByBSSID     map[string]int       // deauth/disassoc frames per BSSID (Addr3)
	Links       []dxLink             // (BSS → victim) targeting pairs, desc by count
	MultiBSSID  []dxMultiBSS         // sources transmitting under more than one BSSID
	ProtectedN  int                  // 802.11w-protected deauth/disassoc frames
	BSSInfo     map[string]dxBSSInfo // advertised posture per BSSID (beacons/probe-resp)
	Posture     []dxPosture          // PMF verdict per targeted BSS, desc by frames
	RSSI        []dxRSSIStat         // per-source signal stats (radiotap captures)
	Waves       []dxWave             // attack waves in chronological order
	WaveGap     int                  // silence (s) that separates two waves
	ByFreq      map[int]int          // deauth/disassoc frames per capture frequency (MHz)
	ByBand      map[string]int       // deauth/disassoc frames per band
	ChanHops    []dxChanHop          // sources spanning non-overlapping channels
}

var dxState *dxResult

var dxFlagReason int

var dxFlagWindow int

var dxFlagWaveGap int

func dxAnalyzeCap(cf *capFile, target string) *dxResult {
	win := dxFlagWindow
	if win < 1 {
		win = 1
	}
	gap := dxFlagWaveGap
	if gap < 1 {
		gap = 5
	}
	res := &dxResult{Target: target, BySrc: map[string]int{}, ByVictim: map[string]int{}, ByReason: map[int]int{}, ByBSSID: map[string]int{}, WindowSec: win,
		BSSInfo: map[string]dxBSSInfo{}, WaveGap: gap, ByFreq: map[int]int{}, ByBand: map[string]int{}}
	for _, pkt := range cf.Packets {
		res.TotalFrames++
		data := pkt.Data
		var rt radiotapInfo
		if pkt.LinkType == DLT_RADIOTAP {
			rt, data = parseRadiotap(data)
		} else if pkt.LinkType == DLT_PPI && len(data) >= 8 {
			l := int(binary.LittleEndian.Uint16(data[2:4]))
			if l > 0 && l <= len(data) {
				data = data[l:]
			}
		}
		f, err := parseDot11(data)
		if err != nil || f.Type != TypeMgmt {
			continue
		}
		if f.Subtype == MgmtBeacon || f.Subtype == MgmtProbeResp {
			if bi, ok := dxParseBSSInfo(f); ok {
				if old, seen := res.BSSInfo[bi.BSSID]; !seen || (old.SSID == "" && bi.SSID != "") {
					res.BSSInfo[bi.BSSID] = bi
				}
			}
			continue
		}
		if f.Subtype != MgmtDeauth && f.Subtype != MgmtDisassoc {
			continue
		}
		ev := dxEvent{Idx: pkt.Index, TsSec: pkt.TsSec, TsUsec: pkt.TsUsec, IsDisassoc: f.Subtype == MgmtDisassoc}
		ev.Dst = macStr(f.Addr1)
		ev.Src = macStr(f.Addr2)
		ev.BSSID = macStr(f.Addr3)
		ev.Broadcast = macIsBroadcast(f.Addr1)
		ev.Seq = f.SeqNum
		ev.Retry = f.Retry
		ev.Protected = f.Protected
		if rt.HasSignal && !rt.BadFCS {
			ev.Signal, ev.HasSignal = int(rt.SignalDBm), true
		}
		if rt.HasChannel {
			ev.FreqMHz = int(rt.ChannelMHz)
		}
		// A PMF-protected frame's body is CCMP-encrypted, so the reason code is
		// unreadable; leave it at 0 and keep it out of the reason histogram.
		if len(f.Body) >= 2 && !ev.Protected {
			ev.Reason = int(binary.LittleEndian.Uint16(f.Body[0:2]))
		}
		res.Events = append(res.Events, ev)
		if ev.IsDisassoc {
			res.DisassocN++
		} else {
			res.DeauthN++
		}
		res.BySrc[ev.Src]++
		if ev.Broadcast {
			res.Broadcast++
		} else {
			res.ByVictim[ev.Dst]++
		}
		if ev.Protected {
			res.ProtectedN++
		} else {
			res.ByReason[ev.Reason]++
		}
		if ev.FreqMHz > 0 {
			res.ByFreq[ev.FreqMHz]++
			res.ByBand[bandForFreq(ev.FreqMHz)]++
		}
	}
	// dxPeakRate sorts res.Events by time in place, so burst metrics below
	// observe a chronologically ordered slice.
	res.PeakRate = dxPeakRate(res.Events, win)
	res.MinGapMs, res.MicroBursts = dxBurstMetrics(res.Events)
	// Events are now chronologically ordered — safe for the per-source
	// sequence-number walk that classifies spoofed source MACs.
	res.SpoofSrc = dxSeqAnalysis(res.Events)
	// Correlate victims to the BSS they were attacked on and the source doing it.
	dxCorrelate(res)
	res.Posture = dxPMFPosture(res)
	res.RSSI = dxRSSIAnalysis(res.Events)
	res.Waves = dxWaves(res.Events, gap)
	res.ChanHops = dxChannelHops(res)
	for v, n := range res.ByVictim {
		if n > res.TopVictimN {
			res.TopVictimN = n
			res.TopVictim = v
		}
	}
	dxState = res
	return res
}

// dxBurstMetrics walks the (time-sorted) events and returns the smallest
// inter-frame gap in milliseconds and the number of adjacent pairs spaced
// under 2 ms apart — a cadence hand-driven stations do not produce, and a
// strong tell for tool-driven management-frame injection.
func dxBurstMetrics(events []dxEvent) (float64, int) {
	if len(events) < 2 {
		return 0, 0
	}
	tf := func(e dxEvent) float64 { return float64(e.TsSec) + float64(e.TsUsec)/1e6 }
	minGap := math.MaxFloat64
	bursts := 0
	for i := 1; i < len(events); i++ {
		g := (tf(events[i]) - tf(events[i-1])) * 1000.0
		if g < 0 {
			g = 0
		}
		if g < minGap {
			minGap = g
		}
		if g < 2.0 {
			bursts++
		}
	}
	if minGap == math.MaxFloat64 {
		minGap = 0
	}
	return minGap, bursts
}

// dxPeakRate finds the maximum deauth frames per windowSec sliding window.
func dxPeakRate(events []dxEvent, windowSec int) float64 {
	if len(events) == 0 {
		return 0
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].TsSec != events[j].TsSec {
			return events[i].TsSec < events[j].TsSec
		}
		return events[i].TsUsec < events[j].TsUsec
	})
	best := 0.0
	j := 0
	tf := func(e dxEvent) float64 { return float64(e.TsSec) + float64(e.TsUsec)/1e6 }
	for i := range events {
		for tf(events[i])-tf(events[j]) > float64(windowSec) {
			j++
		}
		cnt := float64(i - j + 1)
		if cnt > best {
			best = cnt
		}
	}
	return best / float64(windowSec)
}

// dxSeqStat summarises the 802.11 sequence-number behaviour of one source MAC.
// A genuine transmitter advances its 12-bit sequence counter by one for each
// new (non-retransmitted) frame, wrapping at 4096. Injected or spoofed frames
// almost never reproduce the impersonated station's live counter, so the
// counter either freezes or steps around incoherently.
type dxSeqStat struct {
	Src      string
	Frames   int     // non-retry frames considered
	Distinct int     // distinct sequence numbers among them
	TopSeq   int     // most frequent sequence number
	TopShare float64 // fraction of frames carrying TopSeq
	Regress  int     // adjacent (time-ordered) pairs whose counter moved backward
	RegShare float64 // Regress / (Frames-1)
	Verdict  string  // "static" (frozen) or "anomalous" (incoherent)
}

// dxSeqDelta returns the signed mod-4096 distance from a to b, in [-2048,2047].
// It lets a monotonic counter that wraps 4095→0 read as a forward step rather
// than a huge backward jump.
func dxSeqDelta(a, b int) int {
	return ((b - a + 2048) & 0xfff) - 2048
}

// dxSeqAnalysis groups time-ordered events by source MAC and classifies each
// source's sequence-number stream, returning only the sources that look
// spoofed. Events are assumed already sorted by time (dxPeakRate orders
// res.Events in place before this runs). Retransmissions are excluded because
// they legitimately repeat the counter.
func dxSeqAnalysis(events []dxEvent) []dxSeqStat {
	type acc struct {
		n        int
		counts   map[int]int
		regress  int
		prev     int
		havePrev bool
	}
	order := []string{}
	m := map[string]*acc{}
	for _, e := range events {
		if e.Retry {
			continue
		}
		a := m[e.Src]
		if a == nil {
			a = &acc{counts: map[int]int{}}
			m[e.Src] = a
			order = append(order, e.Src)
		}
		a.n++
		a.counts[e.Seq]++
		if a.havePrev && dxSeqDelta(a.prev, e.Seq) < 0 {
			a.regress++
		}
		a.prev = e.Seq
		a.havePrev = true
	}
	var out []dxSeqStat
	for _, src := range order {
		a := m[src]
		if a.n < 6 { // too few frames to judge a counter
			continue
		}
		top, topc := 0, -1
		for s, c := range a.counts {
			if c > topc || (c == topc && s < top) {
				top, topc = s, c
			}
		}
		st := dxSeqStat{
			Src: src, Frames: a.n, Distinct: len(a.counts),
			TopSeq: top, TopShare: float64(topc) / float64(a.n),
			Regress: a.regress,
		}
		if a.n > 1 {
			st.RegShare = float64(a.regress) / float64(a.n-1)
		}
		switch {
		case st.Distinct == 1 || (st.TopShare >= 0.8 && a.n >= 10):
			st.Verdict = "static"
		case st.RegShare >= 0.35 || (st.Distinct*4 <= a.n && a.n >= 12):
			st.Verdict = "anomalous"
		}
		if st.Verdict != "" {
			out = append(out, st)
		}
	}
	return out
}

// dxLink ties one targeted client to the BSS it was attacked on and the
// source MAC that predominantly addressed it.
type dxLink struct {
	BSSID  string
	Victim string
	Count  int
	TopSrc string // dominant source MAC addressing this victim on this BSS
}

// dxMultiBSS records a source MAC observed transmitting deauth/disassoc under
// more than one BSSID. A genuine access point owns exactly one BSSID, so a
// source spanning several is a strong rogue-injector / AP-spoofing signal.
type dxMultiBSS struct {
	Src    string
	BSSIDs []string // distinct BSSIDs (≥3 frames each) this source used
	Frames int      // total frames from this source
}

// dxCorrelate links victims ↔ BSSID ↔ source. It fills res.ByBSSID, the sorted
// targeting links (res.Links), and the multi-BSSID source list (res.MultiBSSID).
func dxCorrelate(res *dxResult) {
	type pairAgg struct {
		count int
		src   map[string]int
	}
	pairs := map[string]*pairAgg{}
	srcB := map[string]map[string]int{} // source → BSSID → frame count
	for _, e := range res.Events {
		res.ByBSSID[e.BSSID]++
		if srcB[e.Src] == nil {
			srcB[e.Src] = map[string]int{}
		}
		srcB[e.Src][e.BSSID]++
		if e.Broadcast {
			continue // broadcast has no single addressed victim
		}
		k := e.BSSID + "\x00" + e.Dst
		p := pairs[k]
		if p == nil {
			p = &pairAgg{src: map[string]int{}}
			pairs[k] = p
		}
		p.count++
		p.src[e.Src]++
	}
	for k, p := range pairs {
		i := strings.IndexByte(k, 0)
		top, topc := "", -1
		for s, c := range p.src {
			if c > topc || (c == topc && s < top) {
				top, topc = s, c
			}
		}
		res.Links = append(res.Links, dxLink{BSSID: k[:i], Victim: k[i+1:], Count: p.count, TopSrc: top})
	}
	sort.Slice(res.Links, func(i, j int) bool {
		if res.Links[i].Count != res.Links[j].Count {
			return res.Links[i].Count > res.Links[j].Count
		}
		return res.Links[i].Victim < res.Links[j].Victim
	})
	// A source qualifies as multi-BSSID only when it put ≥3 frames on each of
	// ≥2 BSSIDs — enough to rule out a client legitimately deauthing as it roams.
	for src, set := range srcB {
		qual, total := []string{}, 0
		for b, c := range set {
			total += c
			if c >= 3 {
				qual = append(qual, b)
			}
		}
		if len(qual) >= 2 {
			sort.Strings(qual)
			res.MultiBSSID = append(res.MultiBSSID, dxMultiBSS{Src: src, BSSIDs: qual, Frames: total})
		}
	}
	sort.Slice(res.MultiBSSID, func(i, j int) bool {
		if len(res.MultiBSSID[i].BSSIDs) != len(res.MultiBSSID[j].BSSIDs) {
			return len(res.MultiBSSID[i].BSSIDs) > len(res.MultiBSSID[j].BSSIDs)
		}
		return res.MultiBSSID[i].Src < res.MultiBSSID[j].Src
	})
}

// dxParseBSSInfo reads the advertised security posture from a beacon or probe
// response, including the RSN capabilities' MFPC/MFPR (802.11w) bits.
func dxParseBSSInfo(f *dot11Frame) (dxBSSInfo, bool) {
	if len(f.Addr3) < 6 || len(f.Body) < 12 {
		return dxBSSInfo{}, false
	}
	caps := binary.LittleEndian.Uint16(f.Body[10:12])
	ies := parseIEs(f.Body[12:])
	var rsn rsnInfo
	if r := findIE(ies, eidRSN); r != nil {
		rsn = parseRSN(r)
	}
	bi := dxBSSInfo{
		BSSID: macStr(f.Addr3), SSID: ieSSID(ies), Channel: ieChannel(ies),
		Security: securityString(caps&0x0010 != 0, rsn, parseWPA1(ies)),
		MFPCap:   rsn.MFPCapable || rsn.MFPRequired, MFPReq: rsn.MFPRequired,
	}
	return bi, true
}

// dxPMFPosture judges, for every BSS that deauth/disassoc frames were sent
// under, whether 802.11w protects its clients. The verdict comes from the
// BSS's own beacon (RSN MFPC/MFPR) when one was captured, else from the 6 GHz
// band (where PMF is mandatory), else from protected frames seen in the wild.
func dxPMFPosture(res *dxResult) []dxPosture {
	type agg struct{ n, unprot, prot, sixG int }
	m := map[string]*agg{}
	for _, e := range res.Events {
		if e.BSSID == "ff:ff:ff:ff:ff:ff" || e.BSSID == "" {
			continue
		}
		a := m[e.BSSID]
		if a == nil {
			a = &agg{}
			m[e.BSSID] = a
		}
		a.n++
		if e.Protected {
			a.prot++
		} else {
			a.unprot++
		}
		if e.FreqMHz > 0 && bandForFreq(e.FreqMHz) == "6GHz" {
			a.sixG++
		}
	}
	var out []dxPosture
	for b, a := range m {
		p := dxPosture{BSSID: b, Frames: a.n, Unprotected: a.unprot, Protected: a.prot}
		if bi, ok := res.BSSInfo[b]; ok {
			p.SSID, p.Security = bi.SSID, bi.Security
			switch {
			case bi.MFPReq:
				p.PMF, p.Basis = "required", "beacon RSN MFPR=1"
			case bi.MFPCap:
				p.PMF, p.Basis = "optional", "beacon RSN MFPC=1, MFPR=0"
			case bi.Security == "OPEN" || bi.Security == "WEP" || bi.Security == "WPA-TKIP":
				p.PMF, p.Basis = "off", "beacon: "+bi.Security+" cannot negotiate PMF"
			default:
				p.PMF, p.Basis = "off", "beacon RSN MFPC=0"
			}
		} else if a.sixG > 0 {
			p.PMF, p.Basis = "required", "6 GHz band mandates PMF"
		} else if a.prot > 0 {
			p.PMF, p.Basis = "in-use", "protected deauth frames observed (no beacon)"
		} else {
			p.PMF, p.Basis = "unknown", "no beacon captured for this BSS"
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Frames != out[j].Frames {
			return out[i].Frames > out[j].Frames
		}
		return out[i].BSSID < out[j].BSSID
	})
	return out
}

// dxRSSIAnalysis computes per-source signal statistics and flags sources whose
// frames split into two separated signal bands that alternate over time. The
// alternation requirement (≥4 band switches) keeps a client simply walking
// away from the sensor — one gradual shift — from reading as a split.
func dxRSSIAnalysis(events []dxEvent) []dxRSSIStat {
	order := []string{}
	m := map[string][]int{}
	for _, e := range events {
		if !e.HasSignal {
			continue
		}
		if _, ok := m[e.Src]; !ok {
			order = append(order, e.Src)
		}
		m[e.Src] = append(m[e.Src], e.Signal)
	}
	var out []dxRSSIStat
	for _, src := range order {
		vals := m[src]
		st := dxRSSIStat{Src: src, Samples: len(vals), Min: vals[0], Max: vals[0]}
		sum := 0
		for _, v := range vals {
			sum += v
			if v < st.Min {
				st.Min = v
			}
			if v > st.Max {
				st.Max = v
			}
		}
		st.Mean = float64(sum) / float64(len(vals))
		if len(vals) >= 10 {
			sorted := append([]int(nil), vals...)
			sort.Ints(sorted)
			cut, gap := 0, 0
			for i := 1; i < len(sorted); i++ {
				if g := sorted[i] - sorted[i-1]; g > gap {
					gap, cut = g, sorted[i-1]
				}
			}
			var lo, hi []float64
			for _, v := range vals {
				if v <= cut {
					lo = append(lo, float64(v))
				} else {
					hi = append(hi, float64(v))
				}
			}
			minN := len(vals) / 10
			if minN < 3 {
				minN = 3
			}
			if gap >= 8 && len(lo) >= minN && len(hi) >= minN {
				lm, hm := meanF(lo), meanF(hi)
				trans, prevHi := 0, vals[0] > cut
				for _, v := range vals[1:] {
					if isHi := v > cut; isHi != prevHi {
						trans++
						prevHi = isHi
					}
				}
				if hm-lm >= 12 && stddevF(lo) <= 6 && stddevF(hi) <= 6 && trans >= 4 {
					st.Split = true
					st.LowMean, st.HighMean = lm, hm
					st.LowN, st.HighN = len(lo), len(hi)
					st.Gap, st.Transitions = gap, trans
				}
			}
		}
		out = append(out, st)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Samples > out[j].Samples })
	return out
}

// dxEvTime returns an event's capture timestamp in fractional seconds.
func dxEvTime(e dxEvent) float64 { return float64(e.TsSec) + float64(e.TsUsec)/1e6 }

// dxWaves splits the time-sorted events into attack waves: runs of frames with
// no silence longer than gapSec between neighbours.
func dxWaves(events []dxEvent, gapSec int) []dxWave {
	if len(events) == 0 {
		return nil
	}
	t0 := dxEvTime(events[0])
	var out []dxWave
	flush := func(ev []dxEvent) {
		w := dxWave{N: len(out) + 1, Frames: len(ev)}
		w.StartSec, w.EndSec = dxEvTime(ev[0])-t0, dxEvTime(ev[len(ev)-1])-t0
		ms := func(x float64) float64 { return math.Round(x*1000) / 1000 }
		w.StartSec, w.EndSec = ms(w.StartSec), ms(w.EndSec)
		w.Duration = ms(w.EndSec - w.StartSec)
		src, rsn, chs := map[string]int{}, map[int]int{}, map[int]bool{}
		for _, e := range ev {
			src[e.Src]++
			if !e.Protected {
				rsn[e.Reason]++
			}
			if e.Broadcast {
				w.Broadcast++
			}
			if e.FreqMHz > 0 {
				chs[freqToChannel(e.FreqMHz)] = true
			}
		}
		if top := dxTopN(src, 1); len(top) > 0 {
			w.TopSrc = top[0].k
		}
		best := -1
		for r, c := range rsn {
			if c > best || (c == best && r < w.TopReason) {
				w.TopReason, best = r, c
			}
		}
		for c := range chs {
			w.Channels = append(w.Channels, c)
		}
		sort.Ints(w.Channels)
		// A single-frame wave has no duration; report its rate as frames/1s.
		w.Rate = float64(w.Frames) / math.Max(w.Duration, 1)
		out = append(out, w)
	}
	start := 0
	for i := 1; i < len(events); i++ {
		if dxEvTime(events[i])-dxEvTime(events[i-1]) > float64(gapSec) {
			flush(events[start:i])
			start = i
		}
	}
	flush(events[start:])
	return out
}

// dxChanDistinct reports whether two capture frequencies are separate channels
// rather than one transmitter leaking into its neighbour. Overlapping 2.4 GHz
// channels (less than 5 apart) bleed into each other, so a sensor on ch5 hears
// an AP on ch6; only non-overlapping spacing counts as a distinct channel.
func dxChanDistinct(fa, fb int) bool {
	if bandForFreq(fa) == "2.4GHz" && bandForFreq(fb) == "2.4GHz" {
		d := freqToChannel(fa) - freqToChannel(fb)
		if d < 0 {
			d = -d
		}
		return d >= 5
	}
	return fa != fb
}

// dxChannelHops finds sources that transmitted deauth/disassoc on two or more
// non-overlapping channels (≥3 frames each). An access point's radio sits on
// one channel; a source chasing victims across channels is an attacker tool.
func dxChannelHops(res *dxResult) []dxChanHop {
	per := map[string]map[int]int{} // source → freq → frames
	for _, e := range res.Events {
		if e.FreqMHz == 0 {
			continue
		}
		if per[e.Src] == nil {
			per[e.Src] = map[int]int{}
		}
		per[e.Src][e.FreqMHz]++
	}
	var out []dxChanHop
	for src, fm := range per {
		freqs, total := []int{}, 0
		for f, c := range fm {
			total += c
			if c >= 3 {
				freqs = append(freqs, f)
			}
		}
		// Keep the busiest frequency of each overlap group, then count groups.
		sort.Slice(freqs, func(i, j int) bool { return fm[freqs[i]] > fm[freqs[j]] })
		var reps []int
		for _, f := range freqs {
			distinct := true
			for _, r := range reps {
				if !dxChanDistinct(f, r) {
					distinct = false
					break
				}
			}
			if distinct {
				reps = append(reps, f)
			}
		}
		if len(reps) < 2 {
			continue
		}
		h := dxChanHop{Src: src, Frames: total}
		for _, f := range reps {
			h.Channels = append(h.Channels, freqToChannel(f))
		}
		sort.Ints(h.Channels)
		if bi, ok := res.BSSInfo[src]; ok {
			h.Beacon = bi.Channel
		}
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i].Channels) != len(out[j].Channels) {
			return len(out[i].Channels) > len(out[j].Channels)
		}
		return out[i].Src < out[j].Src
	})
	return out
}
