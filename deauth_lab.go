package main

import (
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"time"
)

// ---- frame crafting (lab) -------------------------------------------------

func dxBuildDeauth(dst, src, bssid []byte, reason int, disassoc bool) []byte {
	return dxBuildDeauthSeq(dst, src, bssid, reason, disassoc, 0, false)
}

// dxBuildDeauthSeq crafts a deauth/disassoc frame with an explicit sequence
// number and retry bit, so tests can model both a genuine incrementing counter
// and a frozen injector.
func dxBuildDeauthSeq(dst, src, bssid []byte, reason int, disassoc bool, seq int, retry bool) []byte {
	var f []byte
	fc0 := byte(0xc0) // deauth
	if disassoc {
		fc0 = 0xa0
	}
	fc1 := byte(0x00)
	if retry {
		fc1 |= 0x08 // retry bit (frame-control bit 11)
	}
	f = append(f, fc0, fc1)
	f = append(f, 0x00, 0x00) // duration
	f = append(f, dst...)
	f = append(f, src...)
	f = append(f, bssid...)
	sc := make([]byte, 2) // sequence control: seq in high 12 bits, frag=0
	binary.LittleEndian.PutUint16(sc, uint16(seq<<4))
	f = append(f, sc...)
	rb := make([]byte, 2)
	binary.LittleEndian.PutUint16(rb, uint16(reason))
	f = append(f, rb...)
	return f
}

func dxWrapPcap(frames [][]byte, tsBase uint32, usecStep uint32) []byte {
	var b []byte
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)
	binary.LittleEndian.PutUint16(hdr[6:8], 4)
	binary.LittleEndian.PutUint32(hdr[16:20], 262144)
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(DLT_IEEE802_11))
	b = append(b, hdr...)
	t := tsBase
	us := uint32(0)
	for _, fr := range frames {
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint32(rec[0:4], t)
		binary.LittleEndian.PutUint32(rec[4:8], us)
		binary.LittleEndian.PutUint32(rec[8:12], uint32(len(fr)))
		binary.LittleEndian.PutUint32(rec[12:16], uint32(len(fr)))
		b = append(b, rec...)
		b = append(b, fr...)
		us += usecStep
		if us >= 1000000 {
			t += us / 1000000
			us = us % 1000000
		}
	}
	return b
}

// dxWrapRadiotap wraps frames in a radiotap pcap (DLT 127). Each frame gets
// its own time offset (seconds from tsBase), channel frequency and signal, so
// synthetic captures can exercise the timeline, channel and RSSI analysis.
func dxWrapRadiotap(frames [][]byte, offs []float64, freqs, sigs []int, tsBase uint32) []byte {
	var b []byte
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)
	binary.LittleEndian.PutUint16(hdr[6:8], 4)
	binary.LittleEndian.PutUint32(hdr[16:20], 262144)
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(DLT_RADIOTAP))
	b = append(b, hdr...)
	for i, fr := range frames {
		// version, pad, len=13, present = Channel(bit 3) | dBm signal(bit 5)
		rt := []byte{0x00, 0x00, 13, 0x00, 0x28, 0x00, 0x00, 0x00}
		rt = binary.LittleEndian.AppendUint16(rt, uint16(freqs[i]))
		rt = binary.LittleEndian.AppendUint16(rt, 0x0080) // 2 GHz spectrum flag
		rt = append(rt, byte(int8(sigs[i])))
		us := uint64(math.Round(offs[i] * 1e6))
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint32(rec[0:4], tsBase+uint32(us/1000000))
		binary.LittleEndian.PutUint32(rec[4:8], uint32(us%1000000))
		binary.LittleEndian.PutUint32(rec[8:12], uint32(len(rt)+len(fr)))
		binary.LittleEndian.PutUint32(rec[12:16], uint32(len(rt)+len(fr)))
		b = append(b, rec...)
		b = append(b, rt...)
		b = append(b, fr...)
	}
	return b
}

// dxSynthCapture builds the demo capture: a WPA2 AP without PMF beaconing on
// channel 6, and an injector spoofing that AP's MAC with a frozen sequence
// counter. The injector sits far from the sensor (~-71 dBm) while the genuine
// AP's own frames arrive strong (~-43 dBm), interleaved — two signal bands on
// one MAC. The attack comes in three waves; the last moves to channel 11.
func dxSynthCapture() []byte {
	bssid := []byte{0x00, 0x1a, 0x2b, 0xaa, 0xbb, 0xcc}
	victim := []byte{0x3c, 0x07, 0x54, 0x11, 0x22, 0x33}
	bcast := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	jitter := []int{0, 1, -1, 2, -2}
	var frames [][]byte
	var offs []float64
	var freqs, sigs []int
	add := func(fr []byte, t float64, freq, sig int) {
		frames = append(frames, fr)
		offs = append(offs, t)
		freqs = append(freqs, freq)
		sigs = append(sigs, sig)
	}
	add(craftBeaconSec(bssid, "OwlLab-Corp", 6, "WPA2-PSK"), 0, 2437, -42)
	// Wave 1: 60 broadcast deauths reason 7 from the injector, with 15 targeted
	// reason-2 deauths at the victim from the genuine AP woven in, ~1.5 ms apart
	// — a machine-speed flood that also exercises the micro-burst detector.
	t := 0.1
	targeted := 0
	for i := 0; i < 75; i++ {
		if i%5 == 4 && targeted < 15 {
			add(dxBuildDeauth(victim, bssid, bssid, 2, false), t, 2437, -43+jitter[i%5])
			targeted++
		} else {
			add(dxBuildDeauth(bcast, bssid, bssid, 7, false), t, 2437, -71+jitter[i%5])
		}
		t += 0.0015
	}
	// a legit disassoc reason 8 from the AP
	add(dxBuildDeauth(victim, bssid, bssid, 8, true), t, 2437, -43)
	// Waves 2 and 3 after 20 s of silence each; wave 3 hops to channel 11.
	for w, freq := range []int{2437, 2462} {
		t = 20.0 * float64(w+1)
		for i := 0; i < 20; i++ {
			add(dxBuildDeauth(bcast, bssid, bssid, 7, false), t, freq, -71+jitter[i%5])
			t += 0.0015
		}
	}
	return dxWrapRadiotap(frames, offs, freqs, sigs, uint32(time.Now().Unix()))
}

func dxCraftLab() {
	sectionHeader("Deauth Frame Lab (offline crafting)")
	warnMsg("Crafted frames are written to a pcap for lab replay ONLY in an")
	warnMsg("authorized, isolated environment. This build does not transmit.")
	reason := dxFlagReason
	if reason == 0 {
		reason = 7
	}
	bssid := []byte{0x00, 0x1a, 0x2b, 0xaa, 0xbb, 0xcc}
	victim := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	frame := dxBuildDeauth(victim, bssid, bssid, reason, false)
	fmt.Println()
	kvRow("Subtype", "Deauthentication (0x0C)")
	kvRow("Reason", fmt.Sprintf("%d — %s", reason, dxReason(reason)))
	kvRow("BSSID", macStr(bssid))
	kvRow("Length", strconv.Itoa(len(frame))+" bytes")
	fmt.Println()
	fmt.Println(col("  Hex frame:", DR))
	fmt.Println(hexDumpBlock(frame, len(frame)))
}
