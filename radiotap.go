package main

import "encoding/binary"

// ============================================================================
//  Radiotap header parser (subset of the common present fields)
// ============================================================================

type radiotapInfo struct {
	Present    bool
	Length     int
	TSFT       uint64
	Flags      uint8
	Rate       float64 // Mbps
	ChannelMHz uint16
	ChanFlags  uint16
	SignalDBm  int8
	NoiseDBm   int8
	Antenna    uint8
	HasSignal  bool
	HasRate    bool
	HasChannel bool
	MCS        uint8
	HasMCS     bool
	BadFCS     bool
}

// present bit indices
const (
	rtTSFT      = 0
	rtFlags     = 1
	rtRate      = 2
	rtChannel   = 3
	rtFHSS      = 4
	rtDBmSignal = 5
	rtDBmNoise  = 6
	rtLockQual  = 7
	rtTxAtten   = 8
	rtDbTxAtten = 9
	rtDBmTxPow  = 10
	rtAntenna   = 11
	rtDBAnt     = 12
	rtDBAntNo   = 13
	rtMCS       = 19
)

func parseRadiotap(b []byte) (radiotapInfo, []byte) {
	var ri radiotapInfo
	if len(b) < 8 {
		return ri, b
	}
	// it_version(1) it_pad(1) it_len(2) it_present(4...)
	length := int(binary.LittleEndian.Uint16(b[2:4]))
	if length < 8 || length > len(b) {
		return ri, b
	}
	ri.Present = true
	ri.Length = length
	// collect present words (extended bit 31)
	var presents []uint32
	off := 4
	for {
		if off+4 > len(b) {
			break
		}
		p := binary.LittleEndian.Uint32(b[off : off+4])
		presents = append(presents, p)
		off += 4
		if p&(1<<31) == 0 {
			break
		}
	}
	r := newReader(b[:length], true)
	r.pos = off
	has := func(word, bit int) bool {
		if word >= len(presents) {
			return false
		}
		return presents[word]&(1<<uint(bit)) != 0
	}
	// Only parse first present word's common fields in order.
	if has(0, rtTSFT) {
		r.align(8)
		ri.TSFT, _ = r.u64()
	}
	if has(0, rtFlags) {
		v, _ := r.u8()
		ri.Flags = v
		if v&0x40 != 0 {
			ri.BadFCS = true
		}
	}
	if has(0, rtRate) {
		v, _ := r.u8()
		ri.Rate = float64(v) / 2.0
		ri.HasRate = true
	}
	if has(0, rtChannel) {
		r.align(2)
		f, _ := r.u16()
		fl, _ := r.u16()
		ri.ChannelMHz = f
		ri.ChanFlags = fl
		ri.HasChannel = true
	}
	if has(0, rtFHSS) {
		r.skip(2)
	}
	if has(0, rtDBmSignal) {
		v, _ := r.u8()
		ri.SignalDBm = int8(v)
		ri.HasSignal = true
	}
	if has(0, rtDBmNoise) {
		v, _ := r.u8()
		ri.NoiseDBm = int8(v)
	}
	if has(0, rtLockQual) {
		r.align(2)
		r.skip(2)
	}
	if has(0, rtTxAtten) {
		r.align(2)
		r.skip(2)
	}
	if has(0, rtDbTxAtten) {
		r.align(2)
		r.skip(2)
	}
	if has(0, rtDBmTxPow) {
		r.skip(1)
	}
	if has(0, rtAntenna) {
		v, _ := r.u8()
		ri.Antenna = v
	}
	if has(0, rtMCS) {
		if known, ok := r.u8(); ok {
			_ = known
			r.skip(1)
			if mcs, ok2 := r.u8(); ok2 {
				ri.MCS = mcs
				ri.HasMCS = true
			}
		}
	}
	// payload is everything after the radiotap header
	if length <= len(b) {
		return ri, b[length:]
	}
	return ri, b
}
