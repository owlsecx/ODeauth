package main

import (
	"encoding/binary"
	"time"
)

// ============================================================================
//  Generic 802.11 frame-crafting toolkit (offline lab + demo synthesis)
// ============================================================================

// craftWrapPcap wraps raw link-layer frames into a little-endian pcap buffer.
func craftWrapPcap(frames [][]byte, linktype int, usecStep uint32) []byte {
	var b []byte
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)
	binary.LittleEndian.PutUint16(hdr[6:8], 4)
	binary.LittleEndian.PutUint32(hdr[16:20], 262144)
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(linktype))
	b = append(b, hdr...)
	ts := uint32(time.Now().Unix())
	us := uint32(0)
	for _, fr := range frames {
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint32(rec[0:4], ts)
		binary.LittleEndian.PutUint32(rec[4:8], us)
		binary.LittleEndian.PutUint32(rec[8:12], uint32(len(fr)))
		binary.LittleEndian.PutUint32(rec[12:16], uint32(len(fr)))
		b = append(b, rec...)
		b = append(b, fr...)
		us += usecStep
		if us >= 1000000 {
			ts += us / 1000000
			us %= 1000000
		}
	}
	return b
}

// craftBeaconOpen builds a minimal open-network beacon carrying SSID + DS param.
func craftBeaconOpen(bssid []byte, ssid string, ch int) []byte {
	var f []byte
	f = append(f, 0x80, 0x00, 0x00, 0x00)
	f = append(f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	f = append(f, bssid...)
	f = append(f, bssid...)
	f = append(f, 0x00, 0x00)
	f = append(f, 0, 0, 0, 0, 0, 0, 0, 0, 0x64, 0x00, 0x11, 0x00)
	f = append(f, eidSSID, byte(len(ssid)))
	f = append(f, []byte(ssid)...)
	f = append(f, eidRates, 0x04, 0x82, 0x84, 0x8b, 0x96)
	f = append(f, eidDSParam, 0x01, byte(ch))
	return f
}

// craftDataEAPOL wraps an EAPOL payload inside an 802.11 data frame (LLC/SNAP).
func craftDataEAPOL(fromDS bool, ap, sta, eapol []byte) []byte {
	var f []byte
	if fromDS {
		f = append(f, 0x08, 0x02, 0x00, 0x00)
		f = append(f, sta...)
		f = append(f, ap...)
		f = append(f, sta...)
	} else {
		f = append(f, 0x08, 0x01, 0x00, 0x00)
		f = append(f, ap...)
		f = append(f, sta...)
		f = append(f, ap...)
	}
	f = append(f, 0x00, 0x00)
	f = append(f, 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e)
	f = append(f, eapol...)
	return f
}

// craftProbeReq builds a probe request from a client with a directed SSID.
func craftProbeReq(client []byte, ssid string) []byte {
	var f []byte
	f = append(f, 0x40, 0x00, 0x00, 0x00)
	f = append(f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	f = append(f, client...)
	f = append(f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	f = append(f, 0x00, 0x00)
	f = append(f, eidSSID, byte(len(ssid)))
	f = append(f, []byte(ssid)...)
	f = append(f, eidRates, 0x04, 0x82, 0x84, 0x8b, 0x96)
	f = append(f, eidExtRates, 0x04, 0x0c, 0x12, 0x18, 0x24)
	return f
}

// craftProbeResp builds a probe response from a BSSID to a client for an SSID.
func craftProbeResp(bssid, client []byte, ssid string, ch int, privacy bool) []byte {
	var f []byte
	f = append(f, 0x50, 0x00, 0x00, 0x00)
	f = append(f, client...)
	f = append(f, bssid...)
	f = append(f, bssid...)
	f = append(f, 0x00, 0x00)
	f = append(f, 0, 0, 0, 0, 0, 0, 0, 0, 0x64, 0x00)
	caps := uint16(0x0021)
	if privacy {
		caps |= 0x0010
	}
	cb := make([]byte, 2)
	binary.LittleEndian.PutUint16(cb, caps)
	f = append(f, cb...)
	f = append(f, eidSSID, byte(len(ssid)))
	f = append(f, []byte(ssid)...)
	f = append(f, eidRates, 0x04, 0x82, 0x84, 0x8b, 0x96)
	f = append(f, eidDSParam, 0x01, byte(ch))
	return f
}

// craftBeaconSec builds a beacon with a chosen security posture (reuses RSN).
func craftBeaconSec(bssid []byte, ssid string, ch int, sec string) []byte {
	var f []byte
	f = append(f, 0x80, 0x00, 0x00, 0x00)
	f = append(f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	f = append(f, bssid...)
	f = append(f, bssid...)
	f = append(f, 0x00, 0x00)
	f = append(f, 0, 0, 0, 0, 0, 0, 0, 0, 0x64, 0x00)
	caps := uint16(0x0001)
	if sec != "OPEN" {
		caps |= 0x0010
	}
	cb := make([]byte, 2)
	binary.LittleEndian.PutUint16(cb, caps)
	f = append(f, cb...)
	f = append(f, eidSSID, byte(len(ssid)))
	f = append(f, []byte(ssid)...)
	f = append(f, eidRates, 0x08, 0x82, 0x84, 0x8b, 0x96, 0x24, 0x30, 0x48, 0x6c)
	f = append(f, eidDSParam, 0x01, byte(ch))
	switch sec {
	case "WPA2-PSK":
		f = append(f, craftRSN(2, false)...)
	case "WPA3-SAE":
		f = append(f, craftRSN(8, true)...)
	case "WPA2-Enterprise":
		f = append(f, craftRSN(1, false)...)
	}
	return f
}

func craftRSN(akm int, mfpReq bool) []byte {
	var d []byte
	d = append(d, 0x01, 0x00)
	d = append(d, 0x00, 0x0f, 0xac, 0x04)
	d = append(d, 0x01, 0x00)
	d = append(d, 0x00, 0x0f, 0xac, 0x04)
	d = append(d, 0x01, 0x00)
	d = append(d, 0x00, 0x0f, 0xac, byte(akm))
	caps := uint16(0x0000)
	if mfpReq {
		caps |= 0x00c0
	}
	cb := make([]byte, 2)
	binary.LittleEndian.PutUint16(cb, caps)
	d = append(d, cb...)
	ie := []byte{eidRSN, byte(len(d))}
	return append(ie, d...)
}

// parseBeaconLike extracts SSID/channel/security from a beacon/probe-resp frame.
func parseBeaconLike(f *dot11Frame) (ssid string, ch int, sec string, hidden bool) {
	if len(f.Body) < 12 {
		return "", 0, "OPEN", false
	}
	caps := binary.LittleEndian.Uint16(f.Body[10:12])
	privacy := caps&0x0010 != 0
	ies := parseIEs(f.Body[12:])
	ssid = ieSSID(ies)
	if ssid == "<hidden>" || ssid == "" {
		hidden = true
	}
	ch = ieChannel(ies)
	var rsn rsnInfo
	if r := findIE(ies, eidRSN); r != nil {
		rsn = parseRSN(r)
	}
	sec = securityString(privacy, rsn, parseWPA1(ies))
	return ssid, ch, sec, hidden
}
