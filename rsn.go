package main

import (
	"encoding/binary"
	"fmt"
)

// ============================================================================
//  RSN / WPA security parsing
// ============================================================================

type rsnInfo struct {
	Present     bool
	WPA1        bool
	WPA2        bool
	WPA3        bool
	GroupCipher string
	Pairwise    []string
	AKM         []string
	MFPCapable  bool
	MFPRequired bool
	PMKIDs      [][]byte
}

func cipherName(suite [4]byte) string {
	// OUI 00-0F-AC (RSN) / 00-50-F2 (WPA)
	t := suite[3]
	switch t {
	case 0:
		return "Use-Group"
	case 1:
		return "WEP-40"
	case 2:
		return "TKIP"
	case 4:
		return "CCMP-128"
	case 5:
		return "WEP-104"
	case 6:
		return "BIP-CMAC-128"
	case 8:
		return "GCMP-128"
	case 9:
		return "GCMP-256"
	case 10:
		return "CCMP-256"
	}
	return fmt.Sprintf("cipher-%d", t)
}

func akmName(suite [4]byte) string {
	t := suite[3]
	switch t {
	case 1:
		return "802.1X"
	case 2:
		return "PSK"
	case 3:
		return "FT-802.1X"
	case 4:
		return "FT-PSK"
	case 5:
		return "802.1X-SHA256"
	case 6:
		return "PSK-SHA256"
	case 8:
		return "SAE"
	case 9:
		return "FT-SAE"
	case 11:
		return "802.1X-SuiteB"
	case 12:
		return "802.1X-SuiteB-192"
	case 18:
		return "OWE"
	}
	return fmt.Sprintf("akm-%d", t)
}

func parseRSN(ie *infoElement) rsnInfo {
	var ri rsnInfo
	if ie == nil || ie.Len < 2 {
		return ri
	}
	ri.Present = true
	ri.WPA2 = true
	d := ie.Data
	pos := 2 // version
	readSuite := func() ([4]byte, bool) {
		var s [4]byte
		if pos+4 > len(d) {
			return s, false
		}
		copy(s[:], d[pos:pos+4])
		pos += 4
		return s, true
	}
	if g, ok := readSuite(); ok {
		ri.GroupCipher = cipherName(g)
	}
	if pos+2 <= len(d) {
		n := int(binary.LittleEndian.Uint16(d[pos : pos+2]))
		pos += 2
		for i := 0; i < n; i++ {
			if s, ok := readSuite(); ok {
				ri.Pairwise = append(ri.Pairwise, cipherName(s))
			}
		}
	}
	if pos+2 <= len(d) {
		n := int(binary.LittleEndian.Uint16(d[pos : pos+2]))
		pos += 2
		for i := 0; i < n; i++ {
			if s, ok := readSuite(); ok {
				name := akmName(s)
				ri.AKM = append(ri.AKM, name)
				if name == "SAE" || name == "FT-SAE" {
					ri.WPA3 = true
				}
			}
		}
	}
	if pos+2 <= len(d) {
		caps := binary.LittleEndian.Uint16(d[pos : pos+2])
		pos += 2
		ri.MFPRequired = caps&0x0040 != 0
		ri.MFPCapable = caps&0x0080 != 0
		// PMKID count + list
		if pos+2 <= len(d) {
			pc := int(binary.LittleEndian.Uint16(d[pos : pos+2]))
			pos += 2
			for i := 0; i < pc; i++ {
				if pos+16 <= len(d) {
					id := make([]byte, 16)
					copy(id, d[pos:pos+16])
					ri.PMKIDs = append(ri.PMKIDs, id)
					pos += 16
				}
			}
		}
	}
	return ri
}

// parseWPA1 handles the Microsoft WPA vendor IE (221, OUI 00-50-F2 type 1).
func parseWPA1(ies []infoElement) bool {
	for _, ie := range ies {
		if ie.ID == eidVendor && ie.Len >= 4 {
			if ie.Data[0] == 0x00 && ie.Data[1] == 0x50 && ie.Data[2] == 0xf2 && ie.Data[3] == 0x01 {
				return true
			}
		}
	}
	return false
}

// securityString summarises the privacy posture of a BSS.
func securityString(privacy bool, rsn rsnInfo, wpa1 bool) string {
	if rsn.WPA3 {
		if contains(rsn.AKM, "OWE") {
			return "OWE"
		}
		return "WPA3-SAE"
	}
	if rsn.Present {
		if contains(rsn.AKM, "802.1X") || contains(rsn.AKM, "802.1X-SHA256") {
			return "WPA2-Enterprise"
		}
		return "WPA2-PSK"
	}
	if wpa1 {
		return "WPA-TKIP"
	}
	if privacy {
		return "WEP"
	}
	return "OPEN"
}
