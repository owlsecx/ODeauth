package main

import (
	"bytes"
	"encoding/binary"
)

// ============================================================================
//  EAPOL / 802.1X key-frame parser
// ============================================================================

type eapolKey struct {
	Valid       bool
	Version     int
	Type        int
	KeyDescType int
	KeyInfo     uint16
	KeyLength   int
	ReplayCtr   uint64
	Nonce       []byte
	KeyIV       []byte
	KeyRSC      []byte
	MIC         []byte
	KeyDataLen  int
	KeyData     []byte
	MsgNum      int // 1..4 within 4-way handshake
	Pairwise    bool
	Install     bool
	ACK         bool
	MICSet      bool
	Secure      bool
	HasPMKID    bool
	PMKID       []byte
}

// parseEAPOL parses an EAPOL frame body (after the LLC/SNAP, starting at the
// EAPOL version byte). micLen chosen by key descriptor.
func parseEAPOL(b []byte) eapolKey {
	var k eapolKey
	if len(b) < 4 {
		return k
	}
	k.Version = int(b[0])
	k.Type = int(b[1])
	plen := int(binary.BigEndian.Uint16(b[2:4]))
	if k.Type != 3 { // 3 = EAPOL-Key
		return k
	}
	body := b[4:]
	if plen <= len(body) {
		body = body[:plen]
	}
	if len(body) < 95 {
		return k
	}
	k.Valid = true
	k.KeyDescType = int(body[0])
	k.KeyInfo = binary.BigEndian.Uint16(body[1:3])
	k.KeyLength = int(binary.BigEndian.Uint16(body[3:5]))
	k.ReplayCtr = binary.BigEndian.Uint64(body[5:13])
	k.Nonce = append([]byte(nil), body[13:45]...)
	k.KeyIV = append([]byte(nil), body[45:61]...)
	k.KeyRSC = append([]byte(nil), body[61:69]...)
	// 69:77 reserved
	k.MIC = append([]byte(nil), body[77:93]...)
	k.KeyDataLen = int(binary.BigEndian.Uint16(body[93:95]))
	if 95+k.KeyDataLen <= len(body) {
		k.KeyData = append([]byte(nil), body[95:95+k.KeyDataLen]...)
	}
	ki := k.KeyInfo
	k.Pairwise = ki&0x0008 != 0
	k.Install = ki&0x0040 != 0
	k.ACK = ki&0x0080 != 0
	k.MICSet = ki&0x0100 != 0
	k.Secure = ki&0x0200 != 0
	// classify message number of 4-way handshake
	switch {
	case k.ACK && !k.MICSet && !k.Install:
		k.MsgNum = 1
	case !k.ACK && k.MICSet && !k.Secure && !k.Install:
		k.MsgNum = 2
	case k.ACK && k.MICSet && k.Install:
		k.MsgNum = 3
	case !k.ACK && k.MICSet && k.Secure && !k.Install:
		k.MsgNum = 4
	}
	// scan key data for PMKID KDE (00-0F-AC type 4)
	k.PMKID, k.HasPMKID = extractPMKID(k.KeyData)
	return k
}

func extractPMKID(kd []byte) ([]byte, bool) {
	pos := 0
	for pos+2 <= len(kd) {
		if kd[pos] != 0xdd {
			// not a KDE; bail (RSN KDE uses 0xdd type)
			break
		}
		l := int(kd[pos+1])
		if pos+2+l > len(kd) {
			break
		}
		kde := kd[pos+2 : pos+2+l]
		if len(kde) >= 4 && kde[0] == 0x00 && kde[1] == 0x0f && kde[2] == 0xac && kde[3] == 0x04 {
			if len(kde) >= 20 {
				return append([]byte(nil), kde[4:20]...), true
			}
		}
		pos += 2 + l
	}
	return nil, false
}

// findEAPOLInPayload locates an EAPOL payload within a data frame body by
// scanning for the 888E ethertype after LLC/SNAP (AA AA 03 00 00 00 88 8E).
func findEAPOLInPayload(body []byte) []byte {
	snap := []byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e}
	if idx := bytes.Index(body, snap); idx >= 0 {
		return body[idx+8:]
	}
	// try raw 888E
	e := []byte{0x88, 0x8e}
	if idx := bytes.Index(body, e); idx >= 0 && idx+2 < len(body) {
		return body[idx+2:]
	}
	return nil
}
