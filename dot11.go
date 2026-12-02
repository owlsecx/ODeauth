package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// ============================================================================
//  IEEE 802.11 MAC header dissector
// ============================================================================

const (
	TypeMgmt = 0
	TypeCtrl = 1
	TypeData = 2
)

// management subtypes
const (
	MgmtAssocReq    = 0
	MgmtAssocResp   = 1
	MgmtReassocReq  = 2
	MgmtReassocResp = 3
	MgmtProbeReq    = 4
	MgmtProbeResp   = 5
	MgmtBeacon      = 8
	MgmtATIM        = 9
	MgmtDisassoc    = 10
	MgmtAuth        = 11
	MgmtDeauth      = 12
	MgmtAction      = 13
)

type dot11Frame struct {
	Version   int
	Type      int
	Subtype   int
	ToDS      bool
	FromDS    bool
	MoreFrag  bool
	Retry     bool
	PwrMgmt   bool
	MoreData  bool
	Protected bool
	Order     bool
	Duration  uint16
	Addr1     []byte // RA / DA
	Addr2     []byte // TA / SA
	Addr3     []byte // BSSID / DA / SA
	Addr4     []byte
	SeqNum    int
	FragNum   int
	QoS       uint16
	HasQoS    bool
	Body      []byte // frame body after fixed header (mgmt: starts at fixed params)
	FCSValid  bool
	Raw       []byte
}

func parseDot11(b []byte) (*dot11Frame, error) {
	if len(b) < 10 {
		return nil, errors.New("frame too short for 802.11 header")
	}
	f := &dot11Frame{Raw: b}
	fc := binary.LittleEndian.Uint16(b[0:2])
	f.Version = int(fc & 0x3)
	f.Type = int((fc >> 2) & 0x3)
	f.Subtype = int((fc >> 4) & 0xf)
	f.ToDS = fc&0x0100 != 0
	f.FromDS = fc&0x0200 != 0
	f.MoreFrag = fc&0x0400 != 0
	f.Retry = fc&0x0800 != 0
	f.PwrMgmt = fc&0x1000 != 0
	f.MoreData = fc&0x2000 != 0
	f.Protected = fc&0x4000 != 0
	f.Order = fc&0x8000 != 0
	f.Duration = binary.LittleEndian.Uint16(b[2:4])
	// addr1 always present
	if len(b) >= 10 {
		f.Addr1 = b[4:10]
	}
	off := 10
	if f.Type == TypeCtrl {
		// control frames: variable; only addr1 (and maybe addr2) present
		if len(b) >= 16 {
			f.Addr2 = b[10:16]
		}
		return f, nil
	}
	if len(b) >= 16 {
		f.Addr2 = b[10:16]
		off = 16
	}
	if len(b) >= 22 {
		f.Addr3 = b[16:22]
		off = 22
	}
	if len(b) >= 24 {
		sc := binary.LittleEndian.Uint16(b[22:24])
		f.FragNum = int(sc & 0xf)
		f.SeqNum = int(sc >> 4)
		off = 24
	}
	// 4-address data frame
	if f.Type == TypeData && f.ToDS && f.FromDS {
		if len(b) >= 30 {
			f.Addr4 = b[24:30]
			off = 30
		}
	}
	// QoS data
	if f.Type == TypeData && (f.Subtype&0x08) != 0 {
		if len(b) >= off+2 {
			f.QoS = binary.LittleEndian.Uint16(b[off : off+2])
			f.HasQoS = true
			off += 2
		}
	}
	if off <= len(b) {
		f.Body = b[off:]
	}
	return f, nil
}

func (f *dot11Frame) typeName() string {
	switch f.Type {
	case TypeMgmt:
		return "Management"
	case TypeCtrl:
		return "Control"
	case TypeData:
		return "Data"
	}
	return "Reserved"
}

func (f *dot11Frame) subtypeName() string {
	if f.Type == TypeMgmt {
		switch f.Subtype {
		case MgmtAssocReq:
			return "Assoc Request"
		case MgmtAssocResp:
			return "Assoc Response"
		case MgmtReassocReq:
			return "Reassoc Request"
		case MgmtReassocResp:
			return "Reassoc Response"
		case MgmtProbeReq:
			return "Probe Request"
		case MgmtProbeResp:
			return "Probe Response"
		case MgmtBeacon:
			return "Beacon"
		case MgmtATIM:
			return "ATIM"
		case MgmtDisassoc:
			return "Disassociation"
		case MgmtAuth:
			return "Authentication"
		case MgmtDeauth:
			return "Deauthentication"
		case MgmtAction:
			return "Action"
		}
	}
	if f.Type == TypeData {
		if f.Subtype == 0 {
			return "Data"
		}
		if f.Subtype == 4 {
			return "Null"
		}
		if f.Subtype&0x08 != 0 {
			return "QoS Data"
		}
	}
	if f.Type == TypeCtrl {
		switch f.Subtype {
		case 8:
			return "Block Ack Req"
		case 9:
			return "Block Ack"
		case 11:
			return "RTS"
		case 12:
			return "CTS"
		case 13:
			return "ACK"
		}
	}
	return fmt.Sprintf("Subtype-%d", f.Subtype)
}

// bssid returns the best-effort BSSID depending on DS bits.
func (f *dot11Frame) bssid() []byte {
	switch {
	case f.Type == TypeMgmt:
		return f.Addr3
	case !f.ToDS && !f.FromDS:
		return f.Addr3
	case f.ToDS && !f.FromDS:
		return f.Addr1
	case !f.ToDS && f.FromDS:
		return f.Addr2
	default:
		return f.Addr3
	}
}

// ============================================================================
//  Information Element (tagged parameter) parsing
// ============================================================================

type infoElement struct {
	ID   int
	Len  int
	Data []byte
}

const (
	eidSSID      = 0
	eidRates     = 1
	eidDSParam   = 3
	eidTIM       = 5
	eidCountry   = 7
	eidERP       = 42
	eidHTCap     = 45
	eidRSN       = 48
	eidExtRates  = 50
	eidHTInfo    = 61
	eidRMEnabled = 70
	eidExtCap    = 127
	eidVHTCap    = 191
	eidVHTOp     = 192
	eidVendor    = 221
	eidExtension = 255
)

// parseIEs reads tag/len/value triples from a management-frame body offset.
func parseIEs(body []byte) []infoElement {
	var ies []infoElement
	pos := 0
	for pos+2 <= len(body) {
		id := int(body[pos])
		l := int(body[pos+1])
		pos += 2
		if pos+l > len(body) {
			break
		}
		data := body[pos : pos+l]
		ies = append(ies, infoElement{ID: id, Len: l, Data: data})
		pos += l
	}
	return ies
}

func findIE(ies []infoElement, id int) *infoElement {
	for i := range ies {
		if ies[i].ID == id {
			return &ies[i]
		}
	}
	return nil
}

func ieSSID(ies []infoElement) string {
	ie := findIE(ies, eidSSID)
	if ie == nil {
		return ""
	}
	if ie.Len == 0 {
		return "<hidden>"
	}
	s := string(ie.Data)
	// hidden SSIDs can be all-zero
	allZero := true
	for _, c := range ie.Data {
		if c != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return "<hidden>"
	}
	return sanitizeSSID(s)
}

func sanitizeSSID(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if r >= 32 && r < 127 {
			sb.WriteRune(r)
		} else {
			sb.WriteString(fmt.Sprintf("\\x%02x", r))
		}
	}
	return sb.String()
}

func ieChannel(ies []infoElement) int {
	if ie := findIE(ies, eidDSParam); ie != nil && ie.Len >= 1 {
		return int(ie.Data[0])
	}
	if ie := findIE(ies, eidHTInfo); ie != nil && ie.Len >= 1 {
		return int(ie.Data[0])
	}
	return 0
}

func ieSupportedRates(ies []infoElement) []float64 {
	var rates []float64
	for _, id := range []int{eidRates, eidExtRates} {
		if ie := findIE(ies, id); ie != nil {
			for _, r := range ie.Data {
				rates = append(rates, float64(r&0x7f)/2.0)
			}
		}
	}
	return rates
}
