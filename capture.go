package main

import (
	"encoding/binary"
	"errors"
	"os"
	"time"
)

// ============================================================================
//  PCAP / PCAPNG reader (classic libpcap + minimal pcapng EPB)
// ============================================================================

// Link-layer header types we care about.
const (
	DLT_NULL        = 0
	DLT_EN10MB      = 1
	DLT_IEEE802_11  = 105
	DLT_RADIOTAP    = 127
	DLT_PPI         = 192
	DLT_BLUETOOTH   = 201 // BLUETOOTH_HCI_H4_WITH_PHDR
	DLT_BLE_LL      = 251 // BLUETOOTH_LE_LL
	DLT_IEEE802154  = 195 // IEEE802_15_4_WITHFCS
	DLT_IEEE802154B = 230 // IEEE802_15_4_NOFCS
	DLT_NORDIC_BLE  = 272
)

type capPacket struct {
	TsSec    uint32
	TsUsec   uint32
	OrigLen  uint32
	Data     []byte
	LinkType int
	Index    int
}

func (p capPacket) Time() time.Time {
	return time.Unix(int64(p.TsSec), int64(p.TsUsec)*1000).UTC()
}

type capFile struct {
	LinkType int
	Packets  []capPacket
	Format   string
}

// loadCapture auto-detects pcap, pcapng or raw-hex and returns parsed packets.
func loadCapture(path string) (*capFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseCaptureBytes(b)
}

func parseCaptureBytes(b []byte) (*capFile, error) {
	if len(b) < 4 {
		return nil, errors.New("file too small")
	}
	magic := binary.BigEndian.Uint32(b[:4])
	switch magic {
	case 0x0a0d0d0a:
		return parsePcapng(b)
	case 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1:
		return parsePcap(b)
	}
	return nil, errors.New("unrecognized capture magic (not pcap/pcapng)")
}

func parsePcap(b []byte) (*capFile, error) {
	if len(b) < 24 {
		return nil, errors.New("short pcap global header")
	}
	magic := binary.BigEndian.Uint32(b[:4])
	var le bool
	var nano bool
	switch magic {
	case 0xa1b2c3d4:
		le = false
	case 0xd4c3b2a1:
		le = true
	case 0xa1b23c4d:
		le = false
		nano = true
	case 0x4d3cb2a1:
		le = true
		nano = true
	default:
		return nil, errors.New("bad pcap magic")
	}
	_ = nano
	ord := binary.ByteOrder(binary.BigEndian)
	if le {
		ord = binary.LittleEndian
	}
	linktype := int(ord.Uint32(b[20:24]))
	cf := &capFile{LinkType: linktype, Format: "pcap"}
	pos := 24
	idx := 0
	for pos+16 <= len(b) {
		tsSec := ord.Uint32(b[pos : pos+4])
		tsUsec := ord.Uint32(b[pos+4 : pos+8])
		caplen := ord.Uint32(b[pos+8 : pos+12])
		origlen := ord.Uint32(b[pos+12 : pos+16])
		pos += 16
		if caplen > 262144 || pos+int(caplen) > len(b) {
			break
		}
		data := make([]byte, caplen)
		copy(data, b[pos:pos+int(caplen)])
		pos += int(caplen)
		cf.Packets = append(cf.Packets, capPacket{
			TsSec: tsSec, TsUsec: tsUsec, OrigLen: origlen,
			Data: data, LinkType: linktype, Index: idx,
		})
		idx++
	}
	return cf, nil
}

func parsePcapng(b []byte) (*capFile, error) {
	cf := &capFile{Format: "pcapng"}
	pos := 0
	le := true
	linktype := DLT_EN10MB
	for pos+12 <= len(b) {
		btype := binary.LittleEndian.Uint32(b[pos : pos+4])
		blen := binary.LittleEndian.Uint32(b[pos+4 : pos+8])
		if btype == 0x0a0d0d0a {
			// SHB sets byte order via BOM
			if pos+12 <= len(b) {
				bom := binary.LittleEndian.Uint32(b[pos+8 : pos+12])
				le = bom == 0x1a2b3c4d
			}
		}
		if blen < 12 || pos+int(blen) > len(b) {
			break
		}
		ord := binary.ByteOrder(binary.LittleEndian)
		if !le {
			ord = binary.BigEndian
		}
		switch btype {
		case 0x00000001: // Interface Description Block
			if pos+10 <= len(b) {
				linktype = int(ord.Uint16(b[pos+8 : pos+10]))
				cf.LinkType = linktype
			}
		case 0x00000006: // Enhanced Packet Block
			if pos+28 <= len(b) {
				caplen := int(ord.Uint32(b[pos+20 : pos+24]))
				origlen := ord.Uint32(b[pos+24 : pos+28])
				dstart := pos + 28
				if caplen >= 0 && dstart+caplen <= len(b) && caplen < 262144 {
					data := make([]byte, caplen)
					copy(data, b[dstart:dstart+caplen])
					cf.Packets = append(cf.Packets, capPacket{
						OrigLen: origlen, Data: data,
						LinkType: linktype, Index: len(cf.Packets),
					})
				}
			}
		case 0x00000003: // Simple Packet Block
			if pos+12 <= len(b) {
				origlen := ord.Uint32(b[pos+8 : pos+12])
				dstart := pos + 12
				caplen := int(blen) - 16
				if caplen > 0 && dstart+caplen <= len(b) {
					data := make([]byte, caplen)
					copy(data, b[dstart:dstart+caplen])
					cf.Packets = append(cf.Packets, capPacket{
						OrigLen: origlen, Data: data,
						LinkType: linktype, Index: len(cf.Packets),
					})
				}
			}
		}
		pos += int(blen)
	}
	return cf, nil
}
