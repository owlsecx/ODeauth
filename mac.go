package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ============================================================================
//  MAC address utilities
// ============================================================================

func macStr(b []byte) string {
	if len(b) < 6 {
		return "00:00:00:00:00:00"
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

func parseMAC(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "-", ":")
	s = strings.ReplaceAll(s, ".", ":")
	parts := strings.Split(s, ":")
	if len(parts) == 1 && len(s) == 12 {
		// bare 12-nibble form
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 6 {
			return nil, errors.New("invalid MAC")
		}
		return b, nil
	}
	if len(parts) != 6 {
		return nil, errors.New("invalid MAC format")
	}
	out := make([]byte, 6)
	for i, p := range parts {
		if len(p) == 1 {
			p = "0" + p
		}
		v, err := strconv.ParseUint(p, 16, 8)
		if err != nil {
			return nil, err
		}
		out[i] = byte(v)
	}
	return out, nil
}

// macIsBroadcast reports an all-FF address.
func macIsBroadcast(b []byte) bool {
	if len(b) < 6 {
		return false
	}
	for _, c := range b[:6] {
		if c != 0xff {
			return false
		}
	}
	return true
}

func macIsMulticast(b []byte) bool {
	return len(b) >= 1 && b[0]&0x01 == 0x01
}

// macIsLocallyAdministered detects the U/L bit → randomized / software MAC.
func macIsLocallyAdministered(b []byte) bool {
	return len(b) >= 1 && b[0]&0x02 == 0x02
}

// macRandomizationClass classifies a MAC's address type.
func macRandomizationClass(b []byte) string {
	if len(b) < 6 {
		return "invalid"
	}
	if macIsBroadcast(b) {
		return "broadcast"
	}
	if macIsMulticast(b) {
		return "multicast"
	}
	if macIsLocallyAdministered(b) {
		// Second nibble 2,6,A,E indicate randomized device identifiers.
		switch b[0] & 0x0f {
		case 0x02, 0x06, 0x0a, 0x0e:
			return "randomized"
		}
		return "locally-administered"
	}
	return "global-OUI"
}

func ouiKey(b []byte) string {
	if len(b) < 3 {
		return "000000"
	}
	return fmt.Sprintf("%02X%02X%02X", b[0], b[1], b[2])
}

// lookupVendor resolves the OUI (first 3 bytes) to a vendor name.
func lookupVendor(b []byte) string {
	if len(b) < 3 {
		return "Unknown"
	}
	if macIsBroadcast(b) {
		return "Broadcast"
	}
	if macRandomizationClass(b) == "randomized" {
		return "Randomized/Private"
	}
	if v, ok := ouiDB[ouiKey(b)]; ok {
		return v
	}
	return "Unknown"
}

// ouiDB — curated IEEE OUI → vendor prefixes commonly seen in wireless gear.
var ouiDB = map[string]string{
	"000C43": "Ralink", "001018": "Broadcom", "00037F": "Atheros",
	"000D93": "Apple", "001451": "Apple", "0017F2": "Apple",
	"001B63": "Apple", "0021E9": "Apple", "002332": "Apple",
	"3C0754": "Apple", "A4C361": "Apple", "F0DBF8": "Apple",
	"DC2B2A": "Apple", "88665A": "Apple", "A85C2C": "Apple",
	"001A11": "Google", "3C5AB4": "Google", "F4F5E8": "Google",
	"DA A1 19": "Google", "D4F547": "Google", "001FF3": "Apple",
	"F8E079": "Samsung", "5C0A5B": "Samsung", "B479A7": "Samsung",
	"0012FB": "Samsung", "002567": "Samsung", "386077": "Samsung",
	"001D0F": "TP-Link", "14CC20": "TP-Link", "50C7BF": "TP-Link",
	"A42BB0": "TP-Link", "C46E1F": "TP-Link", "EC086B": "TP-Link",
	"001A2B": "Cisco", "00400B": "Cisco", "0024C4": "Cisco",
	"58971E": "Cisco", "6400F1": "Cisco", "00059A": "Cisco",
	"0018F3": "ASUSTek", "001BFC": "ASUSTek", "2C56DC": "ASUSTek",
	"50465D": "ASUSTek", "AC220B": "ASUSTek", "D850E6": "ASUSTek",
	"001195": "D-Link", "00265A": "D-Link", "1CBDB9": "D-Link",
	"002401": "D-Link", "C8BE19": "D-Link", "B8A386": "D-Link",
	"000FB5": "Netgear", "00223F": "Netgear", "100D7F": "Netgear",
	"20E52A": "Netgear", "A040A0": "Netgear", "9C3DCF": "Netgear",
	"001601": "Buffalo", "00247E": "Ubiquiti", "0418D6": "Ubiquiti",
	"24A43C": "Ubiquiti", "68D79A": "Ubiquiti", "802AA8": "Ubiquiti",
	"FCECDA": "Ubiquiti", "74ACB9": "Ubiquiti", "B4FBE4": "Ubiquiti",
	"001346": "DLink", "0090A9": "Western Digital", "001C10": "Cisco-Linksys",
	"002369": "Cisco-Linksys", "C0C1C0": "Cisco-Linksys", "48F8B3": "Cisco-Linksys",
	"000625": "Linksys", "001217": "Cisco-Linksys", "0020A6": "Proxim",
	"001CDF": "Belkin", "08863B": "Belkin", "94103E": "Belkin",
	"B4750E": "Belkin", "001501": "Zyxel", "5C6A80": "Zyxel",
	"0013492": "Zyxel", "001349": "Zyxel", "FC3497": "Zyxel",
	"000393": "Apple", "0003AA": "Watlow", "009069": "Juniper",
	"2C6BF5": "Juniper", "3CE5A6": "Hangzhou", "0018E7": "Cameo",
	"001E58": "WistronNe", "001CF0": "D-Link", "001E2A": "Netgear",
	"00037A": "Taiyo", "001E8C": "ASUSTek", "0024B2": "Netgear",
	"0026F2": "Netgear", "E0469A": "Netgear", "C03F0E": "Netgear",
	"00904C": "Epigram", "ACF7F3": "Xiaomi", "286C07": "Xiaomi",
	"640980": "Xiaomi", "F8A45F": "Xiaomi", "742344": "Xiaomi",
	"4CB16C": "Huawei", "002568": "Huawei", "48435A": "Huawei",
	"5CA86A": "Huawei", "80B686": "Huawei", "E8CD2D": "Huawei",
	"001986": "Intel", "001F3B": "Intel", "0024D7": "Intel",
	"7C7A91": "Intel", "A0A8CD": "Intel", "E4A471": "Intel",
	"34E6D7": "Intel", "9CB6D0": "Intel", "5CE0C5": "Intel",
	"001DE1": "Intel", "00037B": "Dlink", "001B2F": "Netgear",
	"002275": "Belkin", "08BD43": "Netgear", "0C8268": "TP-Link",
	"3872C0": "CloudNet", "00156D": "Ubiquiti", "DC9FDB": "Ubiquiti",
	"44D9E7": "Ubiquiti", "788A20": "Ubiquiti", "F09FC2": "Ubiquiti",
	"0CB2B7": "Sonos", "5CAAFD": "Sonos", "949F3E": "Sonos",
	"B8E937": "Sonos", "347E5C": "Sonos", "F0F6C1": "Sonos",
	"001124": "Apple", "002608": "Apple", "0026BB": "Apple",
	"28CFE9": "Apple", "7CD1C3": "Apple", "9027E4": "Apple",
	"C82A14": "Apple", "E0ACCB": "Apple", "F0989D": "Apple",
	"40B395": "Apple", "6C4008": "Apple", "8866A5": "Apple",
}

func lookupVendorStr(mac string) string {
	b, err := parseMAC(mac)
	if err != nil {
		return "Unknown"
	}
	return lookupVendor(b)
}
