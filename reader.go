package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
//  Byte reader with endian-aware helpers
// ---------------------------------------------------------------------------

type byteReader struct {
	b   []byte
	pos int
	le  bool
}

func newReader(b []byte, le bool) *byteReader { return &byteReader{b: b, le: le} }

func (r *byteReader) remaining() int { return len(r.b) - r.pos }

func (r *byteReader) eof() bool { return r.pos >= len(r.b) }

func (r *byteReader) u8() (uint8, bool) {
	if r.pos+1 > len(r.b) {
		return 0, false
	}
	v := r.b[r.pos]
	r.pos++
	return v, true
}

func (r *byteReader) u16() (uint16, bool) {
	if r.pos+2 > len(r.b) {
		return 0, false
	}
	var v uint16
	if r.le {
		v = binary.LittleEndian.Uint16(r.b[r.pos:])
	} else {
		v = binary.BigEndian.Uint16(r.b[r.pos:])
	}
	r.pos += 2
	return v, true
}

func (r *byteReader) u32() (uint32, bool) {
	if r.pos+4 > len(r.b) {
		return 0, false
	}
	var v uint32
	if r.le {
		v = binary.LittleEndian.Uint32(r.b[r.pos:])
	} else {
		v = binary.BigEndian.Uint32(r.b[r.pos:])
	}
	r.pos += 4
	return v, true
}

func (r *byteReader) u64() (uint64, bool) {
	if r.pos+8 > len(r.b) {
		return 0, false
	}
	var v uint64
	if r.le {
		v = binary.LittleEndian.Uint64(r.b[r.pos:])
	} else {
		v = binary.BigEndian.Uint64(r.b[r.pos:])
	}
	r.pos += 8
	return v, true
}

func (r *byteReader) bytes(n int) ([]byte, bool) {
	if n < 0 || r.pos+n > len(r.b) {
		return nil, false
	}
	v := r.b[r.pos : r.pos+n]
	r.pos += n
	return v, true
}

func (r *byteReader) skip(n int) bool {
	if r.pos+n > len(r.b) || n < 0 {
		return false
	}
	r.pos += n
	return true
}

func (r *byteReader) align(n int) {
	if n <= 1 {
		return
	}
	if m := r.pos % n; m != 0 {
		r.pos += n - m
	}
}

// ============================================================================
//  Hex dump loader — tolerant of xxd / tcpdump / wireshark / raw hex layouts
// ============================================================================

// parseHexDump extracts raw bytes from assorted textual hex representations.
// It strips offsets (leading "0000  "), ASCII side panes, 0x prefixes, commas
// and whitespace, then decodes the remaining hex nibbles.
func parseHexDump(s string) ([]byte, error) {
	var out []byte
	lines := strings.Split(s, "\n")
	for _, ln := range lines {
		ln = strings.TrimRight(ln, "\r")
		if t := strings.TrimSpace(ln); t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
			continue
		}
		// Drop a trailing ASCII pane after 2+ spaces or a '|' guard.
		if i := strings.Index(ln, "  |"); i >= 0 {
			ln = ln[:i]
		}
		fields := strings.Fields(ln)
		// Heuristic: if first field looks like an offset (hex, len>=4, no more
		// hex pairs resembling it), drop it.
		if len(fields) > 1 && looksLikeOffset(fields[0]) {
			fields = fields[1:]
		}
		for _, f := range fields {
			f = strings.TrimPrefix(f, "0x")
			f = strings.TrimPrefix(f, "0X")
			f = strings.TrimSuffix(f, ",")
			f = strings.TrimSuffix(f, ":")
			f = strings.TrimSuffix(f, "h")
			if f == "" {
				continue
			}
			// a chunk may be a run of nibbles with colons (aa:bb:cc)
			f = strings.ReplaceAll(f, ":", "")
			f = strings.ReplaceAll(f, "-", "")
			if !isHexRun(f) {
				continue
			}
			if len(f)%2 == 1 {
				// odd nibble count — ignore trailing nibble gracefully
				f = f[:len(f)-1]
			}
			d, err := hex.DecodeString(f)
			if err != nil {
				continue
			}
			out = append(out, d...)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no hex bytes recovered from input")
	}
	return out, nil
}

func looksLikeOffset(s string) bool {
	s = strings.TrimSuffix(s, ":")
	if len(s) < 4 {
		return false
	}
	return isHexRun(s)
}

func isHexRun(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func hexPreview(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	return hex.EncodeToString(b)
}

// hexDumpBlock returns a classic offset | hex | ascii dump for display.
func hexDumpBlock(b []byte, maxBytes int) string {
	if len(b) > maxBytes {
		b = b[:maxBytes]
	}
	var sb strings.Builder
	for off := 0; off < len(b); off += 16 {
		end := off + 16
		if end > len(b) {
			end = len(b)
		}
		fmt.Fprintf(&sb, "  %04x  ", off)
		for i := off; i < off+16; i++ {
			if i < end {
				fmt.Fprintf(&sb, "%02x ", b[i])
			} else {
				sb.WriteString("   ")
			}
			if i-off == 7 {
				sb.WriteString(" ")
			}
		}
		sb.WriteString(" ")
		for i := off; i < end; i++ {
			c := b[i]
			if c >= 32 && c < 127 {
				sb.WriteByte(c)
			} else {
				sb.WriteByte('.')
			}
		}
		sb.WriteString("\n")
	}
	return sb.String()
}
