package main

import (
	"bytes"
	"fmt"

	"github.com/jwoglom/faketandem/pkg/protocol"
)

type frameCase struct {
	name   string
	opcode uint8
	txID   uint8
	cargo  []byte
	signed bool
	key    []byte
	since  uint32
	chunk  int
}

func seq(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// frameCases are messages for faketandem's own framing to cut: one fragment
// and several, at the 20-byte notification and at a larger MTU's, unsigned
// and signed.
var frameCases = []frameCase{
	{name: "empty", opcode: 32, txID: 0, cargo: nil, chunk: 18},
	{name: "api_version", opcode: 33, txID: 3, cargo: []byte{3, 0, 5, 0}, chunk: 18},
	{name: "fills_one", opcode: 41, txID: 9, cargo: seq(13, 1), chunk: 18},
	{name: "two_fragments", opcode: 41, txID: 10, cargo: seq(14, 1), chunk: 18},
	{name: "jpake_sized", opcode: 33, txID: 200, cargo: seq(167, 7), chunk: 18},
	{name: "jpake_big_mtu", opcode: 33, txID: 201, cargo: seq(167, 7), chunk: 242},
	{name: "signed", opcode: 0x9f, txID: 17, cargo: []byte{0, 1, 2}, signed: true, key: seq(32, 0x40), since: 0x01020304, chunk: 18},
	{name: "signed_big_mtu", opcode: 0xa5, txID: 255, cargo: seq(30, 0x80), signed: true, key: seq(64, 0x10), since: 86400, chunk: 182},
}

func rustGolden() []byte {
	var b bytes.Buffer
	b.WriteString(generatedNote)
	b.WriteString("#![allow(clippy::all, dead_code, unused_imports)]\n\n")
	b.WriteString("/// What faketandem's own framing (pkg/protocol) makes of fixed messages.\n")
	b.WriteString("pub struct GoldenFrame {\n")
	b.WriteString("    pub name: &'static str,\n")
	b.WriteString("    pub opcode: u8,\n")
	b.WriteString("    pub tx_id: u8,\n")
	b.WriteString("    pub cargo: &'static [u8],\n")
	b.WriteString("    pub is_signed: bool,\n")
	b.WriteString("    pub key: &'static [u8],\n")
	b.WriteString("    pub since_reset: u32,\n")
	b.WriteString("    pub chunk: usize,\n")
	b.WriteString("    pub frames: &'static [u8],\n")
	b.WriteString("    pub n_frames: usize,\n")
	b.WriteString("}\n\n")

	var rows bytes.Buffer
	for _, c := range frameCases {
		fragments, err := protocol.EncodeMessage(protocol.MessageSpec{
			Opcode: c.opcode, TxID: c.txID, Cargo: c.cargo, Signed: c.signed, AuthKey: c.key,
			TimeSinceReset: c.since, MaxChunkPayload: c.chunk,
		})
		if err != nil {
			fail(fmt.Errorf("frame %s: %w", c.name, err))
		}
		var flat []byte
		for _, f := range fragments {
			flat = append(flat, byte(len(f)))
			flat = append(flat, f...)
		}
		fmt.Fprintf(&rows,
			"    GoldenFrame { name: %q, opcode: %d, tx_id: %d, cargo: &[%s], is_signed: %v, key: &[%s], since_reset: %d, chunk: %d, frames: &[%s], n_frames: %d },\n",
			c.name, c.opcode, c.txID, rustBytes(c.cargo), c.signed, rustBytes(c.key), c.since, c.chunk, rustBytes(flat), len(fragments))
	}
	b.WriteString("pub const GOLDEN_TD_FRAMES: &[GoldenFrame] = &[\n")
	b.Write(rows.Bytes())
	b.WriteString("];\n\n")
	rustTranscripts(&b)
	return b.Bytes()
}

func rustTranscripts(b *bytes.Buffer) {
	b.WriteString("pub struct GoldenStep {\n")
	b.WriteString("    pub kind: char,\n")
	b.WriteString("    pub chr: u8,\n")
	b.WriteString("    pub number: u16,\n")
	b.WriteString("    pub at_ms: i64,\n")
	b.WriteString("    pub data: &'static [u8],\n")
	b.WriteString("}\n\n")
	b.WriteString("pub struct GoldenSession {\n")
	b.WriteString("    pub name: &'static str,\n")
	b.WriteString("    pub steps: &'static [GoldenStep],\n")
	b.WriteString("}\n\n")

	var index bytes.Buffer
	for _, se := range sessions {
		g := newGoPump(sessionStart)
		steps := runSession(se, g)
		g.close()
		constName := "GOLDEN_SESSION_" + snakeUpper(se.name)
		fmt.Fprintf(b, "const %s: &[GoldenStep] = &[\n", constName)
		line := func(kind byte, chr, number int, at int64, data []byte, note string) {
			fmt.Fprintf(b, "    GoldenStep { kind: '%c', chr: %d, number: %d, at_ms: %d, data: &[%s] },%s\n",
				kind, chr, number, at, rustBytes(data), comment(note))
		}
		clock := int64(0)
		for i := 0; i < len(steps); i++ {
			st := steps[i]
			quiet := 0
			for j := i; j+1 < len(steps) && quietSecond(steps[j], steps[j+1], clock+int64(quiet+1)*1000); j += 2 {
				quiet++
			}
			if quiet >= 2 {
				line('V', 0, 0, int64(quiet), nil, "")
				clock += int64(quiet) * 1000
				i += 2*quiet - 1
				continue
			}
			at := st.amount
			if st.kind == 'T' {
				at = st.at.UnixMilli()
				clock = at
			}
			line(st.kind, st.chr, st.number, at, st.data, st.note)
			for _, ev := range st.events {
				if ev.dropped {
					line('X', 0, 0, 0, nil, "")
				} else {
					line('N', ev.chr, 0, 0, ev.data, "")
				}
			}
		}
		b.WriteString("];\n\n")
		fmt.Fprintf(&index, "    GoldenSession { name: %q, steps: %s },\n", se.name, constName)
	}
	b.WriteString("pub const GOLDEN_TD_SESSIONS: &[GoldenSession] = &[\n")
	b.Write(index.Bytes())
	b.WriteString("];\n\n")
	fmt.Fprintf(b, "pub const GOLDEN_TD_SESSION_KEY: [u8; %d] = [%s];\n", len(sessionKey), rustBytes(sessionKey))
}

func snakeUpper(s string) string {
	out := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			out[i] = c
		} else {
			out[i] = '_'
		}
	}
	return string(out)
}

func quietSecond(clock, tick step, at int64) bool {
	return clock.kind == 'T' && tick.kind == 'K' && clock.at.UnixMilli() == at && len(clock.events) == 0 && len(tick.events) == 0
}

func comment(note string) string {
	if note == "" {
		return ""
	}
	return " // " + note
}
