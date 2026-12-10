//! Native RFID / proximity-card decoder: EM4100 (125 kHz), HID Wiegand 26/34 and raw Mifare UIDs.
//! This is the offline decode half of Proxmark3 client workflows: paste raw bits or a hex UID.

pub fn decode(input: &str) -> Vec<String> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace() && *c != '_' && *c != '-').collect();
    if cleaned.is_empty() {
        return vec!["Paste raw bits (0/1) or a hex UID.".into()];
    }
    let mut out = vec![format!("Input        {}", cleaned)];
    if cleaned.chars().all(|c| c == '0' || c == '1') {
        let bits: Vec<u8> = cleaned.bytes().map(|b| b - b'0').collect();
        out.push(format!("Bits         {}", bits.len()));
        out.push(format!("Binary       {cleaned}"));
        let mut matched = false;

        // A 128-bit capture is usually a Manchester-encoded 64-bit EM4100 frame.
        let candidates: Vec<(Vec<u8>, &str)> = if bits.len() == 128 {
            let mut v = vec![(bits.clone(), "raw")];
            if let Some(d) = manchester(&bits) {
                v.push((d, "manchester"));
            }
            if let Some(d) = manchester_inverted(&bits) {
                v.push((d, "manchester-inverted"));
            }
            v
        } else {
            vec![(bits.clone(), "raw")]
        };
        for (frame, how) in candidates {
            if frame.len() == 64 {
                if let Some((id, ok)) = em4100(&frame) {
                    matched = true;
                    out.push(String::new());
                    out.push("Format       EM4100 / EM41xx (125 kHz)".into());
                    out.push(format!("Decoded      {how} -> 64-bit frame"));
                    out.push(format!("Tag ID       0x{id}"));
                    out.push(format!("Parity       {}", if ok { "ok" } else { "MISMATCH" }));
                    if let Some((fac, card)) = em4100_facility_card(&id) {
                        out.push(format!("Facility     {fac}"));
                        out.push(format!("Card         {card}"));
                    }
                    out.push(format!("Frame        {}", frame.iter().map(|b| b.to_string()).collect::<String>()));
                }
            }
        }

        if bits.len() == 26 {
            if let Some(h) = wiegand26(&bits) {
                matched = true;
                out.push(String::new());
                out.push("Format       HID Wiegand 26".into());
                out.push(format!("Facility     {}", h.0));
                out.push(format!("Card         {}", h.1));
                out.push(format!("Parity       {}", if h.2 { "ok" } else { "MISMATCH" }));
                out.push(format!("Bits         {}", bits.iter().map(|b| b.to_string()).collect::<String>()));
            }
        }
        if bits.len() == 34 {
            if let Some(h) = wiegand34(&bits) {
                matched = true;
                out.push(String::new());
                out.push("Format       HID Wiegand 34".into());
                out.push(format!("Facility     {}", h.0));
                out.push(format!("Card         {}", h.1));
                out.push(format!("Parity       {}", if h.2 { "ok" } else { "MISMATCH" }));
            }
        }
        if !matched {
            out.push(String::new());
            out.push("No EM4100 or HID Wiegand frame matched. Bits kept above so you can inspect the preamble / parity.".into());
            out.push("Tip: a 64-bit EM4100 capture starts with nine 1s and ends in 0; a 128-bit capture is Manchester encoded.".into());
        }
    } else {
        let hex: String = cleaned.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if hex.is_empty() {
            return vec!["Not bits and not hex. Paste 0/1 or a hex string.".into()];
        }
        out.push(format!("Hex bytes    {}", hex.len() / 2));
        let bytes: Vec<u8> = (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()).collect();
        out.push(format!("Bytes        {}", bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")));
        if bytes.len() == 4 || bytes.len() == 7 || bytes.len() == 10 {
            out.push(String::new());
            out.push(format!("Format       Mifare / DESFire UID ({} bytes)", bytes.len()));
            out.push(format!("UID (as-is)  {}", bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ")));
            out.push(format!("UID (reversed, common reader order)  {}", bytes.iter().rev().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ")));
            out.push("Proxmark: hf 14a list / hf mf info shows the same UID; the byte order depends on the reader.".into());
        } else {
            // Wiegand 26 is often pasted as the 4-byte value; decode its low 26 bits.
            let bits: Vec<u8> = (0..26).map(|i| ((bytes.get(3).copied().unwrap_or(0) as u32 >> (25 - i)) & 1) as u8).collect();
            if let Some(h) = wiegand26(&bits) {
                out.push(String::new());
                out.push("Format       HID Wiegand 26 (from low 26 bits)".into());
                out.push(format!("Facility     {}", h.0));
                out.push(format!("Card         {}", h.1));
                out.push(format!("Parity       {}", if h.2 { "ok" } else { "MISMATCH" }));
            } else {
                out.push(String::new());
                out.push("Not a recognised 4/7/10-byte UID or Wiegand 26 value.".into());
            }
        }
    }
    out
}

fn manchester(bits: &[u8]) -> Option<Vec<u8>> {
    if bits.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bits.len() / 2);
    for pair in bits.chunks_exact(2) {
        match pair {
            [0, 1] => out.push(0),
            [1, 0] => out.push(1),
            _ => return None,
        }
    }
    Some(out)
}

fn manchester_inverted(bits: &[u8]) -> Option<Vec<u8>> {
    if bits.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bits.len() / 2);
    for pair in bits.chunks_exact(2) {
        match pair {
            [1, 0] => out.push(0),
            [0, 1] => out.push(1),
            _ => return None,
        }
    }
    Some(out)
}

/// EM4100: 9 header 1s, 10 rows of (4 data bits + even parity), 4 column parity bits, stop 0.
fn em4100(bits: &[u8]) -> Option<(String, bool)> {
    if bits.len() != 64 || bits[..9].iter().any(|b| *b != 1) || bits[63] != 0 {
        return None;
    }
    let mut ok = true;
    let mut nibbles = Vec::new();
    for row in 0..10 {
        let start = 9 + row * 5;
        let data = &bits[start..start + 4];
        let parity = bits[start + 4];
        let ones: usize = data.iter().map(|b| *b as usize).sum::<usize>() + parity as usize;
        if ones % 2 != 0 {
            ok = false;
        }
        let mut v = 0u8;
        for b in data {
            v = (v << 1) | b;
        }
        nibbles.push(v);
    }
    for col in 0..4 {
        let ones: usize = (0..10).filter(|row| bits[9 + row * 5 + col] == 1).count() + bits[59 + col] as usize;
        if ones % 2 != 0 {
            ok = false;
        }
    }
    let id: String = nibbles.iter().map(|n| format!("{n:X}")).collect();
    Some((id, ok))
}

fn em4100_facility_card(id: &str) -> Option<(u32, u32)> {
    if id.len() != 10 {
        return None;
    }
    let v = u64::from_str_radix(id, 16).ok()?;
    Some((((v >> 32) & 0xFF) as u32, (v & 0xFFFF_FFFF) as u32))
}

fn parity_even(bits: &[u8]) -> u8 {
    (bits.iter().filter(|b| **b == 1).count() % 2) as u8
}

fn parity_odd(bits: &[u8]) -> u8 {
    (1 - (bits.iter().filter(|b| **b == 1).count() % 2)) as u8
}

fn wiegand26(bits: &[u8]) -> Option<(u32, u32, bool)> {
    if bits.len() != 26 {
        return None;
    }
    let facility = bits[1..9].iter().fold(0u32, |a, b| (a << 1) | *b as u32);
    let card = bits[9..25].iter().fold(0u32, |a, b| (a << 1) | *b as u32);
    let p1 = parity_even(&bits[1..13]);
    let p2 = parity_odd(&bits[13..25]);
    Some((facility, card, bits[0] == p1 && bits[25] == p2))
}

fn wiegand34(bits: &[u8]) -> Option<(u32, u32, bool)> {
    if bits.len() != 34 {
        return None;
    }
    let facility = bits[1..17].iter().fold(0u32, |a, b| (a << 1) | *b as u32);
    let card = bits[17..33].iter().fold(0u32, |a, b| (a << 1) | *b as u32);
    let p1 = parity_even(&bits[1..17]);
    let p2 = parity_odd(&bits[17..33]);
    Some((facility, card, bits[0] == p1 && bits[33] == p2))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wiegand26_bits(facility: u32, card: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.push(0); // parity placeholder
        for i in (0..8).rev() {
            b.push(((facility >> i) & 1) as u8);
        }
        for i in (0..16).rev() {
            b.push(((card >> i) & 1) as u8);
        }
        b.push(0);
        let p1 = parity_even(&b[1..13]);
        let p2 = parity_odd(&b[13..25]);
        b[0] = p1;
        b[25] = p2;
        b
    }

    fn em4100_bits(id: u64) -> Vec<u8> {
        let mut b = vec![1; 9];
        let mut data_cols = vec![Vec::new(); 4];
        for row in 0..10 {
            let nib = ((id >> (36 - row * 4)) & 0xF) as u8;
            let mut row_bits = Vec::new();
            for i in (0..4).rev() {
                let bit = (nib >> i) & 1;
                row_bits.push(bit);
                data_cols[3 - i].push(bit);
            }
            let par = parity_even(&row_bits);
            b.extend(row_bits);
            b.push(par);
        }
        for c in 0..4 {
            b.push(parity_even(&data_cols[c]));
        }
        b.push(0);
        b
    }

    #[test]
    fn wiegand_roundtrip() {
        let bits = wiegand26_bits(123, 456);
        let (fac, card, ok) = wiegand26(&bits).unwrap();
        assert_eq!((fac, card, ok), (123, 456, true));
        let lines = decode(&bits.iter().map(|b| b.to_string()).collect::<String>());
        assert!(lines.iter().any(|l| l.contains("HID Wiegand 26")));
        assert!(lines.iter().any(|l| l.contains("456")));
    }

    #[test]
    fn em4100_roundtrip() {
        let bits = em4100_bits(0x0A0B0C0D0E);
        let (id, ok) = em4100(&bits).unwrap();
        assert_eq!(id, "0A0B0C0D0E");
        assert!(ok);
        let lines = decode(&bits.iter().map(|b| b.to_string()).collect::<String>());
        assert!(lines.iter().any(|l| l.contains("EM4100")));
    }

    #[test]
    fn manchester_decodes() {
        assert_eq!(manchester(&[0, 1, 1, 0]), Some(vec![0, 1]));
        assert_eq!(manchester(&[1, 1]), None);
    }

    #[test]
    fn uid_hex() {
        let lines = decode("DE AD BE EF");
        assert!(lines.iter().any(|l| l.contains("Mifare")));
    }
}
