//! Native checksum calculator: CRC-32 (IEEE), CRC-32C (Castagnoli), CRC-16/CCITT-FALSE,
//! Adler-32 and FNV-1a (32 and 64). These are non-cryptographic integrity checks, not the
//! SHA/MD hashes the cracker and CyberChef cover. Pure Rust, computed over the bytes typed.

fn crc32(data: &[u8], poly: u32) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ poly } else { crc >> 1 };
        }
    }
    !crc
}

fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc = 0xFFFFu16;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 { (crc << 1) ^ 0x1021 } else { crc << 1 };
        }
    }
    crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut h = 0x811c9dc5u32;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn fnv1a64(data: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// All checksums of `input`, computed over its UTF-8 bytes.
pub fn all(input: &str) -> Vec<String> {
    let d = input.as_bytes();
    vec![
        format!("input    : {} byte(s)", d.len()),
        format!("CRC-32   : {:08x}", crc32(d, 0xEDB8_8320)),
        format!("CRC-32C  : {:08x}", crc32(d, 0x82F6_3B78)),
        format!("CRC-16   : {:04x}  (CCITT-FALSE)", crc16_ccitt(d)),
        format!("Adler-32 : {:08x}", adler32(d)),
        format!("FNV-1a 32: {:08x}", fnv1a32(d)),
        format!("FNV-1a 64: {:016x}", fnv1a64(d)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        let check = b"123456789";
        assert_eq!(crc32(check, 0xEDB8_8320), 0xCBF4_3926);
        assert_eq!(crc32(check, 0x82F6_3B78), 0xE306_9283);
        assert_eq!(crc16_ccitt(check), 0x29B1);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
        assert_eq!(fnv1a32(b""), 0x811c_9dc5);
        assert_eq!(fnv1a32(b"a"), 0xe40c_292c);
        assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
    }

    #[test]
    fn report_lists_all() {
        let r = all("123456789");
        assert!(r.iter().any(|l| l.contains("CRC-32   : cbf43926")));
        assert!(r.iter().any(|l| l.starts_with("input    : 9")));
    }
}
