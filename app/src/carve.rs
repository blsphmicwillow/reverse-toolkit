//! Native binwalk: scan for embedded file signatures, and a block entropy map.

pub struct Hit {
    pub offset: usize,
    pub label: &'static str,
}

/// (magic, min offset for sanity, label). Matched at every byte offset.
const MAGICS: &[(&[u8], &str)] = &[
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "DOS/PE executable (MZ)"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal / Java class"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit"),
    (b"PK\x03\x04", "ZIP (APK/JAR/Office/ZIP)"),
    (b"PK\x05\x06", "ZIP end-of-central-directory"),
    (b"\x1f\x8b\x08", "GZIP stream"),
    (b"BZh", "BZIP2 stream"),
    (b"\xfd7zXZ\x00", "XZ stream"),
    (b"\x28\xb5\x2f\xfd", "Zstandard stream"),
    (b"\x04\x22\x4d\x18", "LZ4 frame"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"ustar", "TAR archive"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF87a", "GIF image"),
    (b"GIF89a", "GIF image"),
    (b"BM", "BMP image"),
    (b"RIFF", "RIFF (WAV/AVI/WEBP)"),
    (b"%PDF-", "PDF document"),
    (b"OggS", "Ogg media"),
    (b"ID3", "MP3 (ID3)"),
    (b"\x1aE\xdf\xa3", "Matroska/WebM"),
    (b"dex\n", "Android DEX"),
    (b"\xde\xd0\x0d\xfe", "Mach-O archive stub"),
    (b"hsqs", "SquashFS filesystem"),
    (b"sqsh", "SquashFS filesystem (BE)"),
    (b"UBI#", "UBI firmware image"),
    (b"\xd0\xcf\x11\xe0", "OLE2 / legacy Office"),
    (b"-----BEGIN ", "PEM / certificate / key"),
    (b"\x27\x05\x19\x56", "U-Boot uImage"),
    (b"\x85\x19", "JFFS2 filesystem (LE)"),
];

/// binwalk-style signature carve. Short magics (<4 bytes) only reported when not at the very start,
/// to cut noise from the host file's own header. Caps results.
pub fn scan(data: &[u8], max_hits: usize) -> Vec<Hit> {
    let mut hits = Vec::new();
    for off in 0..data.len() {
        for (magic, label) in MAGICS {
            if data[off..].starts_with(magic) {
                if magic.len() < 4 && off == 0 {
                    continue;
                }
                hits.push(Hit { offset: off, label });
                if hits.len() >= max_hits {
                    return hits;
                }
            }
        }
    }
    hits
}

/// Shannon entropy per fixed-size block, for spotting packed/encrypted/compressed regions.
pub fn entropy_map(data: &[u8], block: usize) -> Vec<(usize, f64)> {
    data.chunks(block.max(1)).enumerate().map(|(i, c)| (i * block, crate::analyze::entropy(c))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carves_embedded_files() {
        let mut d = vec![0u8; 100];
        d.extend(b"PK\x03\x04payload");
        d.extend(vec![0u8; 50]);
        d.extend(b"\x89PNG\r\n\x1a\n");
        let hits = scan(&d, 100);
        assert!(hits.iter().any(|h| h.offset == 100 && h.label.starts_with("ZIP")));
        assert!(hits.iter().any(|h| h.label.contains("PNG")));
    }

    #[test]
    fn entropy_map_blocks() {
        let data: Vec<u8> = (0..1024).map(|i| (i % 256) as u8).collect();
        let m = entropy_map(&data, 256);
        assert_eq!(m.len(), 4);
        assert!(m[0].1 > 7.9); // each 256-block is all distinct bytes -> ~8.0
    }
}
