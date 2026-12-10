//! Native APK Signature Scheme v2 signer reader: locates the APK Signing Block, extracts v2
//! signer certificates, algorithms, content digests and RSA signatures, and checks the chunked
//! APK digest. This is the apksigner / MobSF signing summary without a Java toolchain.

use rsa::pkcs8::DecodePublicKey;
use sha2::{Digest, Sha256, Sha512};

const V2_ID: u32 = 0x7109_871a;
const V3_ID: u32 = 0xf053_68c0;
const V31_ID: u32 = 0x1b93_ad61;
const CHUNK: usize = 1 << 20;

fn le16(d: &[u8], o: usize) -> u16 {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).unwrap_or(0)
}
fn le32(d: &[u8], o: usize) -> u32 {
    d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0)
}
fn le64(d: &[u8], o: usize) -> u64 {
    d.get(o..o + 8).map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])).unwrap_or(0)
}

fn lp<'a>(d: &'a [u8], p: &mut usize) -> Option<&'a [u8]> {
    let n = le32(d, *p) as usize;
    let start = p.checked_add(4)?;
    let end = start.checked_add(n)?;
    let s = d.get(start..end)?;
    *p = end;
    Some(s)
}

fn lp_seq<'a>(d: &'a [u8]) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p + 4 <= d.len() && out.len() < 64 {
        match lp(d, &mut p) {
            Some(x) => out.push(x),
            None => break,
        }
    }
    out
}

fn alg_name(id: u32) -> &'static str {
    match id {
        0x0101 => "RSA-PSS SHA-256",
        0x0102 => "RSA-PSS SHA-512",
        0x0103 => "RSA PKCS#1 SHA-256",
        0x0104 => "RSA PKCS#1 SHA-512",
        0x0201 => "ECDSA SHA-256",
        0x0202 => "ECDSA SHA-512",
        0x0301 => "DSA SHA-256",
        _ => "unknown algorithm",
    }
}

fn is_sha512(id: u32) -> bool {
    matches!(id, 0x0102 | 0x0104 | 0x0202)
}

fn chunked_digest<D: Digest>(sections: &[&[u8]]) -> Vec<u8> {
    let mut hashes: Vec<Vec<u8>> = Vec::new();
    for section in sections {
        for chunk in section.chunks(CHUNK) {
            let mut h = D::new();
            h.update([0xa5]);
            h.update((chunk.len() as u32).to_le_bytes());
            h.update(chunk);
            hashes.push(h.finalize().to_vec());
        }
    }
    let mut top = D::new();
    top.update([0x5a]);
    top.update((hashes.len() as u32).to_le_bytes());
    for h in hashes {
        top.update(h);
    }
    top.finalize().to_vec()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let start = data.len().saturating_sub(65_557);
    for i in (start..=data.len() - 22).rev() {
        if data.get(i..i + 4) == Some(b"PK\x05\x06") {
            return Some(i);
        }
    }
    None
}

struct Block<'a> {
    start: usize,
    cd: usize,
    eocd: usize,
    pairs: Vec<(u32, &'a [u8])>,
}

fn signing_block(data: &[u8]) -> Option<Block<'_>> {
    let eocd = find_eocd(data)?;
    let cd = le32(data, eocd + 16) as usize;
    if cd < 32 || cd > data.len() {
        return None;
    }
    let size = le64(data, cd - 24) as usize;
    if data.get(cd - 16..cd) != Some(b"APK Sig Block 42") {
        return None;
    }
    let start = cd.checked_sub(size + 8)?;
    if start >= cd - 24 {
        return None;
    }
    let mut pairs = Vec::new();
    let mut p = start + 8;
    let end = cd - 24;
    while p + 12 <= end && pairs.len() < 64 {
        let len = le64(data, p) as usize;
        let Some(pair_end) = p.checked_add(8).and_then(|x| x.checked_add(len)) else { break };
        if len < 4 || pair_end > end {
            break;
        }
        let id = le32(data, p + 8);
        let value = data.get(p + 12..pair_end)?;
        pairs.push((id, value));
        p = pair_end;
    }
    Some(Block { start, cd, eocd, pairs })
}

fn verify_signature(alg: u32, pubkey_der: &[u8], signed: &[u8], sig: &[u8]) -> &'static str {
    use rsa::pkcs1v15;
    use rsa::signature::Verifier;
    let Ok(pk) = rsa::RsaPublicKey::from_public_key_der(pubkey_der) else { return "no RSA public key" };
    match alg {
        0x0103 | 0x0104 => {
            let ok = if alg == 0x0103 {
                let Ok(s) = pkcs1v15::Signature::try_from(sig) else { return "bad signature length" };
                pkcs1v15::VerifyingKey::<Sha256>::new(pk).verify(signed, &s).is_ok()
            } else {
                let Ok(s) = pkcs1v15::Signature::try_from(sig) else { return "bad signature length" };
                pkcs1v15::VerifyingKey::<Sha512>::new(pk).verify(signed, &s).is_ok()
            };
            if ok { "valid" } else { "INVALID" }
        }
        0x0101 | 0x0102 => {
            use rsa::pss;
            let ok = if alg == 0x0101 {
                let Ok(s) = pss::Signature::try_from(sig) else { return "bad signature length" };
                pss::VerifyingKey::<Sha256>::new_with_salt_len(pk, 32).verify(signed, &s).is_ok()
            } else {
                let Ok(s) = pss::Signature::try_from(sig) else { return "bad signature length" };
                pss::VerifyingKey::<Sha512>::new_with_salt_len(pk, 64).verify(signed, &s).is_ok()
            };
            if ok { "valid" } else { "INVALID" }
        }
        0x0201 | 0x0202 => "ECDSA (not verified in this build)",
        0x0301 => "DSA (not verified in this build)",
        _ => "unknown algorithm",
    }
}

pub fn scan(data: &[u8]) -> Vec<String> {
    if data.get(..4) != Some(b"PK\x03\x04") {
        return Vec::new();
    }
    let Some(block) = signing_block(data) else {
        return vec!["No APK Signing Block (v2/v3). The APK may be v1-only or unsigned.".into()];
    };
    let mut lines = vec![format!("APK Signing Block  {} bytes at {:#x}, central directory {:#x}", block.cd - block.start, block.start, block.cd)];
    let v2 = block.pairs.iter().find(|(id, _)| *id == V2_ID);
    let v3 = block.pairs.iter().find(|(id, _)| matches!(*id, V3_ID | V31_ID));
    if v3.is_some() {
        lines.push("Scheme       v2 + v3 block present (v2 signer parsed below)".into());
    } else if v2.is_some() {
        lines.push("Scheme       v2".into());
    }
    let Some((_, value)) = v2 else {
        if v3.is_some() {
            lines.push("v3-only signing block: certificate parsing for v3 is not expanded yet.".into());
        }
        return lines;
    };
    let mut p = 0usize;
    let Some(signers) = lp(value, &mut p) else {
        lines.push("v2 block is truncated.".into());
        return lines;
    };
    let signers = lp_seq(signers);
    lines.push(format!("Signers      {}", signers.len()));
    // Digest sections, computed once outside the per-signer loop.
    let mut eocd = data[block.eocd..].to_vec();
    if eocd.len() >= 20 {
        eocd[16..20].copy_from_slice(&(block.start as u32).to_le_bytes());
    }
    let s1 = &data[..block.start];
    let s2 = &data[block.cd..block.eocd];
    let s3 = &eocd[..];
    for (i, signer) in signers.iter().enumerate().take(8) {
        let mut sp = 0usize;
        let Some(signed) = lp(signer, &mut sp) else { continue };
        let Some(sigs) = lp(signer, &mut sp) else { continue };
        let Some(pubkey) = lp(signer, &mut sp) else { continue };
        lines.push(String::new());
        lines.push(format!("Signer {}", i + 1));
        let mut q = 0usize;
        if let Some(digests) = lp(signed, &mut q) {
            for rec in lp_seq(digests).iter().take(4) {
                let alg = le32(rec, 0);
                let mut rp = 4usize;
                let Some(want) = lp(rec, &mut rp) else { continue };
                let computed = if is_sha512(alg) { chunked_digest::<Sha512>(&[s1, s2, s3]) } else { chunked_digest::<Sha256>(&[s1, s2, s3]) };
                let state = if computed == want { "match" } else { "MISMATCH" };
                lines.push(format!("  digest      {}: {state} ({})", if is_sha512(alg) { "SHA-512" } else { "SHA-256" }, hex(&want).chars().take(32).collect::<String>()));
            }
        }
        let mut z = 0usize;
        let certs = lp(signed, &mut z).and_then(|_| lp(signed, &mut z));
        if let Some(certs) = certs {
            let certs = lp_seq(certs);
            lines.push(format!("  certificates {}", certs.len()));
            for der in certs.iter().take(4) {
                let summary = match crate::tlsinspect::parse_cert(der) {
                    Some(c) => format!("{}  {} bits  {}", c.subject.trim(), c.key_bits, c.not_after.1),
                    None => format!("{} bytes (X.509 did not parse)", der.len()),
                };
                lines.push(format!("    cert      {summary}"));
            }
        }
        for rec in lp_seq(sigs).iter().take(4) {
            let alg = le32(rec, 0);
            let mut rp = 4usize;
            let Some(sig) = lp(rec, &mut rp) else { continue };
            lines.push(format!("  signature   {}: {}", alg_name(alg), verify_signature(alg, pubkey, signed, sig)));
        }
    }
    lines.push(String::new());
    lines.push("Read-only v2 analysis. The digest covers the ZIP entries, central directory and patched EOCD in 1 MiB chunks. ECDSA/DSA signatures are reported without verification in this build.".into());
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_digest_is_stable() {
        let a = chunked_digest::<Sha256>(&[b"hello", b"world"]);
        let same = chunked_digest::<Sha256>(&[b"hello", b"world"]);
        let b = chunked_digest::<Sha256>(&[b"helloworld", b""]);
        assert_eq!(a, same);
        assert_ne!(a, b);
        assert_eq!(a.len(), 32);
    }

    #[test]
    fn unsigned_zip_has_no_block() {
        let mut z = vec![0u8; 64];
        z[..4].copy_from_slice(b"PK\x03\x04");
        let lines = scan(&z);
        assert!(lines.iter().any(|l| l.contains("No APK Signing Block")), "{lines:?}");
    }

    /// RT_APK=/path/to/signed.apk cargo test -- --ignored apk_signer_sample --nocapture
    #[test]
    #[ignore]
    fn apk_signer_sample() {
        let Ok(p) = std::env::var("RT_APK") else { return };
        let data = std::fs::read(p).expect("read apk");
        for line in scan(&data) {
            println!("{line}");
        }
    }
}
