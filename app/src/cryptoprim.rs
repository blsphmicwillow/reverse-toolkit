//! Native RustCrypto primitive lab: AES-256-GCM, ChaCha20-Poly1305, HMAC-SHA256, X25519,
//! Ed25519, PBKDF2, scrypt and Argon2 with key/verify helpers. The OpenSSL / libsodium job,
//! no C toolchain or system crypto.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub fn run(spec: &str) -> Vec<String> {
    let parts: Vec<&str> = spec.split('|').map(str::trim).collect();
    let Some(mode) = parts.first().map(|s| s.to_ascii_lowercase()) else {
        return vec!["Enter a mode: aesgcm | chacha | hmac | x25519 | ed25519 | random".into()];
    };
    match mode.as_str() {
        "aesgcm" => aes(parts.get(1), parts.get(2), parts.get(3), true),
        "aesgcm-decrypt" => aes(parts.get(1), parts.get(2), parts.get(3), false),
        "chacha" => chacha(parts.get(1), parts.get(2), parts.get(3), true),
        "chacha-decrypt" => chacha(parts.get(1), parts.get(2), parts.get(3), false),
        "pbkdf2" => pbkdf2_kdf(&parts),
        "scrypt" => scrypt_kdf(&parts),
        "argon2" | "argon2id" => argon2_kdf(&parts),
        "rsa-keygen" => rsa_keygen(&parts),
        "rsa-sign" => rsa_sign(&parts),
        "rsa-verify" => rsa_verify(&parts),
        "csr" => csr(parts.get(1).copied(), parts.get(2).copied().unwrap_or("CN=reverse-toolkit")),
        "hmac" => {
            let (Some(key), Some(data)) = (parts.get(1), parts.get(2)) else {
                return vec!["Usage: hmac | key_hex | data_hex".into()];
            };
            let Ok(key) = unhex(key) else { return vec!["key is not hex".into()] };
            let Ok(data) = unhex(data) else { return vec!["data is not hex".into()] };
            let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(&key) else { return vec!["bad key".into()] };
            mac.update(&data);
            let tag = mac.finalize().into_bytes();
            vec![format!("HMAC-SHA256  {}", hex(&tag))]
        }
        "x25519" => {
            if parts.len() >= 3 {
                let Ok(secret) = unhex(parts[1]) else { return vec!["secret is not hex".into()] };
                let Ok(peer) = unhex(parts[2]) else { return vec!["peer public key is not hex".into()] };
                if secret.len() != 32 || peer.len() != 32 {
                    return vec!["X25519 keys must be 32 bytes".into()];
                }
                let sk = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(secret.as_slice()).unwrap());
                let pk = x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(peer.as_slice()).unwrap());
                vec![format!("Shared secret  {}", hex(sk.diffie_hellman(&pk).as_bytes()))]
            } else {
                let mut seed = [0u8; 32];
                if getrandom::getrandom(&mut seed).is_err() {
                    return vec!["getrandom failed".into()];
                }
                let sk = x25519_dalek::StaticSecret::from(seed);
                let pk = x25519_dalek::PublicKey::from(&sk);
                vec![format!("Secret  {}", hex(&seed)), format!("Public  {}", hex(pk.as_bytes())), "Keep the secret; share the public key.".into()]
            }
        }
        "ed25519" => {
            if parts.len() >= 4 && parts[1].eq_ignore_ascii_case("sign") {
                let Ok(seed) = unhex(parts[2]) else { return vec!["seed is not hex".into()] };
                let Ok(msg) = unhex(parts[3]) else { return vec!["message is not hex".into()] };
                if seed.len() != 32 {
                    return vec!["seed must be 32 bytes".into()];
                }
                let sk = SigningKey::from_bytes(<&[u8; 32]>::try_from(seed.as_slice()).unwrap());
                let sig = sk.sign(&msg);
                vec![format!("Public     {}", hex(sk.verifying_key().as_bytes())), format!("Signature  {}", hex(&sig.to_bytes()))]
            } else if parts.len() >= 5 && parts[1].eq_ignore_ascii_case("verify") {
                let Ok(pubkey) = unhex(parts[2]) else { return vec!["public key is not hex".into()] };
                let Ok(msg) = unhex(parts[3]) else { return vec!["message is not hex".into()] };
                let Ok(sig) = unhex(parts[4]) else { return vec!["signature is not hex".into()] };
                if pubkey.len() != 32 || sig.len() != 64 {
                    return vec!["public key must be 32 bytes and signature 64 bytes".into()];
                }
                let Ok(vk) = VerifyingKey::from_bytes(<&[u8; 32]>::try_from(pubkey.as_slice()).unwrap()) else { return vec!["bad public key".into()] };
                let Ok(sig) = Signature::from_slice(&sig) else { return vec!["bad signature".into()] };
                match vk.verify(&msg, &sig) {
                    Ok(()) => vec!["Signature valid".into()],
                    Err(_) => vec!["Signature INVALID".into()],
                }
            } else {
                let mut seed = [0u8; 32];
                if getrandom::getrandom(&mut seed).is_err() {
                    return vec!["getrandom failed".into()];
                }
                let sk = SigningKey::from_bytes(&seed);
                vec![format!("Seed       {}", hex(&seed)), format!("Public     {}", hex(sk.verifying_key().as_bytes()))]
            }
        }
        "random" => {
            let n = parts.get(1).and_then(|s| s.parse::<usize>().ok()).unwrap_or(32).clamp(1, 4096);
            let mut b = vec![0u8; n];
            if getrandom::getrandom(&mut b).is_err() {
                return vec!["getrandom failed".into()];
            }
            vec![format!("{n} random bytes  {}", hex(&b))]
        }
        _ => vec![format!("Unknown mode {mode}. Use aesgcm, aesgcm-decrypt, chacha, chacha-decrypt, hmac, pbkdf2, scrypt, argon2, rsa-keygen, rsa-sign, rsa-verify, csr, x25519, ed25519 or random.")],
    }
}

fn aes(key: Option<&&str>, nonce: Option<&&str>, data: Option<&&str>, encrypt: bool) -> Vec<String> {
    let (Some(key), Some(nonce), Some(data)) = (key, nonce, data) else {
        return vec!["Usage: aesgcm | key_hex_32 | nonce_hex_12 | data_hex".into()];
    };
    let (Ok(key), Ok(nonce), Ok(data)) = (unhex(key), unhex(nonce), unhex(data)) else {
        return vec!["key, nonce and data must be hex".into()];
    };
    if key.len() != 32 || nonce.len() != 12 {
        return vec!["AES-256-GCM needs a 32-byte key and 12-byte nonce".into()];
    }
    let cipher = Aes256Gcm::new_from_slice(&key).expect("key length checked");
    if encrypt {
        match cipher.encrypt(AesNonce::from_slice(&nonce), data.as_slice()) {
            Ok(ct) => vec![format!("Ciphertext + tag  {}", hex(&ct))],
            Err(_) => vec!["encrypt failed".into()],
        }
    } else {
        match cipher.decrypt(AesNonce::from_slice(&nonce), data.as_slice()) {
            Ok(pt) => vec![format!("Plaintext  {}", hex(&pt)), format!("Text       {}", String::from_utf8_lossy(&pt))],
            Err(_) => vec!["decrypt failed: wrong key, nonce, or tag".into()],
        }
    }
}

fn chacha(key: Option<&&str>, nonce: Option<&&str>, data: Option<&&str>, encrypt: bool) -> Vec<String> {
    let (Some(key), Some(nonce), Some(data)) = (key, nonce, data) else {
        return vec!["Usage: chacha | key_hex_32 | nonce_hex_12 | data_hex".into()];
    };
    let (Ok(key), Ok(nonce), Ok(data)) = (unhex(key), unhex(nonce), unhex(data)) else {
        return vec!["key, nonce and data must be hex".into()];
    };
    if key.len() != 32 || nonce.len() != 12 {
        return vec!["ChaCha20-Poly1305 needs a 32-byte key and 12-byte nonce".into()];
    }
    let cipher = ChaCha20Poly1305::new_from_slice(&key).expect("key length checked");
    if encrypt {
        match cipher.encrypt(ChaChaNonce::from_slice(&nonce), data.as_slice()) {
            Ok(ct) => vec![format!("Ciphertext + tag  {}", hex(&ct))],
            Err(_) => vec!["encrypt failed".into()],
        }
    } else {
        match cipher.decrypt(ChaChaNonce::from_slice(&nonce), data.as_slice()) {
            Ok(pt) => vec![format!("Plaintext  {}", hex(&pt)), format!("Text       {}", String::from_utf8_lossy(&pt))],
            Err(_) => vec!["decrypt failed: wrong key, nonce, or tag".into()],
        }
    }
}

fn blob(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if let Some(b) = s.strip_prefix("b64:") {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.decode(b.trim()).map_err(|e| format!("bad base64: {e}"))
    } else if let Some(h) = s.strip_prefix("hex:") {
        unhex(h).map_err(|_| "bad hex after hex:".to_string())
    } else if s.contains("-----BEGIN") {
        Ok(s.replace("\\n", "\n").into_bytes())
    } else {
        Ok(s.as_bytes().to_vec())
    }
}

fn load_private(s: &str) -> Result<rsa::RsaPrivateKey, String> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;
    let b = blob(s)?;
    if b.starts_with(b"-----") {
        let text = String::from_utf8_lossy(&b).to_string();
        RsaPrivateKey::from_pkcs8_pem(&text).or_else(|_| RsaPrivateKey::from_pkcs1_pem(&text)).map_err(|e| format!("private key: {e}"))
    } else {
        RsaPrivateKey::from_pkcs8_der(&b).or_else(|_| RsaPrivateKey::from_pkcs1_der(&b)).map_err(|e| format!("private key DER: {e}"))
    }
}

fn load_public(s: &str) -> Result<rsa::RsaPublicKey, String> {
    use rsa::pkcs1::DecodeRsaPublicKey;
    use rsa::pkcs8::DecodePublicKey;
    let b = blob(s)?;
    if b.starts_with(b"-----") {
        let text = String::from_utf8_lossy(&b).to_string();
        RsaPublicKey::from_public_key_pem(&text).or_else(|_| RsaPublicKey::from_pkcs1_pem(&text)).map_err(|e| format!("public key: {e}"))
    } else {
        RsaPublicKey::from_public_key_der(&b).or_else(|_| RsaPublicKey::from_pkcs1_der(&b)).map_err(|e| format!("public key DER: {e}"))
    }
}

fn der_len(n: usize) -> Vec<u8> {
    if n < 128 {
        vec![n as u8]
    } else {
        let mut b = n.to_be_bytes().to_vec();
        while b.first() == Some(&0) {
            b.remove(0);
        }
        let mut out = vec![0x80 | b.len() as u8];
        out.extend(b);
        out
    }
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_items(tag: u8, items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for i in items {
        body.extend_from_slice(i);
    }
    der(tag, &body)
}

fn der_oid(bytes: &[u8]) -> Vec<u8> {
    der(0x06, bytes)
}

fn der_integer(v: u64) -> Vec<u8> {
    let b = v.to_be_bytes();
    let mut start = 0;
    while start < 7 && b[start] == 0 {
        start += 1;
    }
    let mut content = b[start..].to_vec();
    if content.first().is_some_and(|x| x & 0x80 != 0) {
        content.insert(0, 0);
    }
    der(0x02, &content)
}

fn der_str(tag: u8, s: &str) -> Vec<u8> {
    der(tag, s.as_bytes())
}

fn parse_subject(s: &str) -> Result<Vec<(Vec<u8>, u8, String)>, String> {
    let mut out = Vec::new();
    for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (k, v) = part.split_once('=').ok_or_else(|| format!("bad subject field {part:?}"))?;
        let (oid, tag): (&[u8], u8) = match k.trim().to_ascii_uppercase().as_str() {
            "CN" => (&[0x55, 0x04, 0x03], 0x0c),
            "O" => (&[0x55, 0x04, 0x0a], 0x0c),
            "OU" => (&[0x55, 0x04, 0x0b], 0x0c),
            "C" => (&[0x55, 0x04, 0x06], 0x13),
            "L" => (&[0x55, 0x04, 0x07], 0x0c),
            "ST" => (&[0x55, 0x04, 0x08], 0x0c),
            "EMAIL" | "E" => (&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01], 0x16),
            _ => return Err(format!("unsupported subject field {k}")),
        };
        out.push((oid.to_vec(), tag, v.trim().to_string()));
    }
    if out.is_empty() {
        return Err("empty subject".into());
    }
    Ok(out)
}

fn subject_der(fields: &[(Vec<u8>, u8, String)]) -> Vec<u8> {
    let rdns: Vec<Vec<u8>> = fields
        .iter()
        .map(|(oid, tag, value)| {
            let atv = der_items(0x30, &[der_oid(oid), der_str(*tag, value)]);
            der_items(0x31, &[atv])
        })
        .collect();
    der_items(0x30, &rdns)
}

fn build_csr(key: &RsaPrivateKey, subject: &str) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), String> {
    use rsa::pkcs1v15::SigningKey;
    use rsa::pkcs8::EncodePublicKey;
    use rsa::signature::{SignatureEncoding, Signer};
    let fields = parse_subject(subject)?;
    let subject = subject_der(&fields);
    let spki = key.to_public_key().to_public_key_der().map_err(|e| e.to_string())?;
    let cri = der_items(0x30, &[der_integer(0), subject, spki.as_bytes().to_vec(), der(0xa0, &[])]);
    let sig = SigningKey::<Sha256>::new(key.clone()).sign(&cri).to_vec();
    let alg = der_items(0x30, &[der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]), der(0x05, &[])]);
    let mut bit = vec![0u8];
    bit.extend_from_slice(&sig);
    let csr = der_items(0x30, &[cri.clone(), alg, der(0x03, &bit)]);
    Ok((csr, cri, sig))
}

fn csr(key_s: Option<&str>, subject: &str) -> Vec<String> {
    use base64::Engine as _;
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::signature::Verifier;
    use rsa::traits::PublicKeyParts;
    let Some(key_s) = key_s else {
        return vec!["Usage: csr | b64:<RSA private key> | CN=Name, O=Org, C=US".into()];
    };
    let key = match load_private(key_s) {
        Ok(k) => k,
        Err(e) => return vec![e],
    };
    let (der_bytes, cri, sig) = match build_csr(&key, subject) {
        Ok(x) => x,
        Err(e) => return vec![format!("subject: {e}")],
    };
    let vk = VerifyingKey::<Sha256>::new(key.to_public_key());
    let verified = Signature::try_from(sig.as_slice()).map(|s| vk.verify(&cri, &s).is_ok()).unwrap_or(false);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&der_bytes);
    let mut pem = String::from("-----BEGIN CERTIFICATE REQUEST-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE REQUEST-----");
    vec![
        format!("CSR          subject {subject}  {} bits  {} bytes DER", key.n().bits(), der_bytes.len()),
        format!("Signature    sha256WithRSAEncryption, self-check {}", if verified { "valid" } else { "FAILED" }),
        format!("DER b64      {b64}"),
        pem,
        "Submit the PEM to a CA. Keep the private key local.".into(),
    ]
}

fn rsa_keygen(parts: &[&str]) -> Vec<String> {
    use base64::Engine as _;
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    let bits = parts.get(1).and_then(|x| x.trim().parse::<usize>().ok()).unwrap_or(2048).clamp(1024, 8192);
    let key = match RsaPrivateKey::new(&mut rsa::rand_core::OsRng, bits) {
        Ok(k) => k,
        Err(e) => return vec![format!("RSA key generation failed: {e}")],
    };
    let priv_b64 = match key.to_pkcs8_der() {
        Ok(d) => base64::engine::general_purpose::STANDARD.encode(d.as_bytes()),
        Err(e) => return vec![format!("private key encoding failed: {e}")],
    };
    let pub_b64 = key.to_public_key().to_public_key_der().map(|d| base64::engine::general_purpose::STANDARD.encode(d.as_bytes())).unwrap_or_default();
    let mut out = vec![
        format!("RSA {bits}-bit key generated"),
        format!("Private PKCS#8:  b64:{priv_b64}"),
        format!("Public SPKI:     b64:{pub_b64}"),
        "Keep the private key local. Sign with: rsa-sign | b64:<private> | data | sha256".into(),
    ];
    if let Ok(pem) = key.to_pkcs8_pem(LineEnding::LF) {
        out.push(format!("Private PEM (first line)  {}", pem.lines().next().unwrap_or("")));
    }
    out
}

fn rsa_sign(parts: &[&str]) -> Vec<String> {
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::{SignatureEncoding, Signer};
    let Some(key_s) = parts.get(1) else {
        return vec!["Usage: rsa-sign | b64:<PKCS#8 or PKCS#1 key> | data | sha256|sha512".into()];
    };
    let data = parts.get(2).copied().unwrap_or("");
    if data.is_empty() {
        return vec!["Provide data to sign (prefix hex: or b64: for binary).".into()];
    }
    let Ok(data) = blob(data) else { return vec!["data is not valid hex or base64".into()] };
    let key = match load_private(key_s) {
        Ok(k) => k,
        Err(e) => return vec![e],
    };
    let algo = parts.get(3).map(|x| x.trim().to_ascii_lowercase()).unwrap_or_else(|| "sha256".into());
    let sig = match algo.as_str() {
        "sha256" => SigningKey::<Sha256>::new(key).sign(&data).to_vec(),
        "sha512" => SigningKey::<sha2::Sha512>::new(key).sign(&data).to_vec(),
        _ => return vec![format!("Unknown hash {algo}; use sha256 or sha512.")],
    };
    vec![
        format!("RSA PKCS#1 v1.5 / {}  {} bytes", algo.to_ascii_uppercase(), sig.len()),
        format!("Signature  {}", hex(&sig)),
        "Verify with: rsa-verify | b64:<public> | data | <signature_hex> | sha256".into(),
    ]
}

fn rsa_verify(parts: &[&str]) -> Vec<String> {
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::signature::Verifier;
    let (Some(key_s), Some(data_s), Some(sig_s)) = (parts.get(1), parts.get(2), parts.get(3)) else {
        return vec!["Usage: rsa-verify | b64:<SPKI or PKCS#1 public key> | data | signature_hex | sha256|sha512".into()];
    };
    let Ok(data) = blob(data_s) else { return vec!["data is not valid hex or base64".into()] };
    let Ok(sig) = unhex(sig_s.trim()) else { return vec!["signature is not hex".into()] };
    let key = match load_public(key_s) {
        Ok(k) => k,
        Err(e) => return vec![e],
    };
    let algo = parts.get(4).map(|x| x.trim().to_ascii_lowercase()).unwrap_or_else(|| "sha256".into());
    let Ok(sig) = Signature::try_from(sig.as_slice()) else { return vec!["signature length does not match the key".into()] };
    let ok = match algo.as_str() {
        "sha256" => VerifyingKey::<Sha256>::new(key).verify(&data, &sig).is_ok(),
        "sha512" => VerifyingKey::<sha2::Sha512>::new(key).verify(&data, &sig).is_ok(),
        _ => return vec![format!("Unknown hash {algo}; use sha256 or sha512.")],
    };
    if ok { vec!["Signature valid".into()] } else { vec!["Signature INVALID".into()] }
}

fn input_bytes(s: &str) -> Result<Vec<u8>, ()> {
    match s.strip_prefix("hex:") {
        Some(h) => unhex(h),
        None => Ok(s.as_bytes().to_vec()),
    }
}

fn pbkdf2_kdf(parts: &[&str]) -> Vec<String> {
    let password = parts.get(1).copied().unwrap_or("");
    let salt = parts.get(2).copied().unwrap_or("");
    if password.is_empty() || salt.is_empty() {
        return vec!["Usage: pbkdf2 | password | salt | iterations (default 600000) | length (default 32) | sha256|sha1|sha512".into(), "Prefix a value with hex: to use raw bytes.".into()];
    }
    let (Ok(password), Ok(salt)) = (input_bytes(password), input_bytes(salt)) else {
        return vec!["password or salt has invalid hex after the hex: prefix".into()];
    };
    let iterations = parts.get(3).and_then(|x| x.trim().parse::<u32>().ok()).unwrap_or(600_000).max(1);
    let length = parts.get(4).and_then(|x| x.trim().parse::<usize>().ok()).unwrap_or(32).clamp(1, 1024);
    let algo = parts.get(5).map(|x| x.trim().to_ascii_lowercase()).unwrap_or_else(|| "sha256".into());
    let mut out = vec![0u8; length];
    let ok = match algo.as_str() {
        "sha1" => pbkdf2::pbkdf2_hmac::<sha1::Sha1>(&password, &salt, iterations, &mut out),
        "sha256" => pbkdf2::pbkdf2_hmac::<Sha256>(&password, &salt, iterations, &mut out),
        "sha512" => pbkdf2::pbkdf2_hmac::<sha2::Sha512>(&password, &salt, iterations, &mut out),
        _ => return vec![format!("Unknown PBKDF2 hash {algo}; use sha1, sha256 or sha512.")],
    };
    let _ = ok;
    vec![
        format!("PBKDF2-HMAC-{}  iterations {iterations}, salt {} bytes, output {length} bytes", algo.to_ascii_uppercase(), salt.len()),
        format!("Derived key     {}", hex(&out)),
    ]
}

fn scrypt_kdf(parts: &[&str]) -> Vec<String> {
    let password = parts.get(1).copied().unwrap_or("");
    let salt = parts.get(2).copied().unwrap_or("");
    if password.is_empty() || salt.is_empty() {
        return vec!["Usage: scrypt | password | salt | log_n (default 15) | r (default 8) | p (default 1) | length (default 32)".into(), "Prefix a value with hex: to use raw bytes.".into()];
    }
    let (Ok(password), Ok(salt)) = (input_bytes(password), input_bytes(salt)) else {
        return vec!["password or salt has invalid hex after the hex: prefix".into()];
    };
    let log_n = parts.get(3).and_then(|x| x.trim().parse::<u8>().ok()).unwrap_or(15).clamp(1, 22);
    let r = parts.get(4).and_then(|x| x.trim().parse::<u32>().ok()).unwrap_or(8).clamp(1, 64);
    let p = parts.get(5).and_then(|x| x.trim().parse::<u32>().ok()).unwrap_or(1).clamp(1, 16);
    let length = parts.get(6).and_then(|x| x.trim().parse::<usize>().ok()).unwrap_or(32).clamp(1, 1024);
    let params = match scrypt::Params::new(log_n, r, p, length) {
        Ok(p) => p,
        Err(e) => return vec![format!("scrypt parameters rejected: {e}")],
    };
    let mut out = vec![0u8; length];
    if let Err(e) = scrypt::scrypt(&password, &salt, &params, &mut out) {
        return vec![format!("scrypt failed: {e}")];
    }
    vec![
        format!("scrypt  N=2^{log_n}, r={r}, p={p}, salt {} bytes, output {length} bytes", salt.len()),
        format!("Derived key     {}", hex(&out)),
    ]
}

fn argon2_kdf(parts: &[&str]) -> Vec<String> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let password = parts.get(1).copied().unwrap_or("");
    let salt = parts.get(2).copied().unwrap_or("");
    if password.is_empty() || salt.is_empty() {
        return vec!["Usage: argon2 | password | salt | memory_KiB (default 65536) | iterations (default 3) | parallelism (default 4) | length (default 32)".into(), "Prefix a value with hex: to use raw bytes. Variant is Argon2id.".into()];
    }
    let (Ok(password), Ok(salt)) = (input_bytes(password), input_bytes(salt)) else {
        return vec!["password or salt has invalid hex after the hex: prefix".into()];
    };
    if salt.len() < 8 {
        return vec![format!("Argon2 needs a salt of at least 8 bytes (got {})", salt.len())];
    }
    let memory = parts.get(3).and_then(|x| x.trim().parse::<u32>().ok()).unwrap_or(65_536).clamp(8, 1 << 20);
    let iterations = parts.get(4).and_then(|x| x.trim().parse::<u32>().ok()).unwrap_or(3).clamp(1, 64);
    let parallelism = parts.get(5).and_then(|x| x.trim().parse::<u32>().ok()).unwrap_or(4).clamp(1, 64);
    let length = parts.get(6).and_then(|x| x.trim().parse::<usize>().ok()).unwrap_or(32).clamp(4, 1024);
    let params = match Params::new(memory, iterations, parallelism, Some(length)) {
        Ok(p) => p,
        Err(e) => return vec![format!("Argon2 parameters rejected: {e}")],
    };
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = vec![0u8; length];
    if let Err(e) = argon.hash_password_into(&password, &salt, &mut out) {
        return vec![format!("Argon2 failed: {e}")];
    }
    vec![
        format!("Argon2id v19  m={memory} KiB, t={iterations}, p={parallelism}, salt {} bytes, output {length} bytes", salt.len()),
        format!("Derived key   {}", hex(&out)),
    ]
}

fn unhex(s: &str) -> Result<Vec<u8>, ()> {
    let s: String = s.chars().filter(|c| !c.is_whitespace() && *c != '_' && *c != ':').collect();
    if s.len() % 2 != 0 {
        return Err(());
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| ())).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_roundtrip() {
        let key = hex(&[1u8; 32]);
        let nonce = hex(&[2u8; 12]);
        let pt = hex(b"hello");
        let enc = run(&format!("aesgcm | {key} | {nonce} | {pt}"));
        let ct = enc[0].split_whitespace().last().unwrap();
        let dec = run(&format!("aesgcm-decrypt | {key} | {nonce} | {ct}"));
        assert!(dec.iter().any(|l| l.contains("hello")));
    }

    #[test]
    fn chacha_roundtrip() {
        let key = hex(&[7u8; 32]);
        let nonce = hex(&[9u8; 12]);
        let pt = hex(b"native rust");
        let enc = run(&format!("chacha | {key} | {nonce} | {pt}"));
        let ct = enc[0].split_whitespace().last().unwrap();
        let dec = run(&format!("chacha-decrypt | {key} | {nonce} | {ct}"));
        assert!(dec.iter().any(|l| l.contains("native rust")));
    }

    #[test]
    fn hmac_known_vector() {
        let key = hex(&[0x0bu8; 20]);
        let data = hex(b"Hi There");
        let out = run(&format!("hmac | {key} | {data}"));
        assert!(out[0].contains("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
    }

    #[test]
    fn pbkdf2_known_vectors() {
        let out = run("pbkdf2 | password | salt | 1 | 32 | sha256");
        assert!(out[1].contains("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"));
        let out = run("pbkdf2 | password | salt | 1 | 20 | sha1");
        assert!(out[1].contains("0c60c80f961f0e71f3a9b524af6012062fe037a6"));
    }

    #[test]
    fn scrypt_known_vector() {
        let out = run("scrypt | hex: | hex: | 4 | 1 | 1 | 64");
        assert!(out[1].contains(
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        ));
    }

    #[test]
    fn argon2_deterministic() {
        let a = run("argon2 | password | somesalt | 1024 | 2 | 1 | 32");
        let b = run("argon2 | password | somesalt | 1024 | 2 | 1 | 32");
        assert_eq!(a[1], b[1]);
        assert_eq!(a[1].split_whitespace().last().unwrap().len(), 64);
        let c = run("argon2 | other | somesalt | 1024 | 2 | 1 | 32");
        assert_ne!(a[1], c[1]);
        assert!(run("argon2 | password | short | 1024 | 2 | 1 | 32")[0].contains("at least 8 bytes"));
    }

    #[test]
    fn csr_is_well_formed() {
        let key = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 1024).expect("key");
        let (der, cri, sig) = build_csr(&key, "CN=Test, O=Reverse Toolkit, C=US").expect("csr");
        assert!(der.starts_with(&[0x30]));
        use rsa::pkcs1v15::{Signature, VerifyingKey};
        use rsa::signature::Verifier;
        let vk = VerifyingKey::<Sha256>::new(key.to_public_key());
        let sig = Signature::try_from(sig.as_slice()).unwrap();
        assert!(vk.verify(&cri, &sig).is_ok());
        assert!(parse_subject("XX=bad").is_err());
    }

    #[test]
    #[ignore]
    fn csr_openssl_interop() {
        let key = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 1024).expect("key");
        let (der, _, _) = build_csr(&key, "CN=Interop, O=Reverse Toolkit, C=US").expect("csr");
        let path = "/tmp/opencode/csr.der";
        std::fs::write(path, der).unwrap();
        println!("wrote {path}");
    }

    #[test]
    fn rsa_sign_verify() {
        let key = run("rsa-keygen | 1024");
        let priv_line = key.iter().find(|l| l.starts_with("Private PKCS#8:")).unwrap();
        let pub_line = key.iter().find(|l| l.starts_with("Public SPKI:")).unwrap();
        let priv_b64 = priv_line.split_whitespace().find(|w| w.starts_with("b64:")).unwrap().to_string();
        let pub_b64 = pub_line.split_whitespace().find(|w| w.starts_with("b64:")).unwrap().to_string();
        let sig = run(&format!("rsa-sign | {priv_b64} | hello | sha256"));
        let sig_hex = sig[1].split_whitespace().last().unwrap().to_string();
        let ok = run(&format!("rsa-verify | {pub_b64} | hello | {sig_hex} | sha256"));
        assert_eq!(ok[0], "Signature valid");
        let bad = run(&format!("rsa-verify | {pub_b64} | hellp | {sig_hex} | sha256"));
        assert_eq!(bad[0], "Signature INVALID");
    }

    #[test]
    fn ed25519_sign_verify() {
        let seed = hex(&[3u8; 32]);
        let msg = hex(b"message");
        let sign = run(&format!("ed25519 | sign | {seed} | {msg}"));
        let pubkey = sign[0].split_whitespace().last().unwrap();
        let sig = sign[1].split_whitespace().last().unwrap();
        let verify = run(&format!("ed25519 | verify | {pubkey} | {msg} | {sig}"));
        assert_eq!(verify[0], "Signature valid");
    }

    #[test]
    fn x25519_shared_secret() {
        let a = [0x11u8; 32];
        let b = [0x22u8; 32];
        let pa = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(a));
        let pb = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(b));
        let sa = x25519_dalek::StaticSecret::from(a).diffie_hellman(&pb);
        let sb = x25519_dalek::StaticSecret::from(b).diffie_hellman(&pa);
        assert_eq!(sa.as_bytes(), sb.as_bytes());
    }
}
