//! Native RustCrypto primitive lab: AES-256-GCM, ChaCha20-Poly1305, HMAC-SHA256, X25519 and
//! Ed25519 with key/verify helpers. The OpenSSL / libsodium job, no C toolchain or system crypto.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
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
        _ => vec![format!("Unknown mode {mode}. Use aesgcm, aesgcm-decrypt, chacha, chacha-decrypt, hmac, x25519, ed25519 or random.")],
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
