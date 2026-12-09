//! Native RSA attack toolkit - the small-modulus core of RsaCtfTool / SageMath:
//! trial division, Fermat (close primes) and Wiener (small private exponent)
//! factorization, then key recovery and decryption.
//!
//! shortcut: 128-bit arithmetic, so moduli up to ~2^126. For real-world 2048-bit
//! keys this needs num-bigint; it is built for CTF and teaching-sized n.

const TRIAL_BOUND: u128 = 5_000_000;
const FERMAT_ITERS: u128 = 2_000_000;

/// Parse a decimal or `0x`-prefixed hex integer into u128.
pub fn parse_int(s: &str) -> Option<u128> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u128::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u128>().ok()
    }
}

/// Integer square root.
fn isqrt(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = (x + 1) / 2;
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

fn is_square(n: u128) -> Option<u128> {
    let r = isqrt(n);
    (r * r == n).then_some(r)
}

/// Trial division up to a bound; returns the smallest prime factor found.
pub fn trial(n: u128, bound: u128) -> Option<(u128, u128)> {
    if n % 2 == 0 {
        return Some((2, n / 2));
    }
    let mut p = 3;
    while p <= bound && p.saturating_mul(p) <= n {
        if n % p == 0 {
            return Some((p, n / p));
        }
        p += 2;
    }
    None
}

/// Fermat factorization: works when p and q are close. n < 2^126 so a*a fits u128.
pub fn fermat(n: u128, iters: u128) -> Option<(u128, u128)> {
    if n % 2 == 0 {
        return Some((2, n / 2));
    }
    let mut a = isqrt(n);
    if a * a < n {
        a += 1;
    }
    for _ in 0..iters {
        let b2 = a.checked_mul(a)?.checked_sub(n)?;
        if let Some(b) = is_square(b2) {
            let (p, q) = (a - b, a + b);
            if p > 1 && p < n {
                return Some((p, q));
            }
        }
        a = a.checked_add(1)?;
    }
    None
}

/// Wiener's attack: recovers a small private exponent d from (e, n) via the
/// continued-fraction convergents of e/n, then factors n.
pub fn wiener(e: u128, n: u128) -> Option<(u128, u128)> {
    // Continued-fraction expansion of e/n.
    let (mut num, mut den) = (e, n);
    let mut cf = Vec::new();
    while den != 0 && cf.len() < 256 {
        cf.push(num / den);
        let r = num % den;
        num = den;
        den = r;
    }
    // Walk convergents h/k; k is the candidate d.
    let (mut h0, mut h1) = (0i128, 1i128);
    let (mut k0, mut k1) = (1i128, 0i128);
    for &a in &cf {
        let a = a as i128;
        let h = a.checked_mul(h1)?.checked_add(h0)?;
        let k = a.checked_mul(k1)?.checked_add(k0)?;
        h0 = h1;
        h1 = h;
        k0 = k1;
        k1 = k;
        let (kk, hh) = (k, h);
        if kk <= 0 || hh <= 0 {
            continue;
        }
        let (dcand, kcand) = (kk as u128, hh as u128);
        // phi = (e*d - 1) / k
        let Some(ed) = e.checked_mul(dcand) else { continue };
        if kcand == 0 || (ed - 1) % kcand != 0 {
            continue;
        }
        let phi = (ed - 1) / kcand;
        // p + q = n - phi + 1; (p-q)^2 = (p+q)^2 - 4n
        let Some(s) = (n + 1).checked_sub(phi) else { continue };
        let Some(s2) = s.checked_mul(s) else { continue };
        let Some(disc) = s2.checked_sub(n.checked_mul(4)?) else { continue };
        if let Some(root) = is_square(disc) {
            if (s + root) % 2 == 0 {
                let p = (s + root) / 2;
                let q = (s - root) / 2;
                if p > 1 && q > 1 && p.checked_mul(q) == Some(n) {
                    return Some((p, q));
                }
            }
        }
    }
    None
}

fn egcd(a: i128, b: i128) -> (i128, i128, i128) {
    if b == 0 {
        (a, 1, 0)
    } else {
        let (g, x, y) = egcd(b, a % b);
        (g, y, x - (a / b) * y)
    }
}

/// Modular inverse of a mod m.
pub fn modinv(a: u128, m: u128) -> Option<u128> {
    let (g, x, _) = egcd(a as i128, m as i128);
    (g == 1).then(|| x.rem_euclid(m as i128) as u128)
}

fn mulmod(a: u128, b: u128, m: u128) -> u128 {
    let (mut a, mut b, mut r) = (a % m, b % m, 0u128);
    while b > 0 {
        if b & 1 == 1 {
            // r + a without overflow for m <= 2^127
            r = if r >= m - a { r - (m - a) } else { r + a };
        }
        a = if a >= m - a { a - (m - a) } else { a + a };
        b >>= 1;
    }
    r
}

/// c^d mod m by square-and-multiply.
pub fn powmod(base: u128, mut exp: u128, m: u128) -> u128 {
    if m == 1 {
        return 0;
    }
    let mut result = 1u128;
    let mut b = base % m;
    while exp > 0 {
        if exp & 1 == 1 {
            result = mulmod(result, b, m);
        }
        b = mulmod(b, b, m);
        exp >>= 1;
    }
    result
}

pub struct Solved {
    pub method: String,
    pub p: u128,
    pub q: u128,
    pub phi: u128,
    pub d: u128,
    pub plaintext: Option<(u128, String)>, // (m, ascii) when ciphertext was given
}

/// Attempt to break an RSA modulus with every built-in method, then recover the
/// private key and (optionally) decrypt a ciphertext.
pub fn attack(n: u128, e: u128, c: Option<u128>) -> Result<Solved, String> {
    if n < 6 {
        return Err("modulus is too small to be an RSA key".into());
    }
    if n >= 1u128 << 126 {
        return Err("modulus exceeds the 128-bit solver limit (~2^126)".into());
    }
    let (method, (p, q)) = trial(n, TRIAL_BOUND)
        .map(|f| ("trial division (small factor)", f))
        .or_else(|| wiener(e, n).map(|f| ("Wiener (small private exponent)", f)))
        .or_else(|| fermat(n, FERMAT_ITERS).map(|f| ("Fermat (close primes)", f)))
        .ok_or("no built-in attack factored this modulus")?;
    let phi = (p - 1) * (q - 1);
    let d = modinv(e, phi).ok_or("e is not invertible mod phi(n); check e")?;
    let plaintext = c.map(|c| {
        let m = powmod(c, d, n);
        (m, int_to_ascii(m))
    });
    Ok(Solved { method: method.into(), p, q, phi, d, plaintext })
}

/// Big-endian bytes of an integer, rendered as printable ASCII (common for CTF flags).
fn int_to_ascii(mut m: u128) -> String {
    let mut bytes = Vec::new();
    while m > 0 {
        bytes.push((m & 0xff) as u8);
        m >>= 8;
    }
    bytes.reverse();
    bytes.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_decimal_and_hex() {
        assert_eq!(parse_int("255"), Some(255));
        assert_eq!(parse_int("0xff"), Some(255));
        assert_eq!(parse_int("nope"), None);
    }

    #[test]
    fn trial_factors_small_rsa() {
        // n = 61 * 53
        let r = attack(3233, 17, Some(2790)).unwrap();
        assert!((r.p, r.q) == (53, 61) || (r.p, r.q) == (61, 53));
        assert_eq!(r.d, 2753); // 17 * 2753 == 1 (mod 3120)
        // c = 2790 = 65^17 mod 3233, so m = 65 = 'A'
        assert_eq!(r.plaintext.unwrap().0, 65);
    }

    #[test]
    fn fermat_breaks_close_primes() {
        // Two primes a few apart: 1_000_003 * 1_000_033
        let n = 1_000_003u128 * 1_000_033;
        let (p, q) = fermat(n, 10_000).expect("fermat");
        assert_eq!(p * q, n);
        assert!(p > 1 && q > 1);
    }

    #[test]
    fn wiener_recovers_small_d() {
        // Build a key with tiny d so Wiener applies. p,q primes, d coprime to phi.
        let (p, q) = (1_000_003u128, 1_000_033u128);
        let phi = (p - 1) * (q - 1);
        let d = 7u128; // tiny private exponent, coprime to phi
        let e = modinv(d, phi).unwrap();
        let n = p * q;
        let (fp, fq) = wiener(e, n).expect("wiener");
        assert_eq!(fp * fq, n);
    }

    #[test]
    fn powmod_roundtrip() {
        // encrypt then decrypt
        let (p, q) = (61u128, 53u128);
        let n = p * q;
        let phi = (p - 1) * (q - 1);
        let e = 17;
        let d = modinv(e, phi).unwrap();
        let m = 42u128;
        let c = powmod(m, e, n);
        assert_eq!(powmod(c, d, n), m);
    }
}
