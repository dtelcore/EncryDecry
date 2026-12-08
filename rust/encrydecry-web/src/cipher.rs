use std::fmt::Write as _;
use std::str::FromStr;

use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{One, Signed, Zero};

const MR_BOUNDS: &[(u128, &[u64])] = &[
    (2_047, &[2]),
    (1_373_653, &[2, 3]),
    (25_326_001, &[2, 3, 5]),
    (3_215_031_751, &[2, 3, 5, 7]),
    (3_825_123_056_546_413_051, &[2, 3, 5, 7, 11, 13, 17, 19, 23]),
    (318_665_857_834_031_151_167_461, &[2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]),
    (
        3_317_044_064_679_887_385_961_981,
        &[2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41],
    ),
];
const LARGE_BASES: &[u64] = &[
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
];

#[derive(Debug)]
pub struct CipherError(pub String);

impl std::fmt::Display for CipherError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug)]
pub struct KeyStatus {
    pub n: Option<BigInt>,
    pub phi: Option<BigInt>,
    pub d: Option<BigInt>,
    pub p_prime: bool,
    pub q_prime: bool,
    pub distinct: bool,
    pub e_in_range: bool,
    pub coprime: bool,
    pub inverse_exists: bool,
    pub issues: Vec<String>,
}

impl KeyStatus {
    pub fn ok(&self) -> bool {
        self.issues.is_empty() && self.d.is_some() && self.n.is_some()
    }

    pub fn status_line(&self) -> String {
        let flags = [
            if self.p_prime { "p prime" } else { "p not prime" },
            if self.q_prime { "q prime" } else { "q not prime" },
            if self.distinct { "distinct" } else { "p = q" },
            if self.e_in_range { "e in range" } else { "e out of range" },
            if self.coprime { "coprime" } else { "not coprime" },
            if self.inverse_exists { "inverse exists" } else { "no inverse" },
        ];
        let mut line = flags.join(" · ");
        if !self.issues.is_empty() {
            let _ = write!(line, " — {}", self.issues.join("; "));
        }
        line
    }
}

pub fn is_prime(n: &BigInt) -> bool {
    let three = BigInt::from(3);
    if n <= &three {
        return n == &BigInt::from(2) || n == &three;
    }
    if n.is_even() || (n % 3u32).is_zero() {
        return false;
    }
    let mut i = BigInt::from(5);
    let trial_limit = BigInt::from(257);
    while &i * &i <= *n && i <= trial_limit {
        if (n % &i).is_zero() || (n % (&i + BigInt::from(2))).is_zero() {
            return false;
        }
        i += 6;
    }
    if n < &BigInt::from(257 * 257) {
        return true;
    }

    let mut bases = LARGE_BASES;
    for (limit, bound_bases) in MR_BOUNDS {
        if n < &BigInt::from(*limit) {
            bases = bound_bases;
            break;
        }
    }

    let mut d: BigInt = n - 1;
    let mut s = 0u32;
    while d.is_even() {
        d /= 2;
        s += 1;
    }
    let n_minus = n - 1;
    for base in bases {
        let a = BigInt::from(*base);
        if (&a % n).is_zero() {
            continue;
        }
        let mut x = a.modpow(&d, n);
        if x.is_one() || x == n_minus {
            continue;
        }
        let mut witnessed = false;
        for _ in 1..s {
            x = x.modpow(&BigInt::from(2), n);
            if x == n_minus {
                witnessed = true;
                break;
            }
        }
        if !witnessed {
            return false;
        }
    }
    true
}

pub fn derive_keys(p: &BigInt, q: &BigInt, e: &BigInt) -> KeyStatus {
    let p_prime = is_prime(p);
    let q_prime = is_prime(q);
    let distinct = p != q;
    let mut issues = Vec::new();
    if !p_prime {
        issues.push("p must be a prime greater than 1".to_string());
    }
    if !q_prime {
        issues.push("q must be a prime greater than 1".to_string());
    }
    if !distinct {
        issues.push("p and q must be distinct".to_string());
    }
    let mut n = None;
    let mut phi = None;
    let mut d = None;
    let mut e_in_range = false;
    let mut coprime = false;
    let mut inverse_exists = false;
    if p > &BigInt::one() && q > &BigInt::one() {
        let modulus = p * q;
        let totient = (p - 1) * (q - 1);
        if totient > BigInt::one() && e > &BigInt::one() && e < &totient {
            e_in_range = true;
            coprime = e.gcd(&totient).is_one();
            if coprime {
                d = e.modinv(&totient);
                inverse_exists = d.is_some();
            } else {
                issues.push("e is not coprime with φ(n)".to_string());
            }
        } else {
            issues.push("e must satisfy 1 < e < φ(n)".to_string());
        }
        n = Some(modulus);
        phi = Some(totient);
    }
    KeyStatus { n, phi, d, p_prime, q_prime, distinct, e_in_range, coprime, inverse_exists, issues }
}

pub fn encrypt(m: &BigInt, e: &BigInt, n: &BigInt) -> Result<BigInt, CipherError> {
    require_residue(m, n, "message")?;
    Ok(m.modpow(e, n))
}

pub fn decrypt(c: &BigInt, d: &BigInt, n: &BigInt) -> Result<BigInt, CipherError> {
    require_residue(c, n, "ciphertext")?;
    Ok(c.modpow(d, n))
}

pub fn decode_text(m: &BigInt) -> Result<String, CipherError> {
    if m.is_negative() {
        return Err(CipherError("message must be non-negative".to_string()));
    }
    if m.is_zero() {
        return Ok(String::new());
    }
    let bytes = m.to_bytes_be().1;
    String::from_utf8(bytes).map_err(|_| CipherError("decoded bytes are not valid UTF-8".to_string()))
}

fn require_residue(value: &BigInt, n: &BigInt, label: &str) -> Result<(), CipherError> {
    if n <= &BigInt::one() {
        return Err(CipherError("n must be greater than 1".to_string()));
    }
    if value.is_negative() || value >= n {
        return Err(CipherError(format!("{label} must satisfy 0 ≤ {label} < n")));
    }
    Ok(())
}

pub fn parse_int(text: &str, name: &str) -> Result<BigInt, String> {
    let stripped = text.trim();
    if stripped.is_empty() {
        return Err(format!("{name} is required"));
    }
    BigInt::from_str(stripped).map_err(|_| format!("{name} must be an integer"))
}

pub fn show(value: &Option<BigInt>) -> String {
    value.as_ref().map(|item| item.to_string()).unwrap_or_else(|| "—".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiny_example_encrypts_five_to_twenty_six() {
        let p = BigInt::from(3);
        let q = BigInt::from(11);
        let e = BigInt::from(3);
        let keys = derive_keys(&p, &q, &e);
        assert!(keys.ok());
        assert_eq!(keys.n.unwrap(), BigInt::from(33));
        assert_eq!(keys.d.unwrap(), BigInt::from(7));
        let cipher = encrypt(&BigInt::from(5), &e, &BigInt::from(33)).unwrap();
        assert_eq!(cipher, BigInt::from(26));
        let opened = decrypt(&cipher, &BigInt::from(7), &BigInt::from(33)).unwrap();
        assert_eq!(opened, BigInt::from(5));
    }
}
