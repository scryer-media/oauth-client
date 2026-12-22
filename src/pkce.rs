//! Proof Key for Code Exchange (RFC 7636), S256 only, and the random values a
//! sign-in is made of.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::error::Error;
use crate::secret::{Secret, constant_time_eq};

/// 32 bytes give the 43-character minimum length with 256 bits of entropy
/// (RFC 7636 section 7.1).
const VERIFIER_RANDOM_BYTES: usize = 32;
const VERIFIER_MIN_LEN: usize = 43;
const VERIFIER_MAX_LEN: usize = 128;
/// base64url(SHA-256) without padding is always this long.
const S256_CHALLENGE_LEN: usize = 43;

/// The `code_challenge_method` value for S256.
pub const S256: &str = "S256";

/// The operating system could not supply random bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RandomUnavailable;

/// Where the unguessable values come from.
pub trait RandomSource: Send + Sync {
    fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomUnavailable>;
}

/// The operating system's generator.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRandom;

impl RandomSource for OsRandom {
    fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomUnavailable> {
        getrandom::fill(buffer).map_err(|_| RandomUnavailable)
    }
}

/// Draws a new code verifier: 43 base64url characters.
pub fn generate_verifier(random: &dyn RandomSource) -> Result<Secret, Error> {
    random_urlsafe(random, VERIFIER_RANDOM_BYTES).map(Secret::new)
}

/// The S256 challenge of `verifier`: base64url(SHA-256(verifier)).
pub fn s256_challenge(verifier: &str) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest.as_ref())
}

/// Accepts a verifier of 43 to 128 unreserved characters
/// (`A-Z a-z 0-9 - . _ ~`), as RFC 7636 section 4.1 defines it.
pub fn validate_verifier(verifier: &str) -> Result<(), Error> {
    if !(VERIFIER_MIN_LEN..=VERIFIER_MAX_LEN).contains(&verifier.len())
        || !verifier.bytes().all(is_unreserved_byte)
    {
        return Err(Error::PkceVerifierInvalid);
    }
    Ok(())
}

/// Accepts an S256 challenge: exactly 43 base64url characters.
pub fn validate_s256_challenge(challenge: &str) -> Result<(), Error> {
    if challenge.len() != S256_CHALLENGE_LEN || !challenge.bytes().all(is_base64url_byte) {
        return Err(Error::PkceChallengeInvalid);
    }
    Ok(())
}

/// Whether `verifier` produces `challenge` under S256, compared in constant
/// time.
pub fn verify_s256(verifier: &str, challenge: &str) -> bool {
    constant_time_eq(s256_challenge(verifier).as_bytes(), challenge.as_bytes())
}

fn is_base64url_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

fn is_unreserved_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// `bytes` random bytes, base64url without padding. No bytes, no value.
pub fn random_urlsafe(random: &dyn RandomSource, bytes: usize) -> Result<String, Error> {
    let mut buffer = vec![0_u8; bytes];
    random
        .fill(&mut buffer)
        .map_err(|RandomUnavailable| Error::RandomUnavailable)?;
    Ok(URL_SAFE_NO_PAD.encode(buffer))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoRandom;

    impl RandomSource for NoRandom {
        fn fill(&self, _: &mut [u8]) -> Result<(), RandomUnavailable> {
            Err(RandomUnavailable)
        }
    }

    #[test]
    fn rfc7636_appendix_b_example() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(s256_challenge(verifier), challenge);
        assert!(verify_s256(verifier, challenge));
        assert!(!verify_s256(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl",
            challenge
        ));
        validate_verifier(verifier).unwrap();
        validate_s256_challenge(challenge).unwrap();
    }

    #[test]
    fn verifier_bounds_and_alphabet() {
        for bad in ["a".repeat(42), "a".repeat(129)] {
            assert_eq!(validate_verifier(&bad), Err(Error::PkceVerifierInvalid));
        }
        validate_verifier(&"a".repeat(43)).unwrap();
        validate_verifier(&"a".repeat(128)).unwrap();
        validate_verifier(&format!("{}-._~", "A".repeat(40))).unwrap();
        for bad in ['+', '/', '=', ' ', 'é'] {
            assert_eq!(
                validate_verifier(&format!("{}{bad}", "a".repeat(43))),
                Err(Error::PkceVerifierInvalid)
            );
        }
    }

    #[test]
    fn challenge_length_and_alphabet() {
        validate_s256_challenge(&"a".repeat(43)).unwrap();
        validate_s256_challenge(&format!("{}-_", "a".repeat(41))).unwrap();
        for bad in [
            "a".repeat(42),
            "a".repeat(44),
            format!("{}.", "a".repeat(42)),
            format!("{}=", "a".repeat(42)),
        ] {
            assert_eq!(
                validate_s256_challenge(&bad),
                Err(Error::PkceChallengeInvalid)
            );
        }
    }

    /// Fills with a different byte on every draw.
    #[derive(Default)]
    struct Counting(std::sync::atomic::AtomicU8);

    impl RandomSource for Counting {
        fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomUnavailable> {
            buffer.fill(self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
            Ok(())
        }
    }

    #[test]
    fn generated_verifiers_are_valid_and_distinct() {
        let random = Counting::default();
        let a = generate_verifier(&random).unwrap();
        let b = generate_verifier(&random).unwrap();
        assert_eq!(a.expose().len(), 43);
        validate_verifier(a.expose()).unwrap();
        assert_ne!(a.expose(), b.expose());
    }

    #[test]
    fn no_random_bytes_means_no_verifier() {
        assert_eq!(
            generate_verifier(&NoRandom).unwrap_err(),
            Error::RandomUnavailable
        );
    }
}
