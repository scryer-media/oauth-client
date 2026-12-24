//! Time-based one-time codes (RFC 6238) and recovery codes.
//!
//! The caller supplies the time and the allowed drift, stores the secret and
//! the profile it was enrolled with, and keeps each accepted step so that a
//! code is used once.

mod base32;
mod recovery;

use std::fmt;

use aws_lc_rs::hmac;

use crate::pkce::{RandomSource, RandomUnavailable};
use crate::secret::{Secret, constant_time_eq};

pub use recovery::RecoveryCode;

/// Why a one-time code operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OtpError {
    #[error("unsupported one-time code algorithm")]
    UnsupportedAlgorithm,
    #[error("unsupported one-time code digit count {0}")]
    UnsupportedDigits(i32),
    #[error("unsupported one-time code period {0}")]
    UnsupportedPeriod(i32),
    #[error("the one-time code secret is not base32")]
    SecretInvalid,
    #[error("the one-time code is malformed")]
    CodeInvalid,
    #[error("the recovery code is malformed")]
    RecoveryCodeInvalid,
    #[error("secure random bytes are unavailable")]
    RandomUnavailable,
}

/// The HMAC a profile uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl Algorithm {
    /// The algorithm a stored name stands for, in either case and with or
    /// without a hyphen.
    pub fn from_stored_name(name: &str) -> Result<Self, OtpError> {
        match name.to_ascii_uppercase().replace('-', "").as_str() {
            "SHA1" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA512" => Ok(Self::Sha512),
            _ => Err(OtpError::UnsupportedAlgorithm),
        }
    }

    /// The name this algorithm is stored as, and written as in an
    /// authenticator address.
    pub fn stored_name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }

    fn hmac(self) -> hmac::Algorithm {
        match self {
            Self::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => hmac::HMAC_SHA256,
            Self::Sha512 => hmac::HMAC_SHA512,
        }
    }
}

/// A shared secret. `Debug` shows a placeholder.
#[derive(Clone)]
pub struct OtpSecret(Vec<u8>);

impl OtpSecret {
    /// Draws a new secret of `byte_count` bytes.
    pub fn generate(random: &dyn RandomSource, byte_count: usize) -> Result<Self, OtpError> {
        random_bytes(random, byte_count).map(Self)
    }

    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// Reads base32 in either case, with or without padding.
    pub fn from_base32(value: &str) -> Result<Self, OtpError> {
        base32::decode(value)
            .map(Self)
            .ok_or(OtpError::SecretInvalid)
    }

    /// The secret in unpadded base32, to store or to show once.
    pub fn to_base32(&self) -> Secret {
        Secret::new(base32::encode(&self.0))
    }
}

impl fmt::Debug for OtpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpSecret(<redacted>)")
    }
}

/// How codes are made from a secret: 6 or 8 digits, and a period of at least
/// one second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    algorithm: Algorithm,
    digits: i32,
    period_seconds: i32,
}

impl Profile {
    /// What an authenticator assumes when an address names no parameters:
    /// SHA-1, 6 digits, 30 seconds.
    pub const DEFAULT: Self = Self {
        algorithm: Algorithm::Sha1,
        digits: 6,
        period_seconds: 30,
    };

    pub fn new(algorithm: Algorithm, digits: i32, period_seconds: i32) -> Result<Self, OtpError> {
        if !matches!(digits, 6 | 8) {
            return Err(OtpError::UnsupportedDigits(digits));
        }
        if period_seconds <= 0 {
            return Err(OtpError::UnsupportedPeriod(period_seconds));
        }
        Ok(Self {
            algorithm,
            digits,
            period_seconds,
        })
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    pub fn digits(&self) -> i32 {
        self.digits
    }

    pub fn period_seconds(&self) -> i32 {
        self.period_seconds
    }

    /// The code of one time step (RFC 4226 section 5.3).
    pub fn code(&self, secret: &OtpSecret, step: u64) -> String {
        let key = hmac::Key::new(self.algorithm.hmac(), &secret.0);
        let tag = hmac::sign(&key, &step.to_be_bytes());
        let digest = tag.as_ref();
        let offset = usize::from(digest[digest.len() - 1] & 0x0f);
        let value = (u32::from(digest[offset] & 0x7f) << 24)
            | (u32::from(digest[offset + 1]) << 16)
            | (u32::from(digest[offset + 2]) << 8)
            | u32::from(digest[offset + 3]);
        let modulus = 10_u32.pow(self.digits as u32);
        format!("{:0width$}", value % modulus, width = self.digits as usize)
    }

    /// The step `code` belongs to, from `drift_steps` before the step of
    /// `unix_seconds` to `drift_steps` after it, earliest first. `code` is
    /// compared as given, so pass it through `normalize_code` first.
    pub fn matching_step(
        &self,
        secret: &OtpSecret,
        code: &str,
        unix_seconds: i64,
        drift_steps: u32,
    ) -> Option<u64> {
        let current = unix_seconds / i64::from(self.period_seconds);
        let drift = i64::from(drift_steps);
        (-drift..=drift)
            .filter_map(|offset| current.checked_add(offset))
            .filter_map(|step| u64::try_from(step).ok())
            .find(|step| constant_time_eq(self.code(secret, *step).as_bytes(), code.as_bytes()))
    }

    /// A typed code without its white space; an error unless exactly this
    /// profile's digits are left.
    pub fn normalize_code(&self, code: &str) -> Result<String, OtpError> {
        let normalized: String = code
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace())
            .collect();
        if normalized.len() != self.digits as usize
            || !normalized.chars().all(|ch| ch.is_ascii_digit())
        {
            return Err(OtpError::CodeInvalid);
        }
        Ok(normalized)
    }

    /// The `otpauth` address an authenticator app enrols from. It carries the
    /// secret.
    pub fn authenticator_url(&self, issuer: &str, account: &str, secret: &OtpSecret) -> Secret {
        let issuer = percent_encode(issuer);
        Secret::new(format!(
            "otpauth://totp/{issuer}:{}?secret={}&issuer={issuer}&algorithm={}&digits={}&period={}",
            percent_encode(account),
            secret.to_base32().expose(),
            self.algorithm.stored_name(),
            self.digits,
            self.period_seconds
        ))
    }
}

/// Encodes everything but unreserved characters (RFC 3986 section 2.3).
fn percent_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn random_bytes(random: &dyn RandomSource, byte_count: usize) -> Result<Vec<u8>, OtpError> {
    let mut bytes = vec![0_u8; byte_count];
    random
        .fill(&mut bytes)
        .map_err(|RandomUnavailable| OtpError::RandomUnavailable)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU8, Ordering};

    use super::*;

    const SHA1_SECRET: &[u8] = b"12345678901234567890";
    const SHA256_SECRET: &[u8] = b"12345678901234567890123456789012";
    const SHA512_SECRET: &[u8] =
        b"1234567890123456789012345678901234567890123456789012345678901234";

    /// Fills with a different byte on every draw.
    #[derive(Default)]
    pub(super) struct Counting(AtomicU8);

    impl RandomSource for Counting {
        fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomUnavailable> {
            buffer.fill(self.0.fetch_add(1, Ordering::Relaxed));
            Ok(())
        }
    }

    pub(super) struct NoRandom;

    impl RandomSource for NoRandom {
        fn fill(&self, _: &mut [u8]) -> Result<(), RandomUnavailable> {
            Err(RandomUnavailable)
        }
    }

    #[test]
    fn rfc6238_appendix_b_vectors() {
        for (algorithm, secret, codes) in [
            (
                Algorithm::Sha1,
                SHA1_SECRET,
                [
                    "94287082", "07081804", "14050471", "89005924", "69279037", "65353130",
                ],
            ),
            (
                Algorithm::Sha256,
                SHA256_SECRET,
                [
                    "46119246", "68084774", "67062674", "91819424", "90698825", "77737706",
                ],
            ),
            (
                Algorithm::Sha512,
                SHA512_SECRET,
                [
                    "90693936", "25091201", "99943326", "93441116", "38618901", "47863826",
                ],
            ),
        ] {
            let secret = OtpSecret::from_bytes(secret);
            let profile = Profile::new(algorithm, 8, 30).unwrap();
            let times: [u64; 6] = [
                59,
                1111111109,
                1111111111,
                1234567890,
                2000000000,
                20000000000,
            ];
            for (seconds, code) in times.into_iter().zip(codes) {
                assert_eq!(profile.code(&secret, seconds / 30), code);
                assert_eq!(
                    profile.matching_step(&secret, code, seconds as i64, 0),
                    Some(seconds / 30)
                );
            }
        }
    }

    #[test]
    fn the_default_profile_makes_six_digit_codes() {
        let code = Profile::DEFAULT.code(&OtpSecret::from_bytes(SHA1_SECRET), 1);
        assert_eq!(Profile::DEFAULT.digits(), 6);
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|ch| ch.is_ascii_digit()));
        assert_eq!(Profile::new(Algorithm::Sha1, 6, 30), Ok(Profile::DEFAULT));
    }

    #[test]
    fn the_authenticator_url_names_every_parameter() {
        let secret = OtpSecret::from_base32("JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(
            Profile::DEFAULT
                .authenticator_url("Scryer", "jen@example.test", &secret)
                .expose(),
            "otpauth://totp/Scryer:jen%40example.test?secret=JBSWY3DPEHPK3PXP&issuer=Scryer&algorithm=SHA1&digits=6&period=30"
        );
        assert_eq!(
            Profile::new(Algorithm::Sha256, 8, 45)
                .unwrap()
                .authenticator_url("My App", "a:b/é", &secret)
                .expose(),
            "otpauth://totp/My%20App:a%3Ab%2F%C3%A9?secret=JBSWY3DPEHPK3PXP&issuer=My%20App&algorithm=SHA256&digits=8&period=45"
        );
    }

    #[test]
    fn matching_uses_the_whole_profile() {
        let secret = OtpSecret::from_bytes(SHA256_SECRET);
        let profile = Profile::new(Algorithm::Sha256, 8, 30).unwrap();
        let code = profile.code(&secret, 59 / 30);

        assert_eq!(profile.matching_step(&secret, &code, 59, 1), Some(1));
        assert_eq!(Profile::DEFAULT.matching_step(&secret, &code, 59, 1), None);
    }

    #[test]
    fn matching_accepts_the_drift_and_no_more() {
        let secret = OtpSecret::from_bytes(SHA1_SECRET);
        let profile = Profile::DEFAULT;
        for (step, drift, matched) in [
            (9, 1, Some(9)),
            (10, 1, Some(10)),
            (11, 1, Some(11)),
            (8, 1, None),
            (12, 1, None),
            (9, 0, None),
            (12, 2, Some(12)),
        ] {
            let code = profile.code(&secret, step);
            assert_eq!(profile.matching_step(&secret, &code, 300, drift), matched);
        }
    }

    #[test]
    fn steps_outside_the_range_are_skipped() {
        let secret = OtpSecret::from_bytes(SHA1_SECRET);
        let profile = Profile::DEFAULT;
        let first = profile.code(&secret, 0);
        assert_eq!(profile.matching_step(&secret, &first, 0, 1), Some(0));
        assert_eq!(profile.matching_step(&secret, &first, -30, 1), Some(0));
        assert_eq!(profile.matching_step(&secret, &first, -60, 1), None);
        let every_second = Profile::new(Algorithm::Sha1, 6, 1).unwrap();
        assert_eq!(every_second.matching_step(&secret, "", i64::MAX, 1), None);
    }

    #[test]
    fn typed_codes_are_normalised_or_refused() {
        let six = Profile::DEFAULT;
        assert_eq!(six.normalize_code("123 456").unwrap(), "123456");
        for bad in ["12345", "1234567", "12345a", "", "12345é"] {
            assert_eq!(six.normalize_code(bad), Err(OtpError::CodeInvalid));
        }
        let eight = Profile::new(Algorithm::Sha1, 8, 30).unwrap();
        assert_eq!(eight.normalize_code("1234 5678").unwrap(), "12345678");
        assert_eq!(eight.normalize_code("123456"), Err(OtpError::CodeInvalid));
    }

    #[test]
    fn stored_profiles_are_read_back() {
        let algorithm = Algorithm::from_stored_name("SHA512").unwrap();
        let profile = Profile::new(algorithm, 8, 45).unwrap();
        assert_eq!(profile.algorithm(), Algorithm::Sha512);
        assert_eq!(profile.digits(), 8);
        assert_eq!(profile.period_seconds(), 45);
    }

    #[test]
    fn algorithm_names_round_trip() {
        for algorithm in [Algorithm::Sha1, Algorithm::Sha256, Algorithm::Sha512] {
            assert_eq!(
                Algorithm::from_stored_name(algorithm.stored_name()),
                Ok(algorithm)
            );
        }
        assert_eq!(
            Algorithm::from_stored_name("sha-256"),
            Ok(Algorithm::Sha256)
        );
        assert_eq!(
            Algorithm::from_stored_name("MD5"),
            Err(OtpError::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn unsupported_profiles_are_refused() {
        for digits in [-6, 0, 5, 7, 9] {
            assert_eq!(
                Profile::new(Algorithm::Sha1, digits, 30),
                Err(OtpError::UnsupportedDigits(digits))
            );
        }
        for period in [0, -30] {
            assert_eq!(
                Profile::new(Algorithm::Sha1, 6, period),
                Err(OtpError::UnsupportedPeriod(period))
            );
        }
    }

    #[test]
    fn secrets_are_drawn_encoded_and_redacted() {
        let random = Counting::default();
        let first = OtpSecret::generate(&random, 20).unwrap();
        let second = OtpSecret::generate(&random, 20).unwrap();
        assert_eq!(first.to_base32().expose(), "A".repeat(32));
        assert_ne!(first.to_base32().expose(), second.to_base32().expose());
        assert_eq!(format!("{second:?}"), "OtpSecret(<redacted>)");
        assert_eq!(
            OtpSecret::from_base32("not base32!").unwrap_err(),
            OtpError::SecretInvalid
        );
    }

    #[test]
    fn no_random_bytes_means_no_secret() {
        assert_eq!(
            OtpSecret::generate(&NoRandom, 20).unwrap_err(),
            OtpError::RandomUnavailable
        );
    }
}
