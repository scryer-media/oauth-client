//! Recovery codes: random bytes in base32, shown in groups of four.

use super::{OtpError, base32, random_bytes};
use crate::pkce::RandomSource;
use crate::secret::Secret;

const GROUP_LEN: usize = 4;

/// One recovery code in its normalised form: upper case, no separators. Hash
/// that form; show the grouped one. `Debug` shows neither.
#[derive(Debug, Clone)]
pub struct RecoveryCode(Secret);

impl RecoveryCode {
    /// Draws `count` codes of `byte_count` random bytes each.
    pub fn generate(
        random: &dyn RandomSource,
        count: usize,
        byte_count: usize,
    ) -> Result<Vec<Self>, OtpError> {
        (0..count)
            .map(|_| {
                let bytes = random_bytes(random, byte_count)?;
                Ok(Self(Secret::new(base32::encode(&bytes))))
            })
            .collect()
    }

    /// Reads a typed code of `byte_count` bytes, in either case, grouped or
    /// not.
    pub fn normalize(code: &str, byte_count: usize) -> Result<Self, OtpError> {
        let trimmed = code.trim();
        let compact_len = base32::encoded_len(byte_count);
        let compact: String = if trimmed.len() == compact_len {
            trimmed.to_string()
        } else if is_grouped(trimmed, compact_len) {
            trimmed.chars().filter(|ch| *ch != '-').collect()
        } else {
            return Err(OtpError::RecoveryCodeInvalid);
        };
        let normalized = compact.to_ascii_uppercase();
        if !normalized.chars().all(base32::is_canonical) {
            return Err(OtpError::RecoveryCodeInvalid);
        }
        Ok(Self(Secret::new(normalized)))
    }

    /// The normalised code, to hash or to compare with a hash.
    pub fn expose(&self) -> &str {
        self.0.expose()
    }

    /// The code as it is shown: groups of four joined with `-`.
    pub fn grouped(&self) -> Secret {
        let mut output = String::with_capacity(self.expose().len() * 5 / GROUP_LEN);
        for (index, ch) in self.expose().chars().enumerate() {
            if index > 0 && index % GROUP_LEN == 0 {
                output.push('-');
            }
            output.push(ch);
        }
        Secret::new(output)
    }
}

/// Whether `code` is as long as `compact_len` characters in groups, with a
/// separator after each full group.
fn is_grouped(code: &str, compact_len: usize) -> bool {
    let separators = compact_len.saturating_sub(1) / GROUP_LEN;
    code.len() == compact_len + separators
        && (1..=separators)
            .all(|group| code.as_bytes().get(group * (GROUP_LEN + 1) - 1) == Some(&b'-'))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Counting, NoRandom};
    use super::*;

    const BYTES: usize = 16;
    const COMPACT: &str = "ABCDEFGHIJKLMNOPQRSTUVWX23";
    const GROUPED: &str = "ABCD-EFGH-IJKL-MNOP-QRST-UVWX-23";

    #[test]
    fn generated_codes_are_distinct_and_read_back() {
        let codes = RecoveryCode::generate(&Counting::default(), 10, BYTES).unwrap();
        assert_eq!(codes.len(), 10);
        for (index, code) in codes.iter().enumerate() {
            assert_eq!(code.expose().len(), 26);
            assert_eq!(code.grouped().expose().len(), 32);
            for typed in [code.expose(), code.grouped().expose()] {
                let read = RecoveryCode::normalize(typed, BYTES).unwrap();
                assert_eq!(read.expose(), code.expose());
            }
            assert!(
                codes[..index]
                    .iter()
                    .all(|other| other.expose() != code.expose())
            );
        }
    }

    #[test]
    fn no_random_bytes_means_no_codes() {
        assert_eq!(
            RecoveryCode::generate(&NoRandom, 10, BYTES).unwrap_err(),
            OtpError::RandomUnavailable
        );
    }

    #[test]
    fn typed_codes_are_normalised() {
        for typed in [
            COMPACT.to_string(),
            GROUPED.to_string(),
            GROUPED.to_ascii_lowercase(),
            format!("  {GROUPED}\n"),
        ] {
            let code = RecoveryCode::normalize(&typed, BYTES).unwrap();
            assert_eq!(code.expose(), COMPACT);
            assert_eq!(code.grouped().expose(), GROUPED);
        }
    }

    #[test]
    fn malformed_codes_are_refused() {
        for typed in [
            "",
            "123456",
            "ABCDEFGHIJKLMNOPQRSTUVWX2",
            "ABCDEFGHIJKLMNOPQRSTUVWX234",
            "ABCDEFGHIJKLMNOPQRSTUVWX01",
            "ABCD EFGH IJKL MNOP QRST UVWX 23",
            "ABC-DEFGH-IJKL-MNOP-QRST-UVWX-23",
            "ABCDEFGHIJKLMNOPQRSTUVWXé",
        ] {
            assert_eq!(
                RecoveryCode::normalize(typed, BYTES).unwrap_err(),
                OtpError::RecoveryCodeInvalid
            );
        }
    }

    #[test]
    fn groups_follow_the_byte_length() {
        for byte_count in [1, 2, 3, 5, 10, 20] {
            let codes = RecoveryCode::generate(&Counting::default(), 1, byte_count).unwrap();
            let shown = codes[0].grouped();
            let read = RecoveryCode::normalize(shown.expose(), byte_count).unwrap();
            assert_eq!(read.expose(), codes[0].expose());
        }
    }

    #[test]
    fn debug_never_shows_the_code() {
        let code = RecoveryCode::normalize(COMPACT, BYTES).unwrap();
        assert!(!format!("{code:?}").contains("ABCD"));
    }
}
