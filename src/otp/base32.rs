//! Unpadded base32 (RFC 4648 section 6), the form secrets and recovery codes
//! are written in.

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// How many characters `byte_count` bytes encode to.
pub(super) fn encoded_len(byte_count: usize) -> usize {
    (byte_count * 8).div_ceil(5)
}

pub(super) fn encode(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(encoded_len(bytes.len()));
    let mut buffer = 0_u16;
    let mut bits_left = 0_u8;

    for byte in bytes {
        buffer = (buffer << 8) | u16::from(*byte);
        bits_left += 8;
        while bits_left >= 5 {
            let index = ((buffer >> (bits_left - 5)) & 0x1f) as usize;
            output.push(char::from(ALPHABET[index]));
            bits_left -= 5;
        }
    }

    if bits_left > 0 {
        let index = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        output.push(char::from(ALPHABET[index]));
    }

    output
}

/// Reads either case and skips padding; `None` for any other character.
pub(super) fn decode(value: &str) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    let mut buffer = 0_u32;
    let mut bits_left = 0_u8;

    for ch in value.chars().filter(|ch| *ch != '=') {
        buffer = (buffer << 5) | u32::from(index(ch)?);
        bits_left += 5;
        if bits_left >= 8 {
            output.push(((buffer >> (bits_left - 8)) & 0xff) as u8);
            bits_left -= 8;
        }
    }

    Some(output)
}

/// Whether `ch` is an upper-case character of the alphabet.
pub(super) fn is_canonical(ch: char) -> bool {
    u8::try_from(ch).is_ok_and(|byte| ALPHABET.contains(&byte))
}

fn index(ch: char) -> Option<u8> {
    match ch.to_ascii_uppercase() {
        upper @ 'A'..='Z' => Some(upper as u8 - b'A'),
        '2'..='7' => Some(ch as u8 - b'2' + 26),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_without_padding() {
        let bytes = b"hello scryer";
        let encoded = encode(bytes);
        assert_eq!(decode(&encoded).unwrap(), bytes);
        assert!(!encoded.contains('='));
    }

    #[test]
    fn rfc4648_vectors() {
        for (bytes, encoded) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(encode(bytes.as_bytes()), encoded);
            assert_eq!(encoded_len(bytes.len()), encoded.len());
            assert_eq!(decode(encoded).unwrap(), bytes.as_bytes());
        }
    }

    #[test]
    fn reads_lower_case_and_padding_and_nothing_else() {
        assert_eq!(decode("mzxw6===").unwrap(), b"foo");
        for bad in ["MZXW0", "MZXW1", "MZ XW", "MZXW8", "MZXWé"] {
            assert_eq!(decode(bad), None);
        }
    }
}
