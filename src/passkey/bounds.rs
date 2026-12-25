//! Bounds checked on JSON before it is parsed.

/// Whether `json` is at most `max_len` bytes and nests objects and arrays at
/// most `max_depth` deep. One pass over the bytes, no allocation; whether the
/// text is well-formed JSON is left to the parser.
pub(super) fn within(json: &[u8], max_len: usize, max_depth: usize) -> bool {
    if json.len() > max_len {
        return false;
    }
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in json {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return false;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::within;

    #[test]
    fn length_and_nesting_are_bounded() {
        assert!(within(br#"{"a":[1,{"b":2}]}"#, 64, 3));
        assert!(!within(br#"{"a":[1,{"b":2}]}"#, 64, 2));
        assert!(!within(br#"{"a":1}"#, 6, 8));
        assert!(within(br#"{"a":1}"#, 7, 8));
    }

    #[test]
    fn brackets_inside_strings_do_not_count() {
        assert!(within(br#"{"a":"[[[[{{{{","b":"\"[[[["}"#, 64, 1));
        assert!(!within(br#"{"a":"\\","b":[[1]]}"#, 64, 2));
    }
}
