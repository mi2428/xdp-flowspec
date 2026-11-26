use super::{invalid, InvalidRule};

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

pub(super) fn from_hex(text: &str) -> Result<Vec<u8>, InvalidRule> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    let mut out = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks(2) {
        let [high, low] = pair else {
            return Err(invalid("nlri_hex has an odd number of hex digits"));
        };
        out.push(hex_digit(*high)? << 4 | hex_digit(*low)?);
    }
    Ok(out)
}

fn hex_digit(byte: u8) -> Result<u8, InvalidRule> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(invalid(format!(
            "{:?} is not a hex digit",
            char::from(other)
        ))),
    }
}
