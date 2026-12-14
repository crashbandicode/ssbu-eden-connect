//! Temporary test contract. All callback material is synthetic.
#[derive(Default)]
pub(crate) struct Callback {
    pub url_len: usize,
    pub state_len: usize,
    pub marker_len: usize,
    pub complete: bool,
    pub target_ok: bool,
    pub state_ok: bool,
    pub marker_ok: bool,
}

impl Callback {
    pub fn passed(&self) -> bool {
        self.complete && self.target_ok && self.state_ok && self.marker_ok
    }
}

/// The SDK returns a pointer to TLV 2's payload and a separate TLV 3 length
/// which includes the terminating NUL. The preceding eight bytes are its TLV header.
pub(crate) fn last_url(result: &[u8], offset: usize, reported: usize) -> Option<&[u8]> {
    let header = result.get(offset.checked_sub(8)?..offset)?;
    let capacity = usize::from(u16::from_le_bytes([header[2], header[3]]));
    let field = result.get(offset..)?.get(..capacity)?;
    let url = field.get(..reported)?.strip_suffix(&[0])?;
    (!url.contains(&0)).then_some(url)
}

pub(crate) fn check(url: &[u8], target: &[u8], state: &[u8; 32]) -> Callback {
    let mut result = Callback {
        url_len: url.len(),
        ..Default::default()
    };
    let Some((base, query)) = url
        .iter()
        .position(|&c| c == b'?')
        .map(|i| (&url[..i], &url[i + 1..]))
    else {
        return result;
    };
    result.target_ok = base == target;
    let (mut got_state, mut got_marker) = (false, false);
    for item in query.split(|&c| c == b'&') {
        if let Some(value) = item.strip_prefix(b"state=") {
            if got_state {
                return result;
            }
            got_state = true;
            result.state_len = value.len();
            result.state_ok = value == state;
        } else if let Some(value) = item.strip_prefix(b"refresh_token=") {
            if got_marker {
                return result;
            }
            got_marker = true;
            result.marker_len = value.len();
            result.marker_ok = value.strip_prefix(b"fixture-").is_some_and(|marker| {
                marker.len() == 6 * state.len()
                    && marker.chunks_exact(state.len()).all(|chunk| chunk == state)
            });
        } else {
            return result;
        }
    }
    result.complete = got_state && got_marker && !url.contains(&b'#') && !url.contains(&0);
    result
}

pub(crate) fn cert_rejected(row: usize, handshake_rc: u32, detail: u32) -> bool {
    // nn::ssl local certificate errors, distinct from peer-generated TLS alerts.
    let expected = match row {
        1 => 0x25a7b,
        2 => 0x2687b,
        _ => return false,
    };
    handshake_rc != 0 && (handshake_rc == expected || detail == expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn last_url_requires_the_nul_inside_both_sdk_bounds() {
        let result = [2, 0, 4, 0, 0, 0, 0, 0, b'u', b'r', b'l', 0, 0];
        assert_eq!(last_url(&result, 8, 4), Some(&b"url"[..]));
        assert_eq!(last_url(&result, 8, 3), None);
        assert_eq!(last_url(&result, 8, 5), None);
        assert_eq!(last_url(&result[..11], 8, 4), None);
        assert_eq!(last_url(&result, 0, 4), None);
        let mut embedded = result;
        embedded[9] = 0;
        assert_eq!(last_url(&embedded, 8, 4), None);
    }

    #[test]
    fn exact_callback_and_marker_only() {
        let state = b"1234567890abcdef1234567890abcdef";
        let base = "http://127.0.0.1:49400/callback";
        let text = std::str::from_utf8(state).unwrap();
        let url = format!(
            "{base}?state={text}&refresh_token=fixture-{}",
            text.repeat(6)
        );
        let good = check(url.as_bytes(), base.as_bytes(), state);
        assert!(good.passed());
        assert_eq!(
            (good.url_len, good.state_len, good.marker_len),
            (url.len(), 32, 200)
        );
        for bad in [
            url.replace("49400", "49401"),
            url.replace("/callback", "/callback/"),
            format!("{url}&state={text}"),
            format!("{url}#"),
            url[..url.len() - 1].into(),
            url.replacen(text, "wrong", 1),
        ] {
            assert!(!check(bad.as_bytes(), base.as_bytes(), state).passed());
        }
    }
    #[test]
    fn alerts_timeouts_and_other_certificate_problems_do_not_pass() {
        assert!(cert_rejected(1, 0x25a7b, 0));
        assert!(cert_rejected(2, 0x2027b, 0x2687b));
        for code in [0, 0xbd67b, 0x19a7b, 0x25e7b, 0x25a7b] {
            assert!(!cert_rejected(2, code, 0));
        }
        assert!(!cert_rejected(1, 0, 0x25a7b));
    }
}
