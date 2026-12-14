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

pub(crate) use crate::https::login::last_url;

pub(crate) fn check(url: &[u8], target: &[u8], state: &[u8; 32]) -> Callback {
    let mut result = Callback {
        url_len: url.len(),
        ..Callback::default()
    };
    let fields = crate::https::login::callback_fields(url);
    result.target_ok = fields.target == Some(target);
    if let Some(nonce) = fields.state {
        result.state_len = nonce.len();
        result.state_ok = nonce == state;
    }
    if let Some(token) = fields.token {
        result.marker_len = token.len();
        result.marker_ok = token.strip_prefix(b"fixture-").is_some_and(|marker| {
            marker.len() == 6 * state.len()
                && marker.chunks_exact(state.len()).all(|chunk| chunk == state)
        });
    }
    result.complete = fields.complete;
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
