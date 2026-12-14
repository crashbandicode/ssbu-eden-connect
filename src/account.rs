//! Local preparation only. Credentials never enter a room command or UI label.
use std::io::{self, Read};

pub(crate) const MAX_PASSWORD_UNITS: usize = 500;

#[derive(Default)]
pub(crate) struct Account {
    pub email: String,
    pub password: String,
}

pub(crate) fn erase(text: &mut String) {
    // Zeroing preserves UTF-8 and volatile stores survive optimization.
    for byte in unsafe { text.as_bytes_mut() } {
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    text.clear();
}

// Reserve enough room for every UTF-16 unit before copying typed text. A
// growing String could leave a partial credential in a released allocation.
pub(crate) fn keyboard_text(output: &[u16], max_units: usize) -> Option<String> {
    let end = output.iter().position(|&unit| unit == 0)?;
    if end > max_units { return None; }
    let mut text = String::with_capacity(end.checked_mul(3)?);
    for unit in char::decode_utf16(output[..end].iter().copied()) {
        match unit {
            Ok(ch) => text.push(ch),
            Err(_) => { erase(&mut text); return None; }
        }
    }
    Some(text)
}

impl Drop for Account {
    fn drop(&mut self) {
        erase(&mut self.email);
        erase(&mut self.password);
    }
}

pub(crate) fn valid_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else { return false };
    !local.is_empty() && !domain.is_empty() && !domain.contains('@') && email.len() <= 254
        && !email.chars().any(|c| c.is_whitespace() || c.is_control())
}

impl Account {
    pub fn read(mut input: impl Read) -> io::Result<Self> {
        // Read directly into one bounded buffer, including the byte that
        // distinguishes an exact fit from an oversized SD record.
        const LIMIT: usize = 2280;
        let mut raw = [0; LIMIT + 1];
        let result = (|| {
            let mut used = 0;
            while used < raw.len() {
                match input.read(&mut raw[used..]) {
                    Ok(0) => break,
                    Ok(n) => used += n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                }
            }
            let record = std::str::from_utf8(&raw[..used]).ok().and_then(|text| {
                let mut lines = text.lines();
                let email = lines.next()?.strip_prefix("email=")?;
                let password = lines.next()?.strip_prefix("password=")?;
                (used <= LIMIT && lines.next().is_none() && valid_email(email)
                    && !password.is_empty() && password.encode_utf16().count() <= MAX_PASSWORD_UNITS
                    && !password.contains(['\0', '\r'])).then(|| Self {
                        email: email.to_owned(), password: password.to_owned(),
                    })
            });
            record.ok_or_else(|| io::ErrorKind::InvalidData.into())
        })();
        for byte in &mut raw { unsafe { std::ptr::write_volatile(byte, 0) }; }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn erased_text_has_no_residual_bytes_in_its_live_allocation() {
        let mut entry = String::from("synthetic 雪");
        let len = entry.len();
        erase(&mut entry);
        assert!(entry.is_empty());
        assert!(entry.capacity() >= len);
        // erase initializes each of these bytes before clearing the length.
        let bytes = unsafe { std::slice::from_raw_parts(entry.as_ptr(), len) };
        assert_eq!(bytes, vec![0; len]);
    }

    #[test]
    fn keyboard_and_file_preserve_full_length_account_passwords() {
        // Non-ASCII includes surrogate pairs and three-byte UTF-8 scalars.
        let password = "雪🎮".repeat(166) + "雪雪";
        let mut units: Vec<_> = password.encode_utf16().collect();
        assert_eq!(units.len(), MAX_PASSWORD_UNITS);
        units.push(0);
        assert_eq!(keyboard_text(&units, MAX_PASSWORD_UNITS).as_deref(), Some(password.as_str()));
        let record = format!("email=test@example.invalid\npassword={password}");
        assert_eq!(Account::read(record.as_bytes()).unwrap().password, password);
        units.insert(0, 65);
        assert!(keyboard_text(&units, MAX_PASSWORD_UNITS).is_none());
        assert!(Account::read((record + "x").as_bytes()).is_err());
        assert!(keyboard_text(&[65, 0xd800, 0], MAX_PASSWORD_UNITS).is_none());
        assert!(keyboard_text(&[65], MAX_PASSWORD_UNITS).is_none());
    }

    #[test]
    fn account_records() {
        for ending in ["\r\n", "\n"] {
            let record = format!("email=guest@example.invalid{ending}password= x=y {ending}");
            let account = Account::read(record.as_bytes()).unwrap();
            assert_eq!(account.email, "guest@example.invalid");
            assert_eq!(account.password, " x=y ");
        }
        for bad in ["", "email=a@\npassword=p", "email=a@b@c\npassword=p",
                    "email=a@b\npassword=", "email=a@b\npassword=p\nextra",
                    "email=a@b\npassword=p\0"] {
            assert!(Account::read(bad.as_bytes()).is_err());
        }
        let oversized = format!("email=a@b\npassword={}", "a".repeat(4096));
        assert!(Account::read(oversized.as_bytes()).is_err());
    }
}
