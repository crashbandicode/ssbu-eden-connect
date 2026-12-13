//! Local preparation only. Credentials never enter a room command or UI label.
use std::io::{self, Read};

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
    pub fn read(input: impl Read) -> io::Result<Self> {
        // 254 email bytes and at most 500 UTF-16 password units, plus labels and line endings.
        const LIMIT: usize = 2280;
        let mut raw = Vec::with_capacity(LIMIT + 1);
        let read = input.take(LIMIT as u64 + 1).read_to_end(&mut raw);
        let parsed = read.and_then(|_| {
            let record = std::str::from_utf8(&raw).ok().and_then(|text| {
                let mut lines = text.lines();
                let email = lines.next()?.strip_prefix("email=")?;
                let password = lines.next()?.strip_prefix("password=")?;
                (raw.len() <= LIMIT && lines.next().is_none() && valid_email(email)
                    && !password.is_empty() && password.encode_utf16().count() <= 500
                    && !password.contains(['\0', '\r'])).then(|| Self {
                        email: email.to_owned(), password: password.to_owned(),
                    })
            });
            record.ok_or_else(|| io::ErrorKind::InvalidData.into())
        });
        for b in &mut raw { unsafe { std::ptr::write_volatile(b, 0) }; }
        parsed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
