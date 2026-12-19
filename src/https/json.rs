//! Borrow field values from one bounded JSON object. Decode strings only on request.
use super::{invalid, Scratch, BODY_LIMIT};
use std::io;

struct Cursor<'a> {
    rest: &'a str,
}

impl<'a> Cursor<'a> {
    fn space(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t', '\r', '\n']);
    }

    fn eat(&mut self, s: &str) -> bool {
        if let Some(rest) = self.rest.strip_prefix(s) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn unit(&mut self) -> io::Result<u16> {
        let digits = self.rest.get(..4).ok_or_else(invalid)?;
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let v = u16::from_str_radix(digits, 16).map_err(|_| invalid())?;
        self.rest = &self.rest[4..];
        Ok(v)
    }

    fn string(&mut self, mut ch: impl FnMut(char)) -> io::Result<()> {
        if !self.eat("\"") {
            return Err(invalid());
        }
        loop {
            let c = self.rest.chars().next().ok_or_else(invalid)?;
            self.rest = &self.rest[c.len_utf8()..];
            match c {
                '"' => return Ok(()),
                '\\' => {
                    let c = self.rest.chars().next().ok_or_else(invalid)?;
                    self.rest = &self.rest[c.len_utf8()..];
                    ch(match c {
                        '"' | '/' | '\\' => c,
                        'b' => '\x08',
                        'f' => '\x0c',
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        'u' => {
                            let first = self.unit()? as u32;
                            let cp = if (0xd800..=0xdbff).contains(&first) {
                                if !self.eat("\\u") {
                                    return Err(invalid());
                                }
                                let low = self.unit()? as u32;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err(invalid());
                                }
                                0x10000 + ((first - 0xd800) << 10) + low - 0xdc00
                            } else {
                                first
                            };
                            char::from_u32(cp).ok_or_else(invalid)?
                        }
                        _ => return Err(invalid()),
                    });
                }
                c if (c as u32) < 32 => return Err(invalid()),
                c => ch(c),
            }
        }
    }

    fn digits(&mut self) -> io::Result<()> {
        let n = self.rest.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return Err(invalid());
        }
        self.rest = &self.rest[n..];
        Ok(())
    }

    fn number(&mut self) -> io::Result<()> {
        self.eat("-");
        if !self.eat("0") {
            self.digits()?;
        }
        if self.eat(".") {
            self.digits()?;
        }
        if self.eat("e") || self.eat("E") {
            if !self.eat("+") {
                self.eat("-");
            }
            self.digits()?;
        }
        Ok(())
    }

    fn value(&mut self, depth: usize) -> io::Result<()> {
        if depth > 16 {
            return Err(invalid());
        }
        if self.eat("{") {
            return self.object(depth, None).map(|_| ());
        }
        if self.eat("[") {
            self.space();
            if self.eat("]") {
                return Ok(());
            }
            loop {
                self.value(depth + 1)?;
                self.space();
                if self.eat("]") {
                    return Ok(());
                }
                if !self.eat(",") {
                    return Err(invalid());
                }
                self.space();
            }
        }
        if self.rest.starts_with('"') {
            self.string(|_| ())
        } else if self.eat("true") || self.eat("false") || self.eat("null") {
            Ok(())
        } else {
            self.number()
        }
    }

    fn object(&mut self, depth: usize, key: Option<&str>) -> io::Result<Option<&'a str>> {
        self.space();
        if self.eat("}") {
            return Ok(None);
        }
        let mut found = None;
        loop {
            let mut wanted = key.unwrap_or("").chars();
            let mut same = key.is_some();
            self.string(|c| same &= wanted.next() == Some(c))?;
            self.space();
            if !self.eat(":") {
                return Err(invalid());
            }
            self.space();
            let start = self.rest;
            self.value(depth + 1)?;
            if same && wanted.next().is_none() {
                if found.is_some() {
                    return Err(invalid());
                }
                found = Some(&start[..start.len() - self.rest.len()]);
            }
            self.space();
            if self.eat("}") {
                return Ok(found);
            }
            if !self.eat(",") {
                return Err(invalid());
            }
            self.space();
        }
    }
}

fn input(bytes: &[u8]) -> io::Result<Cursor<'_>> {
    if bytes.len() > BODY_LIMIT {
        return Err(invalid());
    }
    let mut cur = Cursor {
        rest: std::str::from_utf8(bytes).map_err(|_| invalid())?,
    };
    cur.space();
    Ok(cur)
}

pub fn field<'a>(bytes: &'a [u8], name: &str) -> io::Result<Option<&'a str>> {
    let mut cur = input(bytes)?;
    if !cur.eat("{") {
        return Err(invalid());
    }
    let field = cur.object(0, Some(name))?;
    cur.space();
    if !cur.rest.is_empty() {
        return Err(invalid());
    }
    Ok(field)
}

pub fn string(bytes: &[u8]) -> io::Result<Scratch> {
    bounded_string(bytes, BODY_LIMIT)
}

pub(super) fn bounded_string(bytes: &[u8], limit: usize) -> io::Result<Scratch> {
    let mut cur = input(bytes)?;
    let mut out = Scratch::new(cur.rest.len().min(limit));
    let mut oversize = false;
    cur.string(|c| {
        if oversize || c.len_utf8() > limit - out.0.len() {
            oversize = true;
            return;
        }
        let mut encoded = [0; 4];
        out.0
            .extend_from_slice(c.encode_utf8(&mut encoded).as_bytes());
        super::wipe(&mut encoded);
    })?;
    cur.space();
    if !cur.rest.is_empty() {
        return Err(invalid());
    }
    if oversize {
        return Err(invalid());
    }
    Ok(out)
}

/// Parse every bounded array element using the same JSON grammar as field().
pub fn elements<T>(bytes: &[u8], mut parse: impl FnMut(&[u8]) -> io::Result<T>) -> io::Result<Vec<T>> {
    let mut cur = input(bytes)?;
    if !cur.eat("[") { return Err(invalid()); }
    cur.space();
    let mut out = Vec::new();
    if !cur.eat("]") {
        loop {
            let start = cur.rest;
            cur.value(1)?;
            out.push(parse(&start.as_bytes()[..start.len() - cur.rest.len()])?);
            cur.space();
            if cur.eat("]") { break; }
            if !cur.eat(",") { return Err(invalid()); }
            cur.space();
        }
    }
    cur.space();
    if !cur.rest.is_empty() { return Err(invalid()); }
    Ok(out)
}

/// Validate the entire array and borrow the first value, without copying a profile.
pub fn first(bytes: &[u8]) -> io::Result<&[u8]> {
    let mut c = input(bytes)?;
    if !c.eat("[") {
        return Err(invalid());
    }
    c.space();
    let start = c.rest;
    c.value(1)?;
    let first = &start.as_bytes()[..start.len() - c.rest.len()];
    c.space();
    while c.eat(",") {
        c.space();
        c.value(1)?;
        c.space();
    }
    if !c.eat("]") {
        return Err(invalid());
    }
    c.space();
    if !c.rest.is_empty() {
        return Err(invalid());
    }
    Ok(first)
}
