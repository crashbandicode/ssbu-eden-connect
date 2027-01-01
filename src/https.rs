//! Bounded HTTP/1.1 messages for the console TLS transport.
use std::io::{self, Read, Write};

#[cfg(any(test, target_os = "switch"))]
pub(crate) mod ending;
#[cfg(any(test, target_os = "switch"))]
pub(crate) mod failure;
pub mod json;
pub mod login;
#[cfg(any(target_os = "switch", test))]
pub(crate) mod lan_page;
pub mod official;
#[cfg(any(test, target_os = "switch"))]
pub(crate) mod store;
#[cfg(any(test, target_os = "switch"))]
pub(crate) mod handoff;
#[cfg(any(test, target_os = "switch"))]
pub(crate) mod pando;
#[cfg(test)]
mod tests;

pub const HEAD_LIMIT: usize = 8192;
pub const BODY_LIMIT: usize = 64 * 1024;

fn invalid() -> io::Error {
    io::Error::from(io::ErrorKind::InvalidData)
}

// Both callback endpoints include a secret path. Consume each byte of an
// equal-length target even when the first character differs.
fn same_target(actual: &[u8], expected: &[u8]) -> bool {
    if actual.len() != expected.len() {
        return false;
    }
    let mut difference = 0;
    for (&a, &b) in actual.iter().zip(expected) {
        difference |= std::hint::black_box(a ^ b);
    }
    difference == 0
}

pub(crate) fn wipe(bytes: &mut [u8]) {
    for byte in bytes {
        // Scratch can contain authentication material in a later caller.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
}

pub struct Scratch(Vec<u8>);

impl Scratch {
    fn new(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    pub(crate) fn concat(parts: &[&[u8]]) -> Self {
        let mut bytes = Self::new(parts.iter().map(|part| part.len()).sum());
        for part in parts {
            bytes.0.extend_from_slice(part);
        }
        bytes
    }

    pub(crate) fn read_limited(input: &mut impl Read, limit: usize) -> io::Result<Self> {
        let mut scratch = Self::new(limit);
        input.take(limit as u64).read_to_end(&mut scratch.0)?;
        Ok(scratch)
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Visit {
    pub scene: std::num::NonZeroU64,
    pub admission: std::num::NonZeroU64,
}

impl Visit {
    pub fn check(self, current: Option<Self>, deadline: std::time::Instant) -> io::Result<()> {
        if current != Some(self) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
}

/// Builds the entire message within its limits before a byte is sent.
/// The caller supplies an origin-form target, never an absolute redirect.
pub fn request(host: &str, target: &str, json_body: Option<&[u8]>) -> io::Result<Scratch> {
    request_with_auth(host, target, json_body, None, None)
}

/// A plain GET under SSC's own name, for a public page that asks for one.
#[cfg(any(test, target_os = "switch"))]
pub(crate) fn plain_request(host: &str, target: &str) -> io::Result<Scratch> {
    request_with_auth(host, target, None, None, Some(pando::USER_AGENT))
}

// Only the fixed-origin account builders supply these headers.
type AuthHeaders<'a> = (Option<&'a [u8]>, Option<&'a [u8]>);
fn request_with_auth(
    host: &str,
    target: &str,
    json_body: Option<&[u8]>,
    auth: Option<AuthHeaders<'_>>,
    // `Accept: application/json` and this `User-Agent`, for an API that asks for them.
    client: Option<&str>,
) -> io::Result<Scratch> {
    request_with_body(host, target, json_body.map(|body| ("application/json", body)), auth, client)
}

// As `request_with_auth`, with the body's own fixed content type.
fn request_with_body(
    host: &str,
    target: &str,
    body: Option<(&'static str, &[u8])>,
    auth: Option<AuthHeaders<'_>>,
    client: Option<&str>,
) -> io::Result<Scratch> {
    let (content_type, json_body) = (body.map_or("", |b| b.0), body.map(|b| b.1));
    if client.is_some_and(|c| c.is_empty() || c.len() > 64 || !c.bytes().all(|b| b.is_ascii_graphic() || b == b' ')) {
        return Err(invalid());
    }
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
        || !target.starts_with('/')
        || target.starts_with("//")
        || target.len() > 2048
        || !target
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'#' | b'\\'))
    {
        return Err(invalid());
    }
    let body_len = json_body.map_or(0, <[u8]>::len);
    if body_len > BODY_LIMIT {
        return Err(invalid());
    }
    // Includes all fixed fields and a decimal length; one allocation, no copies on grow.
    let mut head_cap = host.len() + target.len() + 160 + content_type.len() + client.map_or(0, |c| c.len() + 48);
    if let Some((key, bearer)) = auth {
        for value in [key, bearer].into_iter().flatten() {
            if value.is_empty()
                || value.len() > HEAD_LIMIT
                || !value.iter().all(u8::is_ascii_graphic)
            {
                return Err(invalid());
            }
            head_cap += value.len() + 32;
        }
        if head_cap > HEAD_LIMIT {
            return Err(invalid());
        }
    }
    let mut out = Scratch::new(head_cap + body_len);
    let method = if json_body.is_some() { "POST" } else { "GET" };
    write!(out.0, "{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept-Encoding: identity\r\n")?;
    if let Some(client) = client {
        write!(out.0, "Accept: application/json\r\nUser-Agent: {client}\r\n")?;
    }
    if let Some((key, bearer)) = auth {
        if let Some(key) = key {
            out.0.extend_from_slice(b"apikey: ");
            out.0.extend_from_slice(key);
            out.0.extend_from_slice(b"\r\n");
        }
        if let Some(token) = bearer {
            out.0.extend_from_slice(b"Authorization: Bearer ");
            out.0.extend_from_slice(token);
            out.0.extend_from_slice(b"\r\n");
        }
    }
    if let Some(body) = json_body {
        write!(
            out.0,
            "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
            body.len()
        )?;
    }
    out.0.extend_from_slice(b"\r\n");
    if let Some(body) = json_body {
        out.0.extend_from_slice(body);
    }
    Ok(out)
}

pub struct Response {
    pub status: u16,
    /// Exactly one unambiguous application/json Content-Type header.
    pub json_content: bool,
    pub body: Scratch,
}

// The read-ahead buffer is ours so it can be erased on every exit.
struct Input<R> {
    source: R,
    buf: [u8; 1024],
    pos: usize,
    end: usize,
}

impl<R> Drop for Input<R> {
    fn drop(&mut self) {
        wipe(&mut self.buf);
    }
}

impl<R: Read> Input<R> {
    fn fill(&mut self) -> io::Result<&[u8]> {
        if self.pos == self.end {
            self.end = self.source.read(&mut self.buf)?;
            self.pos = 0;
        }
        Ok(&self.buf[self.pos..self.end])
    }

    fn line<'a>(&mut self, buf: &'a mut Scratch, budget: &mut usize) -> io::Result<&'a [u8]> {
        wipe(&mut buf.0);
        buf.0.clear();
        loop {
            let data = self.fill()?;
            if data.is_empty() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let lf = data.iter().position(|&b| b == b'\n');
            let n = lf.map_or(data.len(), |i| i + 1);
            *budget = budget.checked_sub(n).ok_or_else(invalid)?;
            buf.0.extend_from_slice(&data[..n]);
            self.pos += n;
            if lf.is_some() {
                return buf.bytes().strip_suffix(b"\r\n").ok_or_else(invalid);
            }
        }
    }

    fn copy(&mut self, body: &mut Scratch, mut n: usize) -> io::Result<()> {
        if n > BODY_LIMIT - body.0.len() {
            return Err(invalid());
        }
        while n != 0 {
            let data = self.fill()?;
            if data.is_empty() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let take = data.len().min(n);
            body.0.extend_from_slice(&data[..take]);
            self.pos += take;
            n -= take;
        }
        Ok(())
    }
}

fn token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn after_token(bytes: &[u8]) -> io::Result<&[u8]> {
    let n = bytes.iter().take_while(|&&b| token_byte(b)).count();
    if n == 0 {
        Err(invalid())
    } else {
        Ok(&bytes[n..])
    }
}

// Chunk extensions allow a bare name and whitespace around the equals sign.
// Media-type parameters require name=value. Both use the same tokens and quoted strings.
fn parameters(mut rest: &[u8], bare_allowed: bool) -> io::Result<()> {
    if rest.iter().any(|&b| (b < 32 && b != b'\t') || b == 127) {
        return Err(invalid());
    }
    while !rest.is_empty() {
        let name = rest
            .trim_ascii_start()
            .strip_prefix(b";")
            .ok_or_else(invalid)?;
        rest = after_token(name.trim_ascii_start())?;
        let tail = if bare_allowed {
            rest.trim_ascii_start()
        } else {
            rest
        };
        if let Some(value) = tail.strip_prefix(b"=") {
            let value = if bare_allowed {
                value.trim_ascii_start()
            } else {
                value
            };
            if let Some(quoted) = value.strip_prefix(b"\x22") {
                let mut chars = quoted.iter();
                loop {
                    match chars.next() {
                        Some(b'"') => break,
                        Some(b'\\') => {
                            chars.next().ok_or_else(invalid)?;
                        }
                        Some(_) => {}
                        None => return Err(invalid()),
                    }
                }
                rest = chars.as_slice();
            } else {
                rest = after_token(value)?;
            }
        } else if !bare_allowed {
            return Err(invalid());
        }
    }
    Ok(())
}

fn chunk_size(line: &[u8]) -> io::Result<usize> {
    let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    let (hex, rest) = line.split_at(digits);
    let size = usize::from_str_radix(std::str::from_utf8(hex).map_err(|_| invalid())?, 16)
        .map_err(|_| invalid())?;
    parameters(rest, true)?;
    Ok(size)
}

fn is_json_type(value: &[u8]) -> bool {
    let mime = b"application/json";
    value
        .split_at_checked(mime.len())
        .is_some_and(|(kind, rest)| {
            kind.eq_ignore_ascii_case(mime) && parameters(rest, false).is_ok()
        })
}

fn field(line: &[u8]) -> io::Result<(&[u8], &[u8])> {
    let i = line.iter().position(|&b| b == b':').ok_or_else(invalid)?;
    let name = &line[..i];
    let val = &line[i + 1..];
    if name.is_empty()
        || !name.iter().all(|&b| token_byte(b))
        || val.iter().any(|&b| b == 127 || (b < 32 && b != 9))
    {
        return Err(invalid());
    }
    Ok((name, val.trim_ascii()))
}

pub fn response(reader: impl Read) -> io::Result<Response> {
    response_with(reader, &mut |_, _| ())
}

/// As `response`. `seen` gets the name and the value of each header.
pub(crate) fn response_with(reader: impl Read, seen: &mut dyn FnMut(&[u8], &[u8])) -> io::Result<Response> {
    let mut input = Input {
        source: reader,
        buf: [0; 1024],
        pos: 0,
        end: 0,
    };
    let mut line = Scratch::new(HEAD_LIMIT);
    let mut budget = HEAD_LIMIT;
    let first = input.line(&mut line, &mut budget)?;
    let code = first
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| first.strip_prefix(b"HTTP/1.0 "))
        .ok_or_else(invalid)?;
    if code.len() < 4
        || code[3] != b' '
        || !code[..3].iter().all(u8::is_ascii_digit)
        || code[4..].iter().any(|&b| b < 32 || b == 127)
    {
        return Err(invalid());
    }
    let status: u16 = std::str::from_utf8(&code[..3])
        .unwrap()
        .parse()
        .map_err(|_| invalid())?;
    // A redirect is a final response. Only report its status; Location never starts a request.
    if !(200..600).contains(&status) {
        return Err(invalid());
    }
    let mut length = None;
    let mut chunked = false;
    let mut json_content = None;
    loop {
        let bytes = input.line(&mut line, &mut budget)?;
        if bytes.is_empty() {
            break;
        }
        let (key, val) = field(bytes)?;
        seen(key, val);
        if key.eq_ignore_ascii_case(b"Content-Type") {
            json_content = Some(json_content.is_none() && is_json_type(val));
        } else if key.eq_ignore_ascii_case(b"Content-Length") {
            if length.is_some() || !val.iter().all(u8::is_ascii_digit) {
                return Err(invalid());
            }
            let n = std::str::from_utf8(val)
                .map_err(|_| invalid())?
                .parse::<usize>()
                .map_err(|_| invalid())?;
            if n > BODY_LIMIT && status != 304 {
                return Err(invalid());
            }
            length = Some(n);
        } else if key.eq_ignore_ascii_case(b"Transfer-Encoding") {
            if chunked || !val.eq_ignore_ascii_case(b"chunked") {
                return Err(invalid());
            }
            chunked = true;
        } else if key.eq_ignore_ascii_case(b"Content-Encoding")
            && !val.eq_ignore_ascii_case(b"identity")
        {
            return Err(invalid());
        }
    }
    let mut json_content = json_content.unwrap_or(false);
    if chunked && length.is_some() {
        return Err(invalid());
    }
    if status == 304 {
        // Content-Length on Not Modified describes the selected representation.
        return Ok(Response {
            status,
            json_content,
            body: Scratch::new(0),
        });
    }
    if status == 204 {
        if chunked || length.unwrap_or(0) != 0 {
            return Err(invalid());
        }
        length = Some(0);
    }
    let mut body = Scratch::new(length.unwrap_or(BODY_LIMIT));
    if let Some(n) = length {
        input.copy(&mut body, n)?;
    } else if chunked {
        loop {
            let n = chunk_size(input.line(&mut line, &mut budget)?)?;
            if n == 0 {
                break;
            }
            input.copy(&mut body, n)?;
            if !input.line(&mut line, &mut budget)?.is_empty() {
                return Err(invalid());
            }
        }
        while !input.line(&mut line, &mut budget)?.is_empty() {
            let (name, _) = field(line.0.strip_suffix(b"\r\n").ok_or_else(invalid)?)?;
            if name.eq_ignore_ascii_case(b"Content-Type") {
                json_content = false;
            }
            if [
                b"Content-Length".as_slice(),
                b"Transfer-Encoding",
                b"Content-Encoding",
            ]
            .iter()
            .any(|k| name.eq_ignore_ascii_case(k))
            {
                return Err(invalid());
            }
        }
    } else {
        // The request specifies Connection: close. EOF legitimately delimits this body.
        loop {
            let n = input.fill()?.len();
            if n == 0 {
                break;
            }
            input.copy(&mut body, n)?;
        }
    }
    Ok(Response {
        status,
        json_content,
        body,
    })
}
