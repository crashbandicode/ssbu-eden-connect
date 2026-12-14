//! One manually submitted sign-in return on an owned Local Wireless visit.
use super::{field, invalid, Input, Scratch, HEAD_LIMIT};
use std::{
    io::{self, Read, Write},
    net::SocketAddrV4,
    thread,
    time::{Duration, Instant},
};

const RECEIVED: &[u8] = "HTTP/1.1 200 OK\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nReceived — return to the Switch.".as_bytes();
const FORM: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: same-origin\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<!doctype html><meta name=viewport content='width=device-width,initial-scale=1'><title>Switch sign-in</title><h1>Switch sign-in</h1><p>Use your trusted Wi-Fi. <a target=_blank rel='noopener noreferrer' href='";
const EMAIL: &[u8] = b"'>Discord</a> or <a target=_blank rel='noopener noreferrer' href='";
const END: &[u8] = b"'>Email</a>. The Email return address contains a sign-in token. Do not share it. When the loopback page fails, copy its complete address. Return here and paste it once.</p><form method=post enctype='text/plain' autocomplete=off><label>Return address <input name=result type=password required autocomplete=off></label> <button>Send to Switch</button></form>";

// Sixteen distinct lowercase letters. Four independent csrng bytes encode
// eight characters without modulo bias or a transcription-sensitive digit.
pub(crate) fn short_path(seed: &[u8; 4]) -> [u8; 9] {
    const LETTERS: &[u8; 16] = b"acdefhjkmnprtvwx";
    let mut path = [b'/'; 9];
    for (chars, &byte) in path[1..].as_chunks_mut::<2>().0.iter_mut().zip(seed) {
        chars[0] = LETTERS[usize::from(byte >> 4)];
        chars[1] = LETTERS[usize::from(byte & 15)];
    }
    path
}

enum Request {
    Page,
    Submit(usize),
}

// Reject ambiguous framing before reading or allocating a submitted body.
fn request<R: Read>(
    input: &mut Input<R>,
    authority: &str,
    path: &str,
    submitted: &mut bool,
) -> io::Result<Request> {
    let mut buf = Scratch::new(HEAD_LIMIT);
    let mut budget = HEAD_LIMIT;
    let first = input.line(&mut buf, &mut budget)?;
    *submitted = first.starts_with(b"POST ");
    let (method, target) = first
        .strip_suffix(b" HTTP/1.1")
        .and_then(|s| {
            s.iter()
                .position(|b| *b == b' ')
                .map(|i| (&s[..i], &s[i + 1..]))
        })
        .ok_or_else(invalid)?;
    let post = method == b"POST";
    if (!post && method != b"GET") || !super::same_target(target, path.as_bytes()) {
        return Err(invalid());
    }
    let (mut host, mut origin, mut plain, mut length) = (false, false, false, None);
    loop {
        let line = input.line(&mut buf, &mut budget)?;
        if line.is_empty() {
            break;
        }
        let (key, value) = field(line)?;
        if key.eq_ignore_ascii_case(b"Host") {
            if host || value != authority.as_bytes() {
                return Err(invalid());
            }
            host = true;
        } else if key.eq_ignore_ascii_case(b"Origin") {
            if origin || value.strip_prefix(b"http://") != Some(authority.as_bytes()) {
                return Err(invalid());
            }
            origin = true;
        } else if key.eq_ignore_ascii_case(b"Content-Type") {
            if plain || !value.eq_ignore_ascii_case(b"text/plain") {
                return Err(invalid());
            }
            plain = true;
        } else if key.eq_ignore_ascii_case(b"Content-Length") {
            if length.is_some() || !value.iter().all(u8::is_ascii_digit) {
                return Err(invalid());
            }
            length = Some(
                std::str::from_utf8(value)
                    .ok()
                    .and_then(|s| s.parse::<usize>().ok())
                    .ok_or_else(invalid)?,
            );
        } else if key.eq_ignore_ascii_case(b"Transfer-Encoding") {
            return Err(invalid());
        }
    }
    match (host, post, origin, plain, length) {
        (true, false, _, false, None | Some(0)) => Ok(Request::Page),
        (true, true, true, true, Some(n @ 1..=HEAD_LIMIT)) => Ok(Request::Submit(n)),
        _ => Err(invalid()),
    }
}

fn pasted(body: &[u8]) -> io::Result<&[u8]> {
    body.strip_prefix(b"result=")
        .and_then(|s| s.strip_suffix(b"\r\n"))
        .filter(|s| !s.is_empty() && s.iter().all(u8::is_ascii_graphic))
        .ok_or_else(invalid)
}

fn retry<T>(
    mut op: impl FnMut() -> io::Result<T>,
    check: &impl Fn() -> io::Result<()>,
) -> io::Result<T> {
    loop {
        check()?;
        match op() {
            // Skyline std classifies every raw Switch errno as Uncategorized.
            Err(e) if e.raw_os_error() == Some(11) || e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20))
            }
            other => return other,
        }
    }
}

struct Client<S, F> {
    socket: S,
    check: F,
}
impl<S: Read, F: Fn() -> io::Result<()>> Read for Client<S, F> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        retry(|| self.socket.read(dst), &self.check)
    }
}
impl<S: Write, F: Fn() -> io::Result<()>> Write for Client<S, F> {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        retry(|| self.socket.write(src), &self.check)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The caller supplies its confirmed LAN interface, a fresh port and the public
/// start URL already built by the direct path. No DNS, TLS or account API here.
pub(crate) fn receive<S: Read + Write, T>(
    addr: SocketAddrV4,
    mut accept: impl FnMut() -> io::Result<S>,
    path: &str,
    links: [&[u8]; 2],
    live: impl Fn() -> io::Result<()>,
    show: impl FnOnce(&str),
    decode: impl Fn(&[u8]) -> io::Result<T>,
) -> io::Result<T> {
    live()?;
    let authority = addr.to_string();
    show(&format!("Trusted Wi-Fi only. Others can swap the link or account. http://{authority}{path}"));
    let mut rejected = 0;
    loop {
        let socket = retry(&mut accept, &live)?;
        let until = Instant::now() + Duration::from_secs(4);
        let mut client = Client {
            socket,
            check: || {
                live()?;
                if Instant::now() >= until {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                Ok(())
            },
        };
        let mut input = Input {
            source: &mut client,
            buf: [0; 1024],
            pos: 0,
            end: 0,
        };
        let mut submitted = false;
        match request(&mut input, &authority, path, &mut submitted) {
            Ok(Request::Page) => {
                drop(input);
                // Only the stock builder can supply this href. Escape its fixed
                // query separators for the single-quoted HTML attribute.
                let _ = (|| -> io::Result<()> {
                    for (before, link) in [FORM, EMAIL].into_iter().zip(links) {
                        client.write_all(before)?;
                        for (i, part) in link.split(|b| *b == b'&').enumerate() {
                            if i != 0 {
                                client.write_all(b"&amp;")?;
                            }
                            client.write_all(part)?;
                        }
                    }
                    client.write_all(END)
                })();
                continue;
            }
            Ok(Request::Submit(n)) => {
                let mut body = Scratch::new(n);
                let read = input.copy(&mut body, n);
                drop(input);
                live()?;
                if let Ok(code) = read.and_then(|()| decode(pasted(body.bytes())?)) {
                    drop(accept);
                    let _ = client.write_all(RECEIVED);
                    live()?;
                    return Ok(code);
                }
            }
            Err(_) if !submitted => continue,
            Err(_) => drop(input),
        }
        rejected += 1;
        if rejected == 5 {
            drop(accept);
            return Err(invalid());
        }
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Length: 0\r\n\r\n");
    }
}

#[cfg(test)]
mod tests;
