//! One manually submitted Discord return on an owned Local Wireless visit.
use super::{field, invalid, Input, Scratch, HEAD_LIMIT};
use std::{
    io::{self, Read, Write},
    net::{SocketAddrV4, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

const RECEIVED: &[u8] = "HTTP/1.1 200 OK\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nReceived — return to the Switch.".as_bytes();
const FORM: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: same-origin\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<!doctype html><meta name=viewport content='width=device-width,initial-scale=1'><title>Switch sign-in</title><h1>Switch sign-in</h1><p>Use your trusted Wi-Fi. <a target=_blank rel='noopener noreferrer' href='";
const END: &[u8] = b"'>Open Discord sign-in</a> in another tab. When the loopback page fails, copy its complete address. Return here and paste it once.</p><form method=post enctype='text/plain' autocomplete=off><label>Return address <input name=result type=password required autocomplete=off></label> <button>Send to Switch</button></form>";

enum Request {
    Page,
    Submit(usize),
}

// Reject ambiguous framing before reading or allocating a submitted body.
fn request<R: Read>(input: &mut Input<R>, authority: &str, path: &str) -> io::Result<Request> {
    let mut buf = Scratch::new(HEAD_LIMIT);
    let mut budget = HEAD_LIMIT;
    let first = input.line(&mut buf, &mut budget)?;
    let (method, target) = first
        .strip_suffix(b" HTTP/1.1")
        .and_then(|s| {
            s.iter()
                .position(|b| *b == b' ')
                .map(|i| (&s[..i], &s[i + 1..]))
        })
        .ok_or_else(invalid)?;
    let post = method == b"POST";
    if (!post && method != b"GET") || target != path.as_bytes() {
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
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20))
            }
            other => return other,
        }
    }
}

struct Client<'a, F> {
    socket: TcpStream,
    live: &'a F,
    until: Instant,
}

impl<F: Fn() -> io::Result<()>> Client<'_, F> {
    fn io<T>(&self, op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        retry(op, &|| {
            (self.live)()?;
            if Instant::now() >= self.until {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(())
        })
    }
}

impl<F: Fn() -> io::Result<()>> Read for Client<'_, F> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        self.io(|| (&self.socket).read(dst))
    }
}
impl<F: Fn() -> io::Result<()>> Write for Client<'_, F> {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        self.io(|| (&self.socket).write(src))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The caller supplies its confirmed LAN interface, a fresh port and the public
/// start URL already built by the direct path. No DNS, TLS or account API here.
pub(crate) fn receive(
    addr: SocketAddrV4,
    path: &str,
    authorize: &[u8],
    live: impl Fn() -> io::Result<()>,
    show: impl FnOnce(&str),
    decode: impl FnOnce(&[u8]) -> io::Result<Scratch>,
) -> io::Result<Scratch> {
    live()?;
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    let authority = listener.local_addr()?.to_string();
    live()?;
    show(&format!("http://{authority}{path}"));
    loop {
        let (socket, _) = retry(|| listener.accept(), &live)?;
        socket.set_nonblocking(true)?;
        let mut client = Client {
            socket,
            live: &live,
            until: Instant::now() + Duration::from_secs(4),
        };
        let mut input = Input {
            source: &mut client,
            buf: [0; 1024],
            pos: 0,
            end: 0,
        };
        match request(&mut input, &authority, path) {
            Ok(Request::Page) => {
                drop(input);
                // Only the stock builder can supply this href. Escape its fixed
                // query separators for the single-quoted HTML attribute.
                let _ = (|| -> io::Result<()> {
                    client.write_all(FORM)?;
                    for (i, part) in authorize.split(|b| *b == b'&').enumerate() {
                        if i != 0 {
                            client.write_all(b"&amp;")?;
                        }
                        client.write_all(part)?;
                    }
                    client.write_all(END)
                })();
            }
            Ok(Request::Submit(n)) => {
                // The first same-origin submission consumes this one attempt,
                // including a malformed callback or a client that hangs up.
                drop(listener);
                let mut body = Scratch::new(n);
                input.copy(&mut body, n)?;
                drop(input);
                live()?;
                let code = decode(pasted(body.bytes())?)?;
                let _ = client.write_all(RECEIVED);
                live()?;
                return Ok(code);
            }
            Err(_) => continue,
        }
    }
}

#[cfg(test)]
mod tests;
