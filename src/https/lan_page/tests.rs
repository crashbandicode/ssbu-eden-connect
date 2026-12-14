use super::*;
use std::{
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
};

fn http(first: &str, extra: &str, body: &str) -> Vec<u8> {
    format!("{first} HTTP/1.1\r\nHost: 127.0.0.1:54321\r\n{extra}\r\n{body}").into_bytes()
}

#[test]
fn lan_page_http_contract() {
    let host = "127.0.0.1:54321";
    let post =
        "Origin: http://127.0.0.1:54321\r\nContent-Type: text/plain\r\nContent-Length: 12\r\n";
    for (first, headers, ok) in [
        ("GET /owned", "", true),
        ("GET /wrong", "", false),
        ("GET /Owned", "", false),
        ("GET /owneD", "", false),
        ("GET /owned?x", "", false),
        ("GET /owned/extra", "", false),
        ("POST /owned", post, true),
        ("POST /owned", "", false),
        (
            "POST /owned",
            &post.replace("http://127.0.0.1:54321", "http://example.invalid"),
            false,
        ),
        (
            "POST /owned",
            &post.replace("text/plain", "application/json"),
            false,
        ),
        (
            "POST /owned",
            &post.replace("Length: 12", "Length: 99999"),
            false,
        ),
        (
            "POST /owned",
            &format!("{post}Content-Length: 12\r\n"),
            false,
        ),
        ("GET /owned", "Host: other.invalid\r\n", false),
        (
            "POST /owned",
            &format!("{post}Transfer-Encoding: chunked\r\n"),
            false,
        ),
        (
            "GET /owned",
            &format!("X-Fill: {}\r\n", "a".repeat(HEAD_LIMIT)),
            false,
        ),
    ] {
        let raw = http(first, headers, "");
        let mut input = Input {
            source: raw.as_slice(),
            buf: [0; 1024],
            pos: 0,
            end: 0,
        };
        assert_eq!(
            request(&mut input, host, "/owned", &mut false).is_ok(),
            ok,
            "{first}"
        );
    }
    assert_eq!(
        pasted(b"result=http://127.0.0.1:50000/callback/test?code=MiX%2B%25\r\n").unwrap(),
        b"http://127.0.0.1:50000/callback/test?code=MiX%2B%25"
    );
    for invalid in [
        b"result=\r\n".as_slice(),
        b"result=x\r\nresult=y\r\n",
        b"password=x\r\n",
    ] {
        assert!(pasted(invalid).is_err());
    }
}

#[test]
fn lan_page_socket_lifetime() {
    for scenario in ["submit", "retry", "limit", "cancel", "partial", "slow", "lost-during-post", "expiry"] {
        let (display, shown) = mpsc::channel();
        let active = Arc::new(AtomicBool::new(true));
        let live = active.clone();
        let job = thread::spawn(move || {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
                unreachable!()
            };
            let deadline = Instant::now() + if scenario == "expiry" {
                Duration::from_secs(1)
            } else {
                Duration::from_secs(30)
            };
            receive(
                addr,
                move || {
                    let (socket, _) = listener.accept()?;
                    socket.set_nonblocking(true)?;
                    Ok(socket)
                },
                "/owned",
                [b"https://example.invalid/start?x=1&y=2", b"https://example.invalid/launcher?p=3&s=4"],
                || {
                    if Instant::now() >= deadline {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    if live.load(Ordering::Acquire) {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::Interrupted.into())
                    }
                },
                |url| display.send(url.to_owned()).unwrap(),
                |raw| {
                    if raw == b"synthetic-return" {
                        Ok(Scratch::concat(&[b"synthetic-code"]))
                    } else {
                        Err(invalid())
                    }
                },
            )
        });
        let url = shown.recv_timeout(Duration::from_secs(5)).unwrap();
        let authority = url
            .strip_prefix("Trusted Wi-Fi only. Others can swap the link or account. http://")
            .unwrap()
            .strip_suffix("/owned")
            .unwrap();
        // The Switch status line reserves one of its 96 bytes for NUL.
        assert!(url.len() - authority.len() - "/owned".len()
            + "192.168.255.255:65535/abcdefgh".len() < 96);
        let mut peer = TcpStream::connect(authority).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let result = if matches!(scenario, "submit" | "retry" | "limit") {
            write!(peer, "GET /owned HTTP/1.1\r\nHost: {authority}\r\n\r\n").unwrap();
            let mut page = String::new();
            peer.read_to_string(&mut page).unwrap();
            assert!(page.contains("https://example.invalid/start?x=1&amp;y=2"));
            assert!(page.contains("https://example.invalid/launcher?p=3&amp;s=4"));
            assert!(page.contains(">Discord</a>") && page.contains(">Email</a>"));
            assert!(page.contains("type=password"));
            let attempts = if scenario == "submit" { 1 } else { 5 };
            for i in 0..attempts {
                let valid = scenario != "limit" && i + 1 == attempts;
                let mut submit = TcpStream::connect(authority).unwrap();
                submit
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let body = if valid {
                    "result=synthetic-return\r\n"
                } else {
                    "result=wrong-return\r\n"
                };
                let path = if !valid && i == 0 { "/wrong" } else { "/owned" };
                let origin = if !valid && i == 1 {
                    "wrong.invalid"
                } else {
                    authority
                };
                write!(submit,"POST {path} HTTP/1.1\r\nHost: {authority}\r\nOrigin: http://{origin}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",body.len()).unwrap();
                let mut response = Vec::new();
                submit.read_to_end(&mut response).unwrap();
                if valid {
                    assert_eq!(response, RECEIVED);
                } else {
                    assert!(!response.starts_with(b"HTTP/1.1 200"));
                }
            }
            job.join().unwrap()
        } else {
            if matches!(scenario, "partial" | "slow") {
                peer.write_all(b"GET /owned HTTP/1.1\r\nHo").unwrap();
            }
            if scenario == "slow" {
                // A slow connection loses the socket after its four-second budget.
                peer.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
                assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
            }
            if scenario == "lost-during-post" {
                write!(peer, "POST /owned HTTP/1.1\r\nHost: {authority}\r\nOrigin: http://{authority}\r\nContent-Type: text/plain\r\nContent-Length: 30\r\n\r\nresult=").unwrap();
            }
            if scenario != "expiry" {
                active.store(false, Ordering::Release);
            }
            job.join().unwrap()
        };
        if scenario == "expiry" {
            assert_eq!(result.as_ref().err().unwrap().kind(), io::ErrorKind::TimedOut);
        }
        assert_eq!(result.is_ok(), matches!(scenario, "submit" | "retry"));
        assert!(TcpStream::connect(authority).is_err());
    }
}

#[test]
fn short_path_has_eight_unambiguous_letters() {
    assert_eq!(&short_path(&[0x01, 0x23, 0x45, 0x67]), b"/acdefhjk");
    assert_eq!(&short_path(&[0x89, 0xab, 0xcd, 0xef]), b"/mnprtvwx");
}

#[test]
fn retry_handles_switch_eagain_and_propagates_other_socket_errors() {
    let mut calls = 0;
    let recv = || -> io::Result<()> {
        calls += 1;
        match calls {
            1 => Err(io::Error::from_raw_os_error(11)), // SDK EAGAIN
            2 => Err(io::Error::from_raw_os_error(9)),  // SDK EBADF
            _ => panic!("terminal error was retried"),
        }
    };
    assert_eq!(retry(recv, &|| Ok(())).unwrap_err().raw_os_error(), Some(9));
    assert_eq!(calls, 2);
}
