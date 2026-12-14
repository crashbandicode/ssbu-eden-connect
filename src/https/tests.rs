use super::*;
use std::io::{Cursor, ErrorKind};
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

struct Bytewise<'a>(&'a [u8]);
impl Read for Bytewise<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.0.read(&mut bytes[..1])
    }
}

#[test]
fn whole_message_with_partial_reads() {
    for raw in [
        &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"[..],
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhe\r\n3;test=yes\r\nllo\r\n0\r\nX-End: yes\r\n\r\n",
        b"HTTP/1.0 200 OK\r\n\r\nhello",
    ] {
        let parsed = response(Bytewise(raw)).unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body.bytes(), b"hello");
    }
    assert_eq!(
        response(&b"HTTP/1.1 204 Empty\r\n\r\n"[..])
            .unwrap()
            .body
            .bytes(),
        b""
    );
}

#[test]
fn rejects_invalid_ambiguous_or_unbounded_frames() {
    for invalid in [
        "HTTP/1.1 200 OK\n\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n12",
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10001\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Length: 4\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nXx\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n",
    ] {
        assert!(response(invalid.as_bytes()).is_err());
    }
    let huge = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "x".repeat(HEAD_LIMIT));
    assert!(response(Cursor::new(huge)).is_err());
    let huge = format!("HTTP/1.1 200 OK\r\n\r\n{}", "x".repeat(BODY_LIMIT + 1));
    assert!(response(Cursor::new(huge)).is_err());
}

#[test]
fn origin_form_only_and_bounded_post() {
    assert_eq!(request("example.org","/",None).unwrap().bytes(),
        b"GET / HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n");
    for path in ["//new", "/\r\nCookie: x", "https://new/"] {
        assert!(request("example.org", path, None).is_err());
    }
    assert!(request("x\r\nBad", "/", None).is_err());
    assert!(request("example.org", "/", Some(&vec![1; BODY_LIMIT + 1])).is_err());
    assert!(request("example.org", "/", Some(b"{}"))
        .unwrap()
        .bytes()
        .ends_with(b"Content-Length: 2\r\n\r\n{}"));
}

#[test]
fn json_validates_the_entire_document_and_extracts_only_top_level() {
    let raw = br#"{"nested":{"field":1},"fi\u0065ld":"\ud83d\ude00\n","count":-3.1e+5}"#;
    let val = json::field(raw, "field").unwrap().unwrap();
    assert_eq!(
        json::string(val.as_bytes()).unwrap().bytes(),
        "😀\n".as_bytes()
    );
    assert!(json::field(raw, "other").unwrap().is_none());
    for raw in [
        r#"{"k":1,"k":2}"#,
        r#"{"k":1}[]"#,
        r#"{"x":"\ud800"}"#,
        r#"{"n":01}"#,
        r#"{"x":[1,]}"#,
    ] {
        assert!(json::field(raw.as_bytes(), "k").is_err());
    }
    assert!(json::field(&vec![32; BODY_LIMIT + 1], "k").is_err());
    let deep = format!("{{\"x\":{}0{}}}", "[".repeat(20), "]".repeat(20));
    assert!(json::field(deep.as_bytes(), "k").is_err());
}

#[test]
fn wiped_bytes_and_stale_completion() {
    let mut buf = *b"temporary";
    wipe(&mut buf);
    assert_eq!(buf, [0; 9]);
    let first = Visit {
        scene: NonZeroU64::new(1).unwrap(),
        admission: NonZeroU64::new(2).unwrap(),
    };
    let later = Visit {
        admission: NonZeroU64::new(3).unwrap(),
        ..first
    };
    let end = Instant::now() + Duration::from_secs(2);
    assert!(first.check(Some(first), end).is_ok());
    assert_eq!(
        first.check(None, end).unwrap_err().kind(),
        ErrorKind::Interrupted
    );
    assert!(first.check(Some(later), end).is_err());
    assert_eq!(
        first.check(Some(first), Instant::now()).unwrap_err().kind(),
        ErrorKind::TimedOut
    );
}

#[test]
fn reports_forgejo_see_other_as_the_response() {
    // First successful SDK read was 284 bytes and began with this status.
    // The fixture uses local header values; no server cookies or page content.
    let header = b"HTTP/1.1 303 See Other\r\nCache-Control: no-cache\r\nLocation: /elsewhere\r\nContent-Length: 5\r\nX-Padding: ";
    let end = b"\r\n\r\nhello";
    let mut wire = header.to_vec();
    wire.resize(284 - end.len(), b'a');
    wire.extend_from_slice(end);
    for parsed in [response(wire.as_slice()), response(Bytewise(&wire))] {
        let response = parsed.unwrap();
        assert_eq!(response.status, 303);
        assert_eq!(response.body.bytes(), b"hello");
    }
    let not_modified =
        response(&b"HTTP/1.1 304 Not Modified\r\nContent-Length: 99999\r\n\r\n"[..]).unwrap();
    assert_eq!(not_modified.status, 304);
    assert!(not_modified.body.bytes().is_empty());
}

#[test]
fn malformed_chunk_extensions_do_not_publish_a_body() {
    fn wire(extension: &[u8]) -> Vec<u8> {
        [
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1".as_slice(),
            extension,
            b"\r\nx\r\n0\r\n\r\n",
        ]
        .concat()
    }
    let valid = wire(b" ; flag; key = \"quote:\\\";tab:\t\";other=ok");
    for result in [response(valid.as_slice()), response(Bytewise(&valid))] {
        assert_eq!(result.unwrap().body.bytes(), b"x");
    }
    for ext in [
        b";".as_slice(),
        b";;a",
        b";=a",
        b";a=",
        b";a=b c",
        b";a=\"open",
        b";a=\"x\\",
        b";a=\"x\"y",
        b";a=\"bad\x7f\"",
    ] {
        let invalid = wire(ext);
        for result in [response(invalid.as_slice()), response(Bytewise(&invalid))] {
            assert!(matches!(result, Err(e) if e.kind() == ErrorKind::InvalidData));
        }
    }
}

#[test]
fn json_media_type_requires_one_unambiguous_header() {
    for (headers, json) in [
        ("Content-Type: application/json\r\n", true),
        (
            "content-type: Application/JSON ; charset=\"utf-8\"\r\n",
            true,
        ),
        ("Content-Type: application/json;foo=\"a;b\"\r\n", true),
        ("", false),
        ("Content-Type: text/html\r\n", false),
        ("Content-Type: application/jsonx\r\n", false),
        ("Content-Type: application/json,text/html\r\n", false),
        (
            "Content-Type: text/html\r\nContent-Type: application/json\r\n",
            false,
        ),
        (
            "Content-Type: application/json\r\nContent-Type: application/json\r\n",
            false,
        ),
        ("Content-Type: application/json; charset\r\n", false),
        ("Content-Type: application/json; charset=\"open\r\n", false),
    ] {
        let wire = format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: 2\r\n\r\n{{}}");
        for result in [
            response(wire.as_bytes()),
            response(Bytewise(wire.as_bytes())),
        ] {
            let parsed = result.unwrap();
            assert_eq!(parsed.json_content, json);
            assert_eq!(parsed.body.bytes(), b"{}");
        }
    }

    let wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nContent-Type: text/html\r\n\r\n";
    assert!(!response(wire.as_slice()).unwrap().json_content);
}
