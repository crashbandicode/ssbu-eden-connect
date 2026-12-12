//! Eden room datagrams. Endpoint ports in the room envelope are network order;
//! Zstandard frame fields are little endian. Encoding belongs on the worker.
use std::net::SocketAddrV4;

pub const MAX_UDP: usize = 65535 - 20 - 8;
const HEADER: usize = 21;

/// Single, sized Zstandard frame sent by Eden. Worker-only: `out` is worker
/// scratch; nothing may publish it until the size, tail and checksum agree.
pub fn decode_frame(mut frame: &[u8], out: &mut [u8]) -> Option<usize> {
    use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};
    use std::io::Read;
    // With neither a single segment nor a content-size field, 0 is unknown,
    // not an empty datagram. The decoder reports zero for both cases.
    if frame.get(4)? & 0xe0 == 0 {
        return None;
    }
    let mut decoder = FrameDecoder::new();
    decoder.set_max_window_size(65536);
    decoder.init(&mut frame).ok()?;
    let len = usize::try_from(decoder.content_size()).ok()?;
    if len > MAX_UDP || len > out.len() {
        return None;
    }
    let mut written = 0;
    while !decoder.is_finished() {
        decoder
            .decode_blocks(&mut frame, BlockDecodingStrategy::UptoBlocks(1))
            .ok()?;
        let end = written + decoder.can_collect();
        if end > len {
            return None;
        }
        decoder.read_exact(&mut out[written..end]).ok()?;
        written = end;
    }
    if !frame.is_empty()
        || written != len
        || decoder
            .get_checksum_from_data()
            .is_some_and(|sum| Some(sum) != decoder.get_calculated_checksum())
    {
        return None;
    }
    Some(written)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub from: SocketAddrV4,
    pub to: SocketAddrV4,
    pub broadcast: bool,
}

impl Route {
    pub fn read(wire: &[u8]) -> Option<(Self, &[u8])> {
        let frame = wire.get(HEADER..)?;
        if wire[0] != 5
            || wire[1] != 1
            || wire[8] != 1
            || wire[15] != 4
            || wire[16] > 1
            || u32::from_be_bytes(wire[17..21].try_into().ok()?) as usize != frame.len()
        {
            return None;
        }
        let addr = |i| {
            SocketAddrV4::new(
                <[u8; 4]>::try_from(&wire[i..i + 4]).unwrap().into(),
                u16::from_be_bytes([wire[i + 4], wire[i + 5]]),
            )
        };
        Some((
            Self {
                from: addr(2),
                to: addr(9),
                broadcast: wire[16] != 0,
            },
            frame,
        ))
    }

    pub fn encode(self, payload: &[u8], out: &mut [u8]) -> Option<usize> {
        let n = payload.len();
        if n > MAX_UDP {
            return None;
        }
        // One single-segment frame, with known content size and one final raw block.
        let size_bytes = if n < 256 { 1 } else { 2 };
        let frame_len = 5 + size_bytes + 3 + n;
        let packet = out.get_mut(..HEADER + frame_len)?;
        packet[0] = 5;
        for (i, ep) in [(1, self.from), (8, self.to)] {
            packet[i] = 1;
            packet[i + 1..i + 5].copy_from_slice(&ep.ip().octets());
            packet[i + 5..i + 7].copy_from_slice(&ep.port().to_be_bytes());
        }
        packet[15] = 4;
        packet[16] = self.broadcast.into();
        packet[17..21].copy_from_slice(&(frame_len as u32).to_be_bytes());
        let f = &mut packet[HEADER..];
        f[..4].copy_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]);
        if size_bytes == 1 {
            f[4] = 0x20;
            f[5] = n as u8;
        } else {
            f[4] = 0x60;
            f[5..7].copy_from_slice(&((n - 256) as u16).to_le_bytes());
        }
        let block = &mut f[5 + size_bytes..];
        block[..3].copy_from_slice(&((n as u32) << 3 | 1).to_le_bytes()[..3]);
        block[3..].copy_from_slice(payload);
        Some(packet.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg_attr(
        target_os = "linux",
        link(name = "libzstd.so.1", modifiers = "+verbatim")
    )]
    #[cfg_attr(not(target_os = "linux"), link(name = "zstd"))]
    unsafe extern "C" {
        fn ZSTD_getFrameContentSize(src: *const u8, len: usize) -> u64;
        fn ZSTD_decompress(dst: *mut u8, cap: usize, src: *const u8, len: usize) -> usize;
        fn ZSTD_compress(dst: *mut u8, cap: usize, src: *const u8, len: usize, level: i32)
            -> usize;
    }
    #[test]
    fn libzstd_frames_decode_to_exact_datagrams() {
        let mut compressed = vec![0; MAX_UDP + 512];
        let mut out = vec![0; MAX_UDP];
        for size in [0, 1, 255, 256, 4096, MAX_UDP] {
            let data: Vec<_> = (0..size).map(|i| (i % 37) as u8).collect();
            let n = unsafe {
                ZSTD_compress(
                    compressed.as_mut_ptr(),
                    compressed.len(),
                    data.as_ptr(),
                    size,
                    3,
                )
            };
            assert!(n < compressed.len());
            assert_eq!(decode_frame(&compressed[..n], &mut out), Some(size));
            assert_eq!(&out[..size], data);
            assert_eq!(decode_frame(&compressed[..n - 1], &mut out), None);
            assert_eq!(decode_frame(&compressed[..n + 1], &mut out), None);
            if size > 0 {
                assert_eq!(decode_frame(&compressed[..n], &mut out[..size - 1]), None);
            }
        }
    }
    #[test]
    fn stock_decoder_reads_explicit_size_and_payload() {
        let route = Route {
            from: "192.168.1.2:37291".parse().unwrap(),
            to: "192.168.1.255:12345".parse().unwrap(),
            broadcast: true,
        };
        for n in [0, 1, 255, 256, 257, MAX_UDP] {
            let data = (0..n).map(|i| i as u8).collect::<Vec<_>>();
            let mut out = vec![0; MAX_UDP + 40];
            let size = route.encode(&data, &mut out).unwrap();
            assert_eq!(
                &out[..17],
                &[5, 1, 192, 168, 1, 2, 0x91, 0xab, 1, 192, 168, 1, 255, 0x30, 0x39, 4, 1]
            );
            let (r, f) = Route::read(&out[..size]).unwrap();
            assert_eq!(r, route);
            let mut decoded = vec![0; n];
            unsafe {
                assert_eq!(ZSTD_getFrameContentSize(f.as_ptr(), f.len()), n as u64);
                assert_eq!(
                    ZSTD_decompress(decoded.as_mut_ptr(), n, f.as_ptr(), f.len()),
                    n
                );
            }
            assert_eq!(decoded, data);
            assert!(Route::read(&out[..size - 1]).is_none());
            assert!(route.encode(&data, &mut out[..size - 1]).is_none());
        }
    }
}
