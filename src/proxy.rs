//! Eden room datagrams. Endpoint ports in the room envelope are network order;
//! Zstandard frame fields are little endian. Encoding belongs on the worker.
use std::net::SocketAddrV4;

pub const MAX_UDP: usize = 65535 - 20 - 8;
const HEADER: usize = 21;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Profile {
    #[default]
    Eden = 4,
    OpenSmash = 3,
}
impl Profile {
    pub fn name(self) -> &'static str {
        match self { Self::Eden => "Eden", Self::OpenSmash => "OpenSmash" }
    }
}

/// Single, sized Zstandard frame sent by Eden. Worker-only: `out` is worker
/// scratch; nothing may publish it until the size, tail and checksum agree.
pub fn decode_frame(frame: &[u8], out: &mut [u8]) -> Option<usize> {
    // Covers ZSTD_compressBound(MAX_UDP) as well as the stock raw encoder.
    if frame.len() > MAX_UDP + 512 {
        return None;
    }
    let limit = out.len().min(MAX_UDP);
    decode_into(frame, &mut out[..limit])
}

/// Decode one complete frame with a declared size, bounded output and a 64 KiB window.
pub(crate) fn decode_into(mut frame: &[u8], out: &mut [u8]) -> Option<usize> {
    use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};
    use std::io::Read;
    // The decoder reports zero for both an unknown and an empty content size.
    if frame.get(4)? & 0xe0 == 0 {
        return None;
    }
    let mut decoder = FrameDecoder::new();
    decoder.set_max_window_size(65536);
    decoder.init(&mut frame).ok()?;
    let len = usize::try_from(decoder.content_size()).ok()?;
    if len > out.len() {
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
        Self::read_for(Profile::Eden, wire)
    }
    pub fn read_for(profile: Profile, wire: &[u8]) -> Option<(Self, &[u8])> {
        let frame = wire.get(HEADER..)?;
        if wire[0] != 5
            || wire[1] != 1
            || wire[8] != 1
            || wire[15] != profile as u8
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

    /// Ruling 1002 C1/C5: a valid packet of `profile`'s dialect gets the destination address
    /// `to` (its port kept) and the broadcast flag `broadcast`, in place. False, and nothing
    /// changed, for anything else.
    pub fn readdress_for(profile: Profile, wire: &mut [u8], to: std::net::Ipv4Addr, broadcast: bool) -> bool {
        if Self::read_for(profile, wire).is_none() { return false; }
        wire[9..13].copy_from_slice(&to.octets());
        wire[16] = broadcast.into();
        true
    }

    pub fn encode(self, payload: &[u8], out: &mut [u8]) -> Option<usize> {
        self.encode_for(Profile::Eden, payload, out)
    }
    pub fn encode_for(self, profile: Profile, payload: &[u8], out: &mut [u8]) -> Option<usize> {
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
        packet[15] = profile as u8;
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

    #[test]
    fn bounded_asset_decode_does_not_expand_datagram_limits() {
        let block = 65536u32;
        let size = 2 * block;
        // Two RLE blocks in a frame with a 64 KiB window and a declared content size.
        let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x80, 0x30];
        frame.extend_from_slice(&size.to_le_bytes());
        for (last, value) in [(0, 11), (1, 22)] {
            frame.extend_from_slice(&((block << 3) | 2 | last).to_le_bytes()[..3]);
            frame.push(value);
        }
        let mut out = vec![0; size as usize];
        assert_eq!(decode_frame(&frame, &mut out), None);
        assert_eq!(decode_into(&frame, &mut out), Some(size as usize));
        assert!(out[..block as usize].iter().all(|&b| b == 11));
        assert!(out[block as usize..].iter().all(|&b| b == 22));
        frame.push(0);
        assert_eq!(decode_into(&frame, &mut out), None);
    }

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
    fn private_proxy_dialects() {
        let route = Route { from: "192.0.2.1:1".parse().unwrap(), to: "192.0.2.2:2".parse().unwrap(), broadcast: false };
        // Full v0.1.1 envelope and its single-segment Zstd frame for one byte.
        let eden = [5,1,192,0,2,1,0,1,1,192,0,2,2,0,2,4,0,0,0,0,10,
                    0x28,0xb5,0x2f,0xfd,0x20,1,9,0,0,42];
        let mut default = [0; 31];
        assert_eq!(route.encode(&[42], &mut default), Some(eden.len()));
        assert_eq!(default, eden);
        assert_eq!(Profile::default(), Profile::Eden);
        let mut opensmash = eden;
        opensmash[15] = 3;
        for (profile, other, expected) in [
            (Profile::Eden, Profile::OpenSmash, eden),
            (Profile::OpenSmash, Profile::Eden, opensmash),
        ] {
            let mut buf = [0;31];
            assert_eq!(route.encode_for(profile, &[42], &mut buf), Some(expected.len()));
            assert_eq!(buf, expected);
            let (decoded, frame) = Route::read_for(profile, &buf).unwrap();
            assert_eq!(decoded, route);
            let mut payload = [0];
            assert_eq!(decode_frame(frame, &mut payload), Some(1));
            assert_eq!(payload, [42]);
            assert!(Route::read_for(other, &buf).is_none());
        }
    }
    #[test]
    fn malformed_records_never_publish_a_datagram() {
        let route = Route {
            from: "192.168.1.1:99".parse().unwrap(),
            to: "192.168.1.2:101".parse().unwrap(),
            broadcast: false,
        };
        let mut wire = [0; 160];
        let end = route.encode(b"guest", &mut wire).unwrap();
        let mut scratch = [0; 48];
        for n in 0..end {
            assert!(Route::read(&wire[..n]).is_none());
        }
        for i in [0, 1, 8, 15, 16, 17, 18, 19, 20] {
            let mut bad = wire;
            bad[i] ^= 0x80;
            assert!(Route::read(&bad[..end]).is_none());
        }
        for n in 0..end - HEADER {
            assert_eq!(decode_frame(&wire[HEADER..HEADER + n], &mut scratch), None);
        }
        for declared in [0, 1, 4, 6, 47, 255] {
            let mut bad = wire;
            bad[HEADER + 5] = declared;
            assert_eq!(decode_frame(&bad[HEADER..end], &mut scratch), None);
        }
        let mut large = vec![0; MAX_UDP + 513];
        large[..end - HEADER].copy_from_slice(&wire[HEADER..end]);
        assert_eq!(decode_frame(&large, &mut scratch), None);
        let mut rng = 7u32;
        for n in 0..128 {
            for b in &mut wire[..n] {
                rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
                *b = (rng >> 24) as u8;
            }
            let _ = crate::ldn::Message::read(&wire[..n]);
            let _ = Route::read(&wire[..n]);
            assert!(decode_frame(&wire[..n], &mut scratch).is_none());
        }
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
