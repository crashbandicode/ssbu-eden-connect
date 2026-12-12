//! Bounded game-to-worker handoff. The worker never takes the game's producer lock.
use crate::{
    datagram::Tag,
    proxy::{Route, MAX_UDP},
};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};

const CLASSES: [(usize, usize); 3] = [(128, 256), (1472, 64), (MAX_UDP, 2)];

struct Frame {
    bytes: Box<[u8]>,
    class: usize,
    len: usize,
    route: Route,
    tag: Tag,
}

pub struct Writer {
    free: [Receiver<Box<[u8]>>; 3],
    ready: SyncSender<Frame>,
}

pub struct Reader {
    recycle: [SyncSender<Box<[u8]>>; 3],
    ready: Receiver<Frame>,
}

pub fn channel() -> (Writer, Reader) {
    let (ready, frames) = sync_channel(CLASSES.iter().map(|(_, count)| count).sum());
    let pools = CLASSES.map(|(size, count)| {
        let (tx, rx) = sync_channel(count);
        for _ in 0..count {
            tx.try_send(vec![0; size].into_boxed_slice()).unwrap();
        }
        (tx, rx)
    });
    let [(a, x), (b, y), (c, z)] = pools;
    (
        Writer {
            free: [x, y, z],
            ready,
        },
        Reader {
            recycle: [a, b, c],
            ready: frames,
        },
    )
}

impl Writer {
    pub fn send(&mut self, tag: Tag, route: Route, data: &[u8]) -> bool {
        for (class, (size, _)) in CLASSES.iter().enumerate() {
            if data.len() > *size {
                continue;
            }
            if let Ok(mut bytes) = self.free[class].try_recv() {
                bytes[..data.len()].copy_from_slice(data);
                // One descriptor for every pooled buffer, including this one.
                return self
                    .ready
                    .try_send(Frame {
                        bytes,
                        class,
                        len: data.len(),
                        route,
                        tag,
                    })
                    .is_ok();
            }
        }
        false
    }
}

impl Reader {
    /// An old generation is consumed and recycled but never put on the wire.
    pub fn next(&mut self, epoch: u64, generation: u64, wire: &mut [u8]) -> Option<Option<usize>> {
        let frame = self.ready.try_recv().ok()?;
        let n = if (frame.tag.session, frame.tag.generation) == (epoch, generation) {
            frame.route.encode(&frame.bytes[..frame.len], wire)
        } else {
            None
        };
        let _ = self.recycle[frame.class].try_send(frame.bytes);
        Some(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{datagram::Plane, proxy::decode_frame};
    #[test]
    fn receive_lock_cannot_refuse_writes_and_reused_descriptor_drops_old_frames() {
        let (mut writer, mut reader) = channel();
        let lock = std::sync::Mutex::new(Plane::default());
        let mut plane = lock.lock().unwrap();
        let tag = plane.open(1, 2).unwrap();
        let route = Route {
            from: "192.168.1.2:12345".parse().unwrap(),
            to: "192.168.1.1:12345".parse().unwrap(),
            broadcast: false,
        };
        for i in 0..256 {
            assert!(writer.send(tag, route, &[i as u8; 80]));
        }
        assert!(writer.send(tag, route, &[42; 1456]));
        let mut wire = vec![0; MAX_UDP + 40];
        let mut decoded = vec![0; MAX_UDP];
        for (i, len) in (0..256).map(|i| (i as u8, 80)).chain([(42, 1456)]) {
            let n = reader
                .next(tag.session, tag.generation, &mut wire)
                .unwrap()
                .unwrap();
            let (got, frame) = Route::read(&wire[..n]).unwrap();
            assert_eq!(got, route);
            assert_eq!(decode_frame(frame, &mut decoded), Some(len));
            assert!(decoded[..len].iter().all(|b| *b == i));
        }
        assert!(writer.send(tag, route, b"retired"));
        assert!(plane.close(tag));
        let replacement = plane.open(1, 2).unwrap();
        assert_eq!(
            reader.next(1, replacement.generation, &mut wire),
            Some(None)
        );
        assert_eq!(reader.next(1, replacement.generation, &mut wire), None);
        let big = vec![0; MAX_UDP];
        assert!(writer.send(replacement, route, &big));
        assert!(writer.send(replacement, route, &big));
        assert!(!writer.send(replacement, route, &big));
        assert!(reader
            .next(1, replacement.generation, &mut wire)
            .unwrap()
            .is_some());
        assert!(writer.send(replacement, route, &big));
    }
}
