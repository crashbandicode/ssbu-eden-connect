//! A returning follower shares its standby leg's UDP endpoint. ENet delivers
//! ordinary packets by peer ID and session, and checks the connect ID only on
//! VERIFY_CONNECT. Give the return its own receive ID even before verification.
use rusty_enet::{PacketReceived, Socket, SocketOptions, MTU_MAX};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Leg {
    Room,
    Standby,
    Return,
}

/// Also the room server's socket, with `Leg::Room`: every datagram passes unchanged, and
/// the server and the client share one compiled ENet host.
pub(crate) struct ClientSocket<S> {
    pub(crate) inner: S,
    pub(crate) leg: Leg,
}

// The sole local ENet peer is slot zero. The standby advertises zero as usual.
// A returning CONNECT advertises one. Its successor echoes that ID in *every*
// datagram to the follower; the successor's own receive ID is independent.
const PEER_MASK: u16 = rusty_enet::consts::PROTOCOL_MAXIMUM_PEER_ID as u16;
const RETURN_PEER: u16 = 1;

impl<S: Socket> Socket for ClientSocket<S> {
    type Address = S::Address;
    type Error = S::Error;

    fn init(&mut self, options: SocketOptions) -> Result<(), S::Error> {
        self.inner.init(options)
    }

    fn send(&mut self, to: S::Address, bytes: &[u8]) -> Result<usize, S::Error> {
        if self.leg != Leg::Room && bytes.starts_with(&[0x8f, 0xff]) {
            // The one-peer host has no checksum or compression. Its reliable
            // CONNECT is a timestamped header followed by the 48-byte command.
            let Ok(mut connect) = <[u8; 52]>::try_from(bytes) else {
                return Ok(0);
            };
            if connect[4..6] != [0x82, 0xff] || connect[8..10] != [0, 0] {
                return Ok(0);
            }
            // ENet advances each proposed session modulo four, skipping the
            // previous value at the server if necessary. Standby therefore
            // gets 0/1 and return gets 2/3, even if the server reuses its slot.
            // An old ACK must not complete the new handshake at the successor.
            let previous = if self.leg == Leg::Return {
                connect[8..10].copy_from_slice(&RETURN_PEER.to_be_bytes());
                1
            } else {
                3
            };
            connect[10..12].fill(previous);
            return self.inner.send(to, &connect);
        }
        self.inner.send(to, bytes)
    }

    fn receive(
        &mut self,
        buf: &mut [u8; MTU_MAX],
    ) -> Result<Option<(S::Address, PacketReceived)>, S::Error> {
        let packet = self.inner.receive(buf)?;
        if self.leg != Leg::Return {
            return Ok(packet);
        }
        let Some((from, PacketReceived::Complete(n))) = packet else {
            return Ok(packet);
        };
        if n >= 2 && n <= buf.len() {
            let header = u16::from_be_bytes([buf[0], buf[1]]);
            if header & PEER_MASK == RETURN_PEER {
                buf[..2].copy_from_slice(&(header & !PEER_MASK).to_be_bytes());
                return Ok(Some((from, PacketReceived::Complete(n))));
            }
        }
        Ok(Some((from, PacketReceived::Partial)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::pairs::standby::tests::{wires, Wire};
    use rusty_enet::{Event, Host, HostSettings, Packet, PeerID};
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn host<S: Socket>(socket: S, peers: usize, seed: u32) -> Host<S> {
        Host::new(
            socket,
            HostSettings {
                peer_limit: peers,
                seed: Some(seed),
                ..Default::default()
            },
        )
        .unwrap()
    }

    fn take(wire: &mut Wire) -> Vec<u8> {
        let mut buf = [0; MTU_MAX];
        let Some((_, PacketReceived::Complete(n))) = wire.receive(&mut buf).unwrap() else {
            panic!("expected a complete ENet datagram")
        };
        buf[..n].to_vec()
    }

    #[test]
    fn late_standby_handshake_and_greeting_cannot_drive_the_return() {
        let follower = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 21001);
        let successor = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 21002);
        for keep_server in [true, false] {
            let [mut fw, mut sw]: [Wire; 2] =
                wires(&[(follower, &[successor]), (successor, &[follower])])
                    .try_into()
                    .ok()
                    .unwrap();
            let mut candidate = host(sw.clone(), 2, 13);
            let mut old = host(
                ClientSocket {
                    inner: fw.clone(),
                    leg: Leg::Standby,
                },
                1,
                10,
            );
            old.connect(successor, 2, 0).unwrap();
            old.flush();
            candidate.service().unwrap();
            candidate.flush();
            let old_verify = take(&mut fw);
            sw.send(follower, &old_verify).unwrap();
            old.service().unwrap();
            old.flush();
            let old_ack = take(&mut sw);
            fw.send(successor, &old_ack).unwrap();
            for _ in 0..6 {
                candidate.service().unwrap();
                old.service().unwrap();
            }
            candidate
                .peer_mut(PeerID(0))
                .send(0, &Packet::reliable(&b"old"[..]))
                .unwrap();
            candidate.flush();
            let old_greeting = take(&mut fw);

            let mut room = if keep_server {
                candidate
            } else {
                host(sw.clone(), 2, 17)
            };
            let mut back = host(
                ClientSocket {
                    inner: fw.clone(),
                    leg: Leg::Return,
                },
                1,
                11,
            );
            back.connect(successor, 2, 0).unwrap();
            drop(old);
            sw.send(follower, &old_verify).unwrap();
            assert!(back.service().unwrap().is_none());
            back.flush();
            room.service().unwrap();
            room.flush();
            let new_verify = take(&mut fw);
            // The return cannot ACK this VERIFY yet. Even a fresh successor
            // reusing slot zero must wait for the actual returning follower.
            fw.send(successor, &old_ack).unwrap();
            assert!(room.service().unwrap().is_none());
            sw.send(follower, &new_verify).unwrap();
            assert!(matches!(
                back.service().unwrap(),
                Some(Event::Connect { .. })
            ));
            back.flush();
            let Some(Event::Connect { peer, .. }) = room.service().unwrap() else {
                panic!("the new ACK must complete the return")
            };
            sw.send(follower, &old_greeting).unwrap();
            peer.send(0, &Packet::reliable(&b"new"[..])).unwrap();
            room.flush();
            assert!(
                matches!(back.service().unwrap(), Some(Event::Receive { packet, .. }) if packet.data() == b"new")
            );
        }
    }
}
