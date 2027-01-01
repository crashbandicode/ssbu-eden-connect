use super::roster_limits::{MAX_ROOM_CAPACITY, MIN_ROOM_CAPACITY};

/// All v3 datagrams have the same bounded size, including the stateless cookie reply.
pub const PACKET_LEN: usize = mainline::EDEN_V3_PACKET_LEN;
pub type Packet = [u8; PACKET_LEN];
pub(super) type Nonce = [u8; 16];
pub(super) type Cookie = [u8; 16];
pub(super) type JoinGroup = [u8; 8];

pub(super) fn join_group(nonce: Nonce) -> JoinGroup {
    nonce[..8].try_into().expect("fixed nonce")
}

pub(super) type RoomTag = [u8; 16];

pub(super) const MAGIC: &[u8; 5] = b"EDP3\x06";
// Bind the wire revision and both offers into the authenticated transcript.
const AUTH_DOMAIN: &[u8; 5] = MAGIC;
pub(super) const CAPABILITIES: u32 = 1 << 8;
pub(super) const LOCAL_ENDPOINT_REPORT: u32 = 1;
pub(super) const ROOM_ROUTING: u32 = 1 << 2;
pub(super) const CREATOR_LINKS: u32 = 1 << 3;
pub(super) const MEMBER_ADMISSION: u32 = 1 << 4;
/// 0.3.4: this player could hold a room of eight as its host. A claim for the creator's choice of a successor; the
/// creator does not answer it, and one that does not know the bit ignores it.
pub(super) const HOSTS_EIGHT: u32 = 1 << 5;
/// 0.3.4: this player follows or takes a room more than once in one stay. A claim like `HOSTS_EIGHT`. A host that
/// itself took the room over hands it on only when everybody who stays said so.
pub(super) const MOVES_AGAIN: u32 = 1 << 6;
/// What a join says about its player's later part in a change of the host. It stays with the seat.
pub(super) const CLAIMS: u32 = HOSTS_EIGHT | MOVES_AGAIN;
pub(super) const OPTIONAL_OFFER: u32 =
    LOCAL_ENDPOINT_REPORT | ROOM_ROUTING | CREATOR_LINKS | MEMBER_ADMISSION | CLAIMS;

impl Context {
    pub fn room_routing(self) -> bool {
        self.guest_offer & self.host_offer & ROOM_ROUTING != 0
    }

    pub fn creator_links(self) -> bool {
        self.room_routing() && self.guest_offer & self.host_offer & CREATOR_LINKS != 0
    }

    pub fn member_admission(self) -> bool {
        self.guest_offer & self.host_offer & MEMBER_ADMISSION != 0
    }

    pub(super) fn claims(self) -> u32 {
        self.guest_offer & CLAIMS
    }

    pub fn local_endpoint_report(self) -> bool {
        self.guest_offer & self.host_offer & LOCAL_ENDPOINT_REPORT != 0
    }
}

pub(super) fn capacity(offer: u32) -> Option<u8> {
    let count = ((offer >> 16) & 15) as u8;
    (offer & 0xfff0_ff00 == CAPABILITIES
        && (MIN_ROOM_CAPACITY..=MAX_ROOM_CAPACITY).contains(&count)).then_some(count)
}
const BODY: usize = 71;
pub(super) const CURRENT: u8 = 0;
pub(super) const PREVIOUS: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Message {
    Hello = 1,
    Challenge,
    GuestShare,
    HostShare,
    GuestConfirm,
    HostConfirm,
    Ready,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Context {
    pub epoch: u64,
    pub guest: Nonce,
    pub host: Nonce,
    pub cookie: Cookie,
    pub slot: u8,
    pub guest_offer: u32,
    pub host_offer: u32,
}

impl Context {
    pub fn fresh(epoch: u64, guest: Nonce) -> Self {
        Self {
            epoch,
            guest,
            host: [0; 16],
            cookie: [0; 16],
            slot: CURRENT,
            guest_offer: CAPABILITIES,
            host_offer: 0,
        }
    }

    pub fn packet(self, kind: Message, body: &[u8]) -> Packet {
        let mut out = [0; PACKET_LEN];
        out[..5].copy_from_slice(MAGIC);
        out[5] = kind as u8;
        out[6..14].copy_from_slice(&self.epoch.to_be_bytes());
        if kind != Message::Ready {
            out[14..30].copy_from_slice(&self.guest);
            out[30..46].copy_from_slice(&self.host);
            out[46..62].copy_from_slice(&self.cookie);
            out[62] = self.slot;
            out[63..67].copy_from_slice(&self.guest_offer.to_be_bytes());
            out[67..BODY].copy_from_slice(&self.host_offer.to_be_bytes());
        }
        out[BODY..BODY + body.len()].copy_from_slice(body);
        out
    }

    pub fn aad(self, host_main_id: &[u8; 20]) -> [u8; 90] {
        let mut out = [0; 90];
        out[..5].copy_from_slice(AUTH_DOMAIN);
        out[5] = self.slot;
        out[6..10].copy_from_slice(&self.guest_offer.to_be_bytes());
        out[10..14].copy_from_slice(&self.host_offer.to_be_bytes());
        out[14..22].copy_from_slice(&self.epoch.to_be_bytes());
        out[22..42].copy_from_slice(host_main_id);
        out[42..58].copy_from_slice(&self.guest);
        out[58..74].copy_from_slice(&self.host);
        out[74..].copy_from_slice(&self.cookie);
        out
    }
}

#[cfg(test)]
#[test]
fn persistent_offers_require_valid_capacity_and_known_required_bits() {
    let offer = CAPABILITIES | (4 << 16);
    assert_eq!(capacity(offer | 1), Some(4));
    for invalid in [0, CAPABILITIES, 4 << 16, offer | 0x200, offer | (1 << 20),
                    CAPABILITIES | (1 << 16), CAPABILITIES | (9 << 16)] {
        assert!(capacity(invalid).is_none());
    }
}

#[test]
fn revision_six_context_has_canonical_layout() {
    let mut context = Context::fresh(3, [9; 16]);
    context.slot = PREVIOUS;
    context.guest_offer = CAPABILITIES | 2; // Optional bits remain in the transcript.
    let tag = [8; 16];
    let hello = context.packet(Message::Hello, &tag);
    assert_eq!(&hello[..6], b"EDP3\x06\x01");
    assert_eq!(&hello[71..87], &tag);
    assert_eq!(&hello[62..71], &[1, 0, 0, 1, 2, 0, 0, 0, 0]);
    assert!(Frame::parse(&hello).is_some());
    let mut padded = hello;
    padded[135] = 1;
    assert!(Frame::parse(&padded).is_none());
    let aad = context.aad(&[10; 20]);
    padded = hello;
    padded[66] ^= 8;
    let tampered = Frame::parse(&padded).unwrap().context;
    assert_ne!(aad, tampered.aad(&[10; 20]));
    let mut ready = Context::fresh(3, [0; 16]).packet(Message::Ready, &tag);
    assert!(Frame::parse(&ready).is_some());
    ready[62] = PREVIOUS;
    assert!(Frame::parse(&ready).is_none());
}

pub(super) struct Frame<'a> {
    pub kind: Message,
    pub context: Context,
    pub body: &'a [u8],
}

impl<'a> Frame<'a> {
    pub fn parse(input: &'a [u8]) -> Option<Self> {
        Self::parse_revision(input, MAGIC[4], CAPABILITIES)
    }

    // Only the previous released secure format can plausibly share this
    // invitation's discovery records. These frames are never authenticated.
    pub fn previous_hint(input: &'a [u8]) -> Option<Self> {
        let frame = Self::parse_revision(input, 5, CAPABILITIES)
            .or_else(|| Self::parse_revision(input, 4, 0))?;
        matches!(frame.kind, Message::Hello | Message::Ready).then_some(frame)
    }

    fn parse_revision(input: &'a [u8], revision: u8, required: u32) -> Option<Self> {
        if input.len() != PACKET_LEN || !input.starts_with(b"EDP3")
            || input[4] != revision
        {
            return None;
        }
        let (kind, body_len) = match input[5] {
            1 => (Message::Hello, 16),
            2 => (Message::Challenge, 16),
            3 => (Message::GuestShare, 65),
            4 => (Message::HostShare, 65),
            5 => (Message::GuestConfirm, 32),
            6 => (Message::HostConfirm, 32),
            7 => (Message::Ready, 16),
            _ => return None,
        };
        let guest_offer = u32::from_be_bytes(input[63..67].try_into().ok()?);
        if input[62] > PREVIOUS
            || (kind != Message::Ready && guest_offer & 0xffff_ff00 != required)
            || input[BODY + body_len..].iter().any(|&byte| byte != 0)
            || (body_len == 65 && input[BODY] != 4)
            || (kind == Message::Hello
                && (input[30..62].iter().any(|&byte| byte != 0)
                    || input[67..BODY].iter().any(|&byte| byte != 0)))
            || (kind == Message::Ready && input[14..BODY].iter().any(|&byte| byte != 0))
        {
            return None;
        }
        Some(Self {
            kind,
            context: Context {
                epoch: u64::from_be_bytes(input[6..14].try_into().ok()?),
                guest: input[14..30].try_into().ok()?,
                host: input[30..46].try_into().ok()?,
                cookie: input[46..62].try_into().ok()?,
                slot: input[62],
                guest_offer: u32::from_be_bytes(input[63..67].try_into().ok()?),
                host_offer: u32::from_be_bytes(input[67..BODY].try_into().ok()?),
            },
            body: &input[BODY..BODY + body_len],
        })
    }
}

/// A previous released guest classifies this stateless marker as an update
/// hint before attempting authentication. It has no usable cookie or body.
pub(super) fn previous_update(hello: &Frame<'_>) -> Packet {
    let mut packet = [0; PACKET_LEN];
    packet[..6].copy_from_slice(b"EDP3\x03\x02");
    packet[6..14].copy_from_slice(&hello.context.epoch.to_be_bytes());
    packet[14..30].copy_from_slice(&hello.context.guest);
    packet
}
