/// All v3 datagrams have the same bounded size, including the stateless cookie reply.
pub const PACKET_LEN: usize = mainline::EDEN_V3_PACKET_LEN;
pub type Packet = [u8; PACKET_LEN];
pub(super) type Nonce = [u8; 16];
pub(super) type Cookie = [u8; 16];

pub(super) type RoomTag = [u8; 16];

pub(super) const MAGIC: &[u8; 5] = b"EDP3\x04";
// Revision four changes routing controls only. Keep the v3 PAKE transcript.
const AUTH_DOMAIN: &[u8; 5] = b"EDP3\x03";
pub(super) const CAPABILITIES: u32 = 0;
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
        out[14..30].copy_from_slice(&self.guest);
        out[30..46].copy_from_slice(&self.host);
        out[46..62].copy_from_slice(&self.cookie);
        out[62] = self.slot;
        out[63..67].copy_from_slice(&self.guest_offer.to_be_bytes());
        out[67..BODY].copy_from_slice(&self.host_offer.to_be_bytes());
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
fn revision_four_context_has_canonical_layout() {
    let mut context = Context::fresh(3, [9; 16]);
    context.slot = PREVIOUS;
    context.guest_offer = 0x0000_0200; // Unrecognized offer remains in the transcript.
    let tag = [8; 16];
    let hello = context.packet(Message::Hello, &tag);
    assert_eq!(&hello[..6], b"EDP3\x04\x01");
    assert_eq!(&hello[71..87], &tag);
    assert_eq!(&hello[62..71], &[1, 0, 0, 2, 0, 0, 0, 0, 0]);
    assert!(Frame::parse(&hello).is_some());
    let mut padded = hello;
    padded[135] = 1;
    assert!(Frame::parse(&padded).is_none());
    let aad = context.aad(&[10; 20]);
    padded = hello;
    padded[64] ^= 8;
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
        if input.len() != PACKET_LEN || input[..5] != *MAGIC {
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
        if input[62] > PREVIOUS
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
