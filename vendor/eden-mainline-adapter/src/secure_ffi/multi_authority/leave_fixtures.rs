//! Strict Leave through the same adapters and ordered carriers as an Eden caller.

use std::{
    mem::MaybeUninit,
    net::{Ipv4Addr, SocketAddrV4, UdpSocket},
    sync::Arc,
};

use super::*;
use crate::secure::{
    TransferPolicy,
    authority_control::{
        LEASE_CERTIFICATE, LEASE_VOTE, PAYLOAD_MAX, PLANNED_INSTALLED, PLANNED_PREPARE,
        PLANNED_RETIRE, REACHABILITY_COLLECTION, REACHABILITY_REPORT, REQUEST, SUCCESSOR_ATTACHED,
        TRANSITION_CERTIFICATE, TRANSITION_PROPOSAL, TRANSITION_VOTE,
    },
    member_control::Roster,
    pair_session::{PAIR_OVERHEAD, PairPacket},
    pairs::{PairIdentity, Transport},
    private_transfer_fixture::{
        FIXTURE_UTC_MS as UTC, PrivateRoom, admission_dispatch_allowed, publish_for_leave_fixture,
    },
    recertification_fixture::{admit_voter, exchange_certification, sync_live_cohort},
};
use crate::secure_ffi::{
    Handle, SecureConfig, VERSION, eden_room_v3_stop,
    multi_authority_control::{
        eden_room_m3_authority_encode, eden_room_m3_control_open, eden_room_m3_control_seal,
        eden_room_m3_lease_reference, eden_room_m3_transition_reference,
    },
    multi_pair::{
        eden_room_m2_open_packet, eden_room_m3_pair_seal, eden_room_m3b_pair_begin,
        eden_room_m3b_pair_drained, eden_room_m3b_pair_install, eden_room_m3b_pair_marker,
        eden_room_m3b_pair_marker_queued, eden_room_m3b_pair_receive_marker,
        eden_room_m3b_shadow_boundary,
    },
};

unsafe extern "C" fn fill_fixture(_: *mut c_void, out: *mut u8, len: usize) -> u32 {
    // The fixture supplies writable storage for this call from the adapter.
    unsafe { slice::from_raw_parts_mut(out, len) }.fill(79);
    OK
}

unsafe extern "C" fn send_loopback(
    context: *mut c_void,
    to: Endpoint,
    bytes: *const u8,
    len: usize,
) -> u32 {
    // The successor handle is dropped before the caller-owned socket.
    let socket = unsafe { &*context.cast::<UdpSocket>() };
    let to: SocketAddrV4 = to.into();
    let bytes = unsafe { slice::from_raw_parts(bytes, len) };
    if to.ip().is_loopback() && socket.send_to(bytes, to).is_ok() {
        OK
    } else {
        IO_ERROR
    }
}

struct FixtureHost(*mut c_void);

impl FixtureHost {
    fn wrap(room: Box<SecureRendezvous>) -> Self {
        Self(
            Box::into_raw(Box::new(Handle {
                retired_marks: Default::default(),
                room: Some(room),
                replay: None,
                entropy: fill_fixture,
                entropy_context: ptr::null_mut(),
                poisoned: false,
                ingress: None,
                guest: None,
            }))
            .cast(),
        )
    }

    fn room(&mut self) -> &mut SecureRendezvous {
        // FixtureHost owns the Handle until Drop.
        unsafe { &mut *self.0.cast::<Handle>() }
            .room
            .as_deref_mut()
            .unwrap()
    }
}

impl Drop for FixtureHost {
    fn drop(&mut self) {
        if !self.0.is_null() {
            assert_eq!(unsafe { eden_room_v3_stop(&mut self.0) }, OK);
        }
    }
}

fn encode(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut payload = [0; PAYLOAD_MAX];
    let mut len = 0;
    assert_eq!(
        unsafe {
            eden_room_m3_authority_encode(kind, body.as_ptr(), body.len(), &mut payload, &mut len)
        },
        OK
    );
    payload[..len].to_vec()
}

fn control_seal(send: &mut MemberControl, payload: &[u8]) -> Vec<u8> {
    let mut wire = [0; PAYLOAD_MAX + CONTROL_OVERHEAD];
    let mut len = 0;
    assert_eq!(
        unsafe {
            eden_room_m3_control_seal(send, payload.as_ptr(), payload.len(), &mut wire, &mut len)
        },
        OK
    );
    wire[..len].to_vec()
}

fn control_open(recv: &mut MemberControl, wire: &[u8], kind: u8) -> Vec<u8> {
    let mut payload = [0; PAYLOAD_MAX];
    let mut len = 0;
    assert_eq!(
        unsafe {
            eden_room_m3_control_open(recv, wire.as_ptr(), wire.len(), &mut payload, &mut len)
        },
        OK
    );
    let message = crate::secure::authority_control::Message::decode(&payload[..len]).unwrap();
    assert_eq!(message.kind(), kind);
    message.body().to_vec()
}

fn control_exchange(
    send: &mut MemberControl,
    recv: &mut MemberControl,
    kind: u8,
    body: &[u8],
) -> Vec<u8> {
    control_open(recv, &control_seal(send, &encode(kind, body)), kind)
}

fn pair_exchange(
    send: &mut PairSession,
    recv: &mut PairSession,
    [source, destination]: [SocketAddrV4; 2],
    kind: u8,
    body: &[u8],
) -> Vec<u8> {
    let payload = encode(kind, body);
    let mut wire = [0; PAIR_OVERHEAD + PAYLOAD_MAX];
    let mut result = MaybeUninit::uninit();
    assert_eq!(
        unsafe {
            eden_room_m3_pair_seal(
                send,
                payload.as_ptr(),
                payload.len(),
                wire.as_mut_ptr(),
                wire.len(),
                result.as_mut_ptr(),
            )
        },
        OK
    );
    // The ABI selects the carrier. A forced direct receive must never hide a hub result.
    let sent = unsafe { result.assume_init_ref() }.leave_fixture_result();
    assert_eq!(sent.0, 1);
    assert_eq!(sent.1, PAIR_OVERHEAD + payload.len());
    assert!(sent.2 == destination);
    let mut opened = [0; PAYLOAD_MAX];
    assert_eq!(
        unsafe {
            eden_room_m2_open_packet(
                recv,
                &source.into(),
                wire.as_ptr(),
                sent.1,
                opened.as_mut_ptr(),
                opened.len(),
                result.as_mut_ptr(),
            )
        },
        OK
    );
    let received = unsafe { result.assume_init_ref() }.leave_fixture_result();
    assert_eq!(received.0, 6);
    assert_eq!(received.1, payload.len());
    let message =
        crate::secure::authority_control::Message::decode(&opened[..received.1]).unwrap();
    assert_eq!(message.kind(), kind);
    message.body().to_vec()
}

fn prove_pair(pairs: &mut [PairSession; 2], endpoints: [SocketAddrV4; 2], now: u64) {
    let [b, c] = pairs;
    let first = b.probe(now).unwrap();
    let reply = c
        .receive_probe(endpoints[0], &first, now)
        .unwrap()
        .reply
        .unwrap();
    let confirm = b
        .receive_probe(endpoints[1], &reply, now)
        .unwrap()
        .reply
        .unwrap();
    let finish = c
        .receive_probe(endpoints[0], &confirm, now)
        .unwrap()
        .reply
        .unwrap();
    b.receive_probe(endpoints[1], &finish, now).unwrap();
    switch_pair(b, c);
    switch_pair(c, b);
}

fn switch_pair(send: &mut PairSession, recv: &mut PairSession) {
    let mut wire = [0; PAIR_OVERHEAD + 32];
    let mut opened = [0; 32];
    let len = send.offer_direct(&mut wire).unwrap();
    let PairPacket::AcceptedOffer(offer) = recv
        .open(Transport::Hub, &wire[..len], &mut opened)
        .unwrap()
    else {
        panic!("expected a direct offer");
    };
    let len = recv.acknowledge_direct(offer, &mut wire).unwrap();
    assert_eq!(
        send.open(Transport::Hub, &wire[..len], &mut opened),
        Some(PairPacket::DirectActive)
    );
}

fn send_markers(pairs: &mut [PairSession; 2], retained: &[Box<RetainedPairs>; 2]) -> [u8; 32] {
    let [b, c] = pairs;
    assert_eq!(unsafe { eden_room_m3b_pair_begin(b, &*retained[0]) }, OK);
    assert_eq!(unsafe { eden_room_m3b_pair_begin(c, &*retained[1]) }, OK);
    let mark = |send: &mut PairSession, recv: &mut PairSession| {
        let mut wire = [0; PAIR_OVERHEAD + 8];
        assert_eq!(unsafe { eden_room_m3b_pair_marker(send, &mut wire) }, OK);
        assert_eq!(unsafe { eden_room_m3b_pair_marker_queued(send, &wire) }, OK);
        assert_eq!(
            unsafe { eden_room_m3b_pair_receive_marker(recv, &wire) },
            OK
        );
    };
    for _ in 0..2 {
        mark(b, c);
        mark(c, b);
    }
    assert_eq!(unsafe { eden_room_m3b_pair_drained(b) }, OK);
    assert_eq!(unsafe { eden_room_m3b_pair_drained(c) }, OK);
    let mut left = [0; 32];
    let mut right = [0; 32];
    assert_eq!(
        unsafe {
            eden_room_m3b_shadow_boundary(&*retained[0], [ptr::from_ref(b)].as_ptr(), 1, &mut left)
        },
        OK
    );
    assert_eq!(
        unsafe {
            eden_room_m3b_shadow_boundary(&*retained[1], [ptr::from_ref(c)].as_ptr(), 1, &mut right)
        },
        OK
    );
    assert!(left == right && left != [0; 32]);
    left
}

fn shadow_phase_exchange(shadows: &mut [Box<ShadowControl>; 2], phase: u32, boundary: &[u8; 32]) {
    let [b, c] = shadows;
    let send = |send: &mut ShadowControl, recv: &mut ShadowControl| {
        let mut wire = [0; SHADOW_FRAME_BYTES];
        assert_eq!(
            unsafe { eden_room_m3b_shadow_seal(send, phase, boundary, &mut wire) },
            OK
        );
        assert_eq!(unsafe { eden_room_m3b_shadow_queued(send, phase) }, OK);
        assert_eq!(
            unsafe { eden_room_m3b_shadow_open(recv, phase, boundary, &wire) },
            OK
        );
    };
    send(b, c);
    send(c, b);
    assert_eq!(unsafe { eden_room_m3b_shadow_confirmed(&**b, phase) }, OK);
    assert_eq!(unsafe { eden_room_m3b_shadow_confirmed(&**c, phase) }, OK);
}

fn same_roster(a: &AuthorityRoster, b: &AuthorityRoster) -> bool {
    a.scope() == b.scope()
        && a.voters()
            .map(|key| (key.member, key.verification_key))
            .eq(b.voters().map(|key| (key.member, key.verification_key)))
}

fn ballot_ref_body(reference: &[u8; 32], ballot: &[u8; BALLOT_BYTES]) -> Vec<u8> {
    [reference.as_slice(), ballot].concat()
}

fn certificate_body(
    reference: &[u8; 32],
    half: Option<u8>,
    ballots: &[[u8; BALLOT_BYTES]],
) -> Vec<u8> {
    let mut canonical = ballots.to_vec();
    canonical.sort_by_key(|wire| <[u8; 16]>::try_from(&wire[..16]).unwrap());
    let mut body = reference.to_vec();
    body.extend(half);
    body.push(u8::try_from(canonical.len()).unwrap());
    body.extend_from_slice(canonical.as_flattened());
    body
}

fn read_certificate<const COUNT: usize>(
    body: &[u8],
    reference: &[u8; 32],
    half: Option<u8>,
) -> [[u8; BALLOT_BYTES]; COUNT] {
    let (digest, rest) = body.split_at(32);
    assert!(digest == reference);
    let rest = if let Some(half) = half {
        assert_eq!(rest[0], half);
        &rest[1..]
    } else {
        rest
    };
    assert_eq!(usize::from(rest[0]), COUNT);
    let (records, extra) = rest[1..].as_chunks::<BALLOT_BYTES>();
    assert!(extra.is_empty());
    records
        .try_into()
        .unwrap_or_else(|_| panic!("unexpected certificate vote count"))
}

#[test]
fn strict_leave_attaches_follower_via_old_control_then_direct_pair() {
    strict_leave(true);
}

#[test]
fn strict_leave_without_required_pair_proof_cancels_and_keeps_room() {
    strict_leave(false);
}

fn strict_leave(prove_direct: bool) {
    let mut source = PrivateRoom::new(4, TransferPolicy::Strict);
    publish_for_leave_fixture(&mut source.worker, 0);
    let first = 100;
    let second = if cfg!(target_os = "linux") {
        120
    } else {
        10_100
    };
    let now = second + 100;
    let mut b = admit_voter(&mut source.worker, (UTC + first, first), 14);
    let mut c = admit_voter(&mut source.worker, (UTC + second, second), 15);
    let mut members = [&mut b, &mut c];
    let live = sync_live_cohort(&source.worker, &source.voter, &mut members);
    exchange_certification(
        &mut source.worker,
        &mut source.voter,
        &mut members,
        None,
        second + 1,
    );
    assert!(same_roster(
        source.worker.current_certification().unwrap(),
        &live
    ));
    source.set_time(now);
    let PrivateRoom { worker, mut voter } = source;
    let mut old_host = FixtureHost::wrap(worker);
    let (room, generation) = live.scope();
    let term = b.member.grant().coordinator_generation;
    let [b_id, c_id] = [b.voter.identity().member, c.voter.identity().member];
    let survivors = AuthorityRoster::new(
        room,
        generation + 1,
        &[b.voter.identity(), c.voter.identity()],
    )
    .unwrap();
    let mut members = [[0; 16]; 8];
    for (slot, member) in members.iter_mut().zip(live.voters().map(|key| key.member)) {
        *slot = member;
    }
    let roster = Roster::new(generation, voter.identity().member, members).unwrap();
    let roster_info = RosterInfo::from(roster);
    let context = Collection {
        room,
        term,
        roster_generation: generation,
        nonce: [24; 16],
    };
    assert_eq!(
        unsafe { eden_room_m3b_freeze_collection(old_host.0, &context.nonce, now) },
        OK
    );
    assert!(!admission_dispatch_allowed(old_host.room(), now));
    for guest in [&mut b, &mut c] {
        let mut wire = [0; PLANNED_VOTER_ROSTER_FRAME_LEN];
        assert_eq!(
            unsafe {
                eden_room_m3b_seal_planned_voter_roster(
                    old_host.0,
                    &mut *guest.host,
                    &live,
                    &voter,
                    now,
                    &mut wire,
                )
            },
            OK
        );
        let received = guest.member.open_voter_roster(&guest.voter, &wire).unwrap();
        assert!(same_roster(&received, &live));
    }
    let snapshots = [&mut b, &mut c].map(|guest| {
        let mut wire = [0; SNAPSHOT_FRAME_LEN];
        assert_eq!(
            unsafe {
                eden_room_m3_seal_snapshot(old_host.0, &mut *guest.host, UTC + now, now, &mut wire)
            },
            OK
        );
        let mut snapshot = ptr::null_mut();
        assert_eq!(
            unsafe { eden_room_m3_open_snapshot(&mut *guest.member, &wire, &mut snapshot) },
            OK
        );
        // The opener returns one owned snapshot on success.
        unsafe { Box::from_raw(snapshot) }
    });
    let mut reports = ptr::null_mut();
    let context_bytes = context.encode();
    assert_eq!(
        unsafe { eden_room_m3b_collection_start(&context_bytes, &roster_info, &mut reports) },
        OK
    );
    let reports = unsafe { Box::from_raw(reports) };
    let mut reports = reports;
    for guest in [&mut b, &mut c] {
        let request = control_exchange(
            &mut guest.host,
            &mut guest.member,
            REACHABILITY_COLLECTION,
            &context_bytes,
        );
        let request = request
            .try_into()
            .unwrap_or_else(|_| panic!("unexpected collection length"));
        let mut response = [0; REPORT_BYTES];
        assert_eq!(
            unsafe {
                eden_room_m3b_collect_report(
                    &request,
                    &roster_info,
                    &guest.voter.identity().member,
                    ptr::null(),
                    0,
                    now + 1,
                    &mut response,
                )
            },
            OK
        );
        let wire = control_seal(&mut guest.member, &encode(REACHABILITY_REPORT, &response));
        assert_eq!(
            unsafe {
                eden_room_m3b_collection_accept(
                    &mut *reports,
                    &mut *guest.host,
                    wire.as_ptr(),
                    wire.len(),
                )
            },
            OK
        );
    }
    let mut manifest = [0; MANIFEST_BYTES];
    let mut plan = MaybeUninit::uninit();
    let eligible = 1 << roster.members().binary_search(&b_id).unwrap();
    assert_eq!(
        unsafe {
            eden_room_m3b_manifest_seal(
                old_host.0,
                &*reports,
                &live,
                &live,
                &survivors,
                eligible,
                0,
                &mut manifest,
                plan.as_mut_ptr(),
            )
        },
        OK
    );
    let plan = unsafe { plan.assume_init() };
    assert!(plan.candidate == b_id);
    let mut prepared = [0; PREPARATION_BYTES];
    assert_eq!(
        unsafe { eden_room_m3b_prepare(old_host.0, &plan, &voter, now + 2, &mut prepared) },
        OK
    );
    let body = [manifest.as_slice(), &prepared].concat();
    let recipient_plans = [&mut b, &mut c]
        .into_iter()
        .zip(&snapshots)
        .map(|(guest, snapshot)| {
            let prepare =
                control_exchange(&mut guest.host, &mut guest.member, PLANNED_PREPARE, &body);
            let prepare = prepare
                .try_into()
                .unwrap_or_else(|_| panic!("unexpected Prepare length"));
            let mut received = MaybeUninit::uninit();
            let mut receipt = [0; PREPARATION_BYTES];
            assert_eq!(
                unsafe {
                    eden_room_m3b_manifest_open(
                        &prepare,
                        &**snapshot,
                        &roster_info,
                        &live,
                        &live,
                        &survivors,
                        0,
                        received.as_mut_ptr(),
                        &mut receipt,
                    )
                },
                OK
            );
            assert!(prepared == receipt);
            unsafe { received.assume_init() }
        })
        .collect::<Vec<_>>();

    let sockets = [(); 2].map(|()| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
    let endpoints = sockets
        .each_ref()
        .map(|socket| match socket.local_addr().unwrap() {
            std::net::SocketAddr::V4(endpoint) => endpoint,
            _ => panic!("loopback must be IPv4"),
        });
    let mut pair_members = [b_id, c_id];
    pair_members.sort_unstable();
    let pair_identity = PairIdentity {
        room,
        pair: [9; 16],
        coordinator_generation: term,
        roster_generation: generation,
        members: pair_members,
    };
    let pair_life = Arc::new(());
    let mut pairs = [b_id, c_id].map(|member| {
        PairSession::new(
            pair_identity,
            member,
            &[19; 32],
            member,
            now + 1_000,
            1_000,
            Arc::downgrade(&pair_life),
        )
        .unwrap()
    });
    let mut installed = ptr::null_mut();
    assert_eq!(
        unsafe {
            eden_room_m3b_planned_survivors(old_host.0, &plan, &voter, now + 3, &mut installed)
        },
        OK
    );
    let mut installed = unsafe { Box::from_raw(installed) };
    let mut retired = [0; RETIREMENT_BYTES];
    if !prove_direct {
        for (index, pair) in pairs.iter_mut().enumerate() {
            let mut shadow = ptr::null_mut();
            assert_eq!(
                unsafe {
                    eden_room_m3b_shadow_prepare(
                        &*snapshots[index],
                        &recipient_plans[index],
                        &prepared,
                        &c_id,
                        index as u32 + 1,
                        pair,
                        &mut shadow,
                    )
                },
                NO_RESULT
            );
            assert!(shadow.is_null());
        }
        assert_eq!(
            unsafe {
                eden_room_m3b_retire_ready(
                    old_host.0,
                    &plan,
                    &voter,
                    &*installed,
                    now + 3,
                    &mut retired,
                )
            },
            NO_RESULT
        );
        assert_eq!(
            unsafe { eden_room_m3b_cancel(old_host.0, &plan.manifest) },
            OK
        );
        assert_eq!(unsafe { eden_room_m3b_waiting(old_host.0, 1, now + 4) }, OK);
        assert!(admission_dispatch_allowed(old_host.room(), now + 4));
        assert!(
            old_host.room().seat_live(b.seat, now + 4)
                && old_host.room().seat_live(c.seat, now + 4)
        );
        assert_eq!(old_host.room().occupancy(now + 4).unwrap().members, 3);
        // Exercise both controls with fresh sealed traffic. No collection is started on the worker.
        let context_bytes = Collection { nonce: [25; 16], ..context }.encode();
        for guest in [&mut b, &mut c] {
            let opened = control_exchange(
                &mut guest.host,
                &mut guest.member,
                REACHABILITY_COLLECTION,
                &context_bytes,
            );
            assert!(opened == context_bytes);
            let mut report = [0; REPORT_BYTES];
            assert_eq!(
                unsafe {
                    eden_room_m3b_collect_report(
                        &context_bytes,
                        &roster_info,
                        &guest.voter.identity().member,
                        ptr::null(),
                        0,
                        now + 4,
                        &mut report,
                    )
                },
                OK
            );
            let response = control_exchange(
                &mut guest.member,
                &mut guest.host,
                REACHABILITY_REPORT,
                &report,
            );
            assert!(response == report);
        }
        return;
    }
    prove_pair(&mut pairs, endpoints, now + 3);
    let mut shadows: [Box<ShadowControl>; 2] = std::array::from_fn(|index| {
        let mut output = ptr::null_mut();
        assert_eq!(
            unsafe {
                eden_room_m3b_shadow_prepare(
                    &*snapshots[index],
                    &recipient_plans[index],
                    &prepared,
                    &c_id,
                    index as u32 + 1,
                    &mut pairs[index],
                    &mut output,
                )
            },
            OK
        );
        unsafe { Box::from_raw(output) }
    });
    shadow_phase_exchange(&mut shadows, 1, &[0; 32]);
    let mut retained: [Box<RetainedPairs>; 2] = std::array::from_fn(|index| {
        let mut output = ptr::null_mut();
        assert_eq!(
            unsafe {
                eden_room_m3b_pairs_prepare(
                    &*snapshots[index],
                    &recipient_plans[index],
                    &prepared,
                    &mut output,
                )
            },
            OK
        );
        unsafe { Box::from_raw(output) }
    });
    let boundary = send_markers(&mut pairs, &retained);
    shadow_phase_exchange(&mut shadows, 2, &boundary);
    for guest in [&mut b, &mut c] {
        let body = [&prepared[32..64], boundary.as_slice()].concat();
        let wire = control_seal(&mut guest.member, &encode(PLANNED_INSTALLED, &body));
        assert_eq!(
            unsafe {
                eden_room_m3b_installed_accept(
                    &mut *installed,
                    &mut *guest.host,
                    wire.as_ptr(),
                    wire.len(),
                )
            },
            OK
        );
    }
    assert_eq!(
        unsafe {
            eden_room_m3b_retire_ready(
                old_host.0,
                &plan,
                &voter,
                &*installed,
                now + 4,
                &mut retired,
            )
        },
        OK
    );
    assert!(!admission_dispatch_allowed(old_host.room(), now + 4));

    let mut post_retire = Vec::new();
    for (index, guest) in [&mut b, &mut c].into_iter().enumerate() {
        let receipt =
            control_exchange(&mut guest.host, &mut guest.member, PLANNED_RETIRE, &retired);
        let receipt = receipt
            .try_into()
            .unwrap_or_else(|_| panic!("unexpected Retire length"));
        assert_eq!(
            unsafe {
                eden_room_m3b_verify_receipts(
                    &*snapshots[index],
                    &recipient_plans[index],
                    &prepared,
                    &receipt,
                )
            },
            OK
        );
        assert_eq!(
            unsafe {
                eden_room_m3b_pairs_retire(
                    &mut *retained[index],
                    &*snapshots[index],
                    &recipient_plans[index],
                    &receipt,
                )
            },
            OK
        );
        post_retire.push(receipt);
    }

    let mut reference = [0; 32];
    assert_eq!(
        unsafe { eden_room_m3_transition_reference(&live, &survivors, &mut reference) },
        OK
    );
    let mut proposal = survivors.scope().1.to_be_bytes().to_vec();
    proposal.push(2);
    for survivor in survivors.voters() {
        proposal.extend_from_slice(&survivor.member);
        proposal.extend_from_slice(&survivor.verification_key);
    }
    let mut chair = [0; BALLOT_BYTES];
    assert_eq!(
        unsafe { eden_room_m3_transition_vote(&mut voter, &live, &survivors, now + 5, &mut chair) },
        OK
    );
    let votes = [&mut b, &mut c].map(|guest| {
        let offered = control_exchange(
            &mut guest.host,
            &mut guest.member,
            TRANSITION_PROPOSAL,
            &proposal,
        );
        assert!(offered == proposal);
        let mut wire = [0; BALLOT_BYTES];
        assert_eq!(
            unsafe {
                eden_room_m3_transition_vote(
                    &mut guest.voter,
                    &live,
                    &survivors,
                    now + 5,
                    &mut wire,
                )
            },
            OK
        );
        let opened = control_exchange(
            &mut guest.member,
            &mut guest.host,
            TRANSITION_VOTE,
            &ballot_ref_body(&reference, &wire),
        );
        assert!(opened[..32] == reference);
        opened[32..]
            .try_into()
            .unwrap_or_else(|_| panic!("unexpected transition vote length"))
    });
    for guest in [&mut b, &mut c] {
        let old_half = certificate_body(&reference, Some(0), &[chair, votes[0], votes[1]]);
        let new_half = certificate_body(&reference, Some(1), &votes);
        let old_half = control_exchange(
            &mut guest.host,
            &mut guest.member,
            TRANSITION_CERTIFICATE,
            &old_half,
        );
        let new_half = control_exchange(
            &mut guest.host,
            &mut guest.member,
            TRANSITION_CERTIFICATE,
            &new_half,
        );
        let old_votes = read_certificate::<3>(&old_half, &reference, Some(0));
        let new_votes = read_certificate::<2>(&new_half, &reference, Some(1));
        assert_eq!(
            unsafe {
                eden_room_m3_transition_commit(
                    &mut guest.voter,
                    &live,
                    &survivors,
                    old_votes.as_ptr(),
                    old_votes.len(),
                    new_votes.as_ptr(),
                    new_votes.len(),
                )
            },
            OK
        );
    }

    let [b_pair, c_pair] = &mut pairs;
    let mut request = [0; LEASE_REQUEST_BYTES];
    let mut attempt = ptr::null_mut();
    assert_eq!(
        unsafe {
            eden_room_m3_lease_begin(
                &b.voter,
                &survivors,
                term + 1,
                1,
                now + 6,
                Some(fill_fixture),
                ptr::null_mut(),
                &mut attempt,
                &mut request,
            )
        },
        OK
    );
    let offered = pair_exchange(b_pair, c_pair, endpoints, REQUEST, &request);
    let offered = offered
        .try_into()
        .unwrap_or_else(|_| panic!("unexpected request length"));
    let mut lease_digest = [0; 32];
    assert_eq!(
        unsafe { eden_room_m3_lease_reference(&offered, &mut lease_digest) },
        OK
    );
    let mut b_ballot = [0; BALLOT_BYTES];
    let mut c_ballot = [0; BALLOT_BYTES];
    assert_eq!(
        unsafe {
            eden_room_m3_lease_vote(&mut b.voter, &survivors, now + 7, &request, &mut b_ballot)
        },
        OK
    );
    assert_eq!(
        unsafe {
            eden_room_m3_lease_vote(&mut c.voter, &survivors, now + 7, &offered, &mut c_ballot)
        },
        OK
    );
    let vote = pair_exchange(
        c_pair,
        b_pair,
        [endpoints[1], endpoints[0]],
        LEASE_VOTE,
        &ballot_ref_body(&lease_digest, &c_ballot),
    );
    assert!(vote[..32] == lease_digest);
    let c_vote = vote[32..]
        .try_into()
        .unwrap_or_else(|_| panic!("unexpected lease vote length"));
    let votes = [b_ballot, c_vote];
    let mut lease = ptr::null_mut();
    assert_eq!(
        unsafe {
            eden_room_m3_lease_finish(
                &mut attempt,
                &survivors,
                now + 8,
                votes.as_ptr(),
                votes.len(),
                &mut lease,
            )
        },
        OK
    );
    assert!(attempt.is_null());
    let body = certificate_body(&lease_digest, None, &votes);
    let certificate = pair_exchange(b_pair, c_pair, endpoints, LEASE_CERTIFICATE, &body);
    let votes = read_certificate::<2>(&certificate, &lease_digest, None);

    let config = MultiHostConfig {
        version: 1,
        size: size_of::<MultiHostConfig>() as u32,
        capacity: 4,
        common: SecureConfig {
            version: VERSION,
            size: size_of::<SecureConfig>() as u32,
            bind: endpoints[0].into(),
            host: 1,
            use_lan: 0,
            lan_ipv4: [0; 4],
            lan_mask: [0; 4],
            entropy: Some(fill_fixture),
            entropy_context: ptr::null_mut(),
        },
        send: Some(send_loopback),
        send_context: ptr::from_ref(&sockets[0]).cast_mut().cast(),
    };
    let mut candidate = FixtureHost(ptr::null_mut());
    let mut routes = std::array::from_fn(|_| RestoredRouteInfo::default());
    assert_eq!(
        unsafe {
            eden_room_m3b_open_staged_successor(
                &config,
                ptr::null(),
                0,
                &*snapshots[0],
                &b.voter,
                &recipient_plans[0],
                &prepared,
                &post_retire[0],
                &mut lease,
                term + 1,
                UTC + now + 8,
                now + 8,
                [ptr::from_ref(&*shadows[0])].as_ptr(),
                1,
                &mut routes,
                &mut candidate.0,
            )
        },
        OK
    );
    assert!(lease.is_null());
    assert!(!admission_dispatch_allowed(candidate.room(), now + 8));
    let [route] = routes
        .into_iter()
        .filter(|r| !r.control.is_null())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap_or_else(|_| panic!("expected one returning route"));
    assert!(route.member == c_id);
    let mut returning = unsafe { Box::from_raw(route.control) };
    let mut control = ptr::null_mut();
    assert_eq!(
        unsafe {
            eden_room_m3b_follow_staged(
                &*snapshots[1],
                &mut c.voter,
                c_pair,
                &recipient_plans[1],
                &prepared,
                &post_retire[1],
                &*shadows[1],
                now + 8,
                &offered,
                votes.as_ptr(),
                votes.len(),
                &mut control,
            )
        },
        OK
    );
    let mut followed = unsafe { Box::from_raw(control) };
    assert!(followed.grant() == returning.grant());
    let mut addresses = [[0; 16]; 8];
    addresses[..2].copy_from_slice(&survivors.voters().map(|key| key.member).collect::<Vec<_>>());
    let new_roster = Roster::new(survivors.scope().1, b_id, addresses).unwrap();
    let mut frame = [0; PAYLOAD_MAX + CONTROL_OVERHEAD];
    let bytes = returning.seal_roster(new_roster, &mut frame).unwrap();
    assert!(followed.open_roster(&frame[..bytes]) == Some(new_roster));
    assert_eq!(
        unsafe { eden_room_m3b_pair_install(b_pair, &mut *retained[0]) },
        OK
    );
    assert_eq!(
        unsafe { eden_room_m3b_pair_install(c_pair, &mut *retained[1]) },
        OK
    );
    assert_eq!(
        unsafe { eden_room_m3b_activate(candidate.0, &plan.manifest, &route.seat, 1, now + 9) },
        OK
    );
    assert_eq!(
        unsafe { eden_room_m3b_waiting(candidate.0, 1, now + 9) },
        OK
    );
    let completion = control_exchange(
        &mut b.member,
        &mut b.host,
        SUCCESSOR_ATTACHED,
        &lease_digest,
    );
    assert!(completion == lease_digest);
    assert_eq!(
        unsafe { eden_room_m3b_finish_retired_control(old_host.0) },
        OK
    );
    assert!(!admission_dispatch_allowed(old_host.room(), now + 9));
    assert!(old_host.room().release(b.seat));
    assert!(old_host.room().release(c.seat));
    drop((b, c, shadows, pair_life));
    assert_eq!(candidate.room().occupancy(now + 9).unwrap().members, 2);
    let payload = b"retained pair after old control release";
    let mut wire = [0; PAIR_OVERHEAD + 128];
    let (path, len) = b_pair.seal_data(payload, &mut wire).unwrap();
    assert!(path == Transport::Direct(endpoints[1]));
    let mut received = [0; 128];
    assert_eq!(
        c_pair.open(Transport::Direct(endpoints[0]), &wire[..len], &mut received),
        Some(PairPacket::Data(payload.len()))
    );
    assert_eq!(&received[..payload.len()], payload);
}
