#ifndef EDEN_ROOM_V3_H
#define EDEN_ROOM_V3_H
#include "eden_dht.h"

#ifdef __cplusplus
extern "C" {
#endif

#define EDEN_ROOM_V3 UINT32_C(3)
#define EDEN_ROOM_V3_PACKET_LEN 136
#define EDEN_ROOM_V3_NO_RESULT UINT32_C(6)
#define EDEN_ROOM_V3_PEER_RECORD_SEEN (UINT32_C(1) << 0)
#define EDEN_ROOM_V3_SYMMETRIC_PEER_SEEN (UINT32_C(1) << 1)
#define EDEN_ROOM_V3_HANDOFF_READY (UINT32_C(1) << 2)
#define EDEN_ROOM_V3_FINAL_SEND_PENDING (UINT32_C(1) << 3)
#define EDEN_ROOM_V3_CACHE_BOOTSTRAP_ACTIVE (UINT32_C(1) << 6)
#define EDEN_ROOM_V3_ROUTING_CACHE_MAX 2048
#define EDEN_ROOM_V3_ROUTING_COLD (UINT32_C(1) << 0)
#define EDEN_ROOM_V3_FIRST_ACK_VALID (UINT32_C(1) << 4)
#define EDEN_ROOM_V3_FIRST_CLOSE_ACK_VALID (UINT32_C(1) << 5)

/* Elapsed ms from open's now_ms. Drain after every tick through termination.
   NO_RESULT means empty. OVERFLOW invalidates the timing row. */
typedef struct { uint32_t step, elapsed_ms; } eden_room_v3_mark;
/* With dropped == 0, this is a snapshot from an authenticated FULL decision.
   Otherwise dropped counts missed records and the occupancy fields are zero. */
typedef struct {
    uint32_t dropped;
    uint8_t capacity, members, attaching, reserved, same_group, reserved_padding[3];
} eden_room_v3_room_full;
#define EDEN_ROOM_V3_MARK_OVERFLOW UINT32_C(0)
#define EDEN_ROOM_V3_MARK_DERIVE UINT32_C(1)
#define EDEN_ROOM_V3_MARK_PUBLISHED UINT32_C(2)
#define EDEN_ROOM_V3_MARK_READY UINT32_C(3)
#define EDEN_ROOM_V3_MARK_PEER_SEEN UINT32_C(4)
#define EDEN_ROOM_V3_MARK_PUNCH_SENT UINT32_C(5)
#define EDEN_ROOM_V3_MARK_PUNCH_RECEIVED UINT32_C(6)
#define EDEN_ROOM_V3_MARK_CONFIRMED UINT32_C(7)
#define EDEN_ROOM_V3_MARK_NEXT_PREPARED UINT32_C(8)
#define EDEN_ROOM_V3_MARK_NEXT_ACK UINT32_C(9)
#define EDEN_ROOM_V3_MARK_NEXT_READY UINT32_C(10)
#define EDEN_ROOM_V3_MARK_REFRESHING UINT32_C(11)
#define EDEN_ROOM_V3_MARK_MAIN_TOKEN UINT32_C(12)
#define EDEN_ROOM_V3_MARK_MAIN_ANNOUNCE UINT32_C(13)
#define EDEN_ROOM_V3_MARK_MAIN_ACK UINT32_C(14)
#define EDEN_ROOM_V3_MARK_READY_SENT UINT32_C(15)
#define EDEN_ROOM_V3_MARK_READY_RECEIVED UINT32_C(16)
#define EDEN_ROOM_V3_MARK_HELLO_SENT UINT32_C(17)
#define EDEN_ROOM_V3_MARK_HELLO_DIRECT UINT32_C(18)
#define EDEN_ROOM_V3_MARK_HELLO_AFTER_READY UINT32_C(19)
#define EDEN_ROOM_V3_MARK_CHALLENGE_SENT UINT32_C(20)
#define EDEN_ROOM_V3_MARK_CHALLENGE_RECEIVED UINT32_C(21)
#define EDEN_ROOM_V3_MARK_HELLO_RETRY_ADVANCED UINT32_C(22)
#define EDEN_ROOM_V3_MARK_HELLO_RETRY_SENT UINT32_C(29)
#define EDEN_ROOM_V3_MARK_HELLO_RETRY_DEFERRED UINT32_C(30)
#define EDEN_ROOM_V3_MARK_HELLO_RETRY_REFUSED UINT32_C(31)
#define EDEN_ROOM_V3_MARK_LAN_SOLICIT_SENT UINT32_C(32)
#define EDEN_ROOM_V3_MARK_LAN_SOLICIT_REFUSED UINT32_C(33)
#define EDEN_ROOM_V3_MARK_LAN_SOLICIT_CHALLENGE UINT32_C(34)
/* One mark per authenticated rejection for an attaching or active Join group. */
#define EDEN_ROOM_V3_MARK_DUPLICATE_JOIN_GROUP UINT32_C(35)

typedef struct eden_room_v3_handle eden_room_v3_handle;
typedef uint32_t (*eden_room_v3_entropy)(void*, uint8_t*, size_t);

typedef struct {
    uint32_t version, size;
    eden_dht_endpoint bind;
    /* use_lan: 0 off; 1 broadcast to the fixed ports and masked address records;
       2 masked address records only, for a port the system chose. */
    uint32_t host, use_lan;
    uint8_t lan_ipv4[4], lan_mask[4];
    eden_room_v3_entropy entropy;
    void* entropy_context;
} eden_room_v3_config;

typedef struct {
    uint32_t availability, acks, published, traversal_refusals, incompatible_frames;
    uint32_t progress_flags;
    uint64_t first_ack_ms, first_close_ack_ms;
} eden_room_v3_poll;

typedef struct {
    uint32_t state, remaining_seconds;
    uint8_t code[8];
} eden_room_v3_display_state;

#define EDEN_ROOM_V3_CODE_INACTIVE UINT32_C(0)
#define EDEN_ROOM_V3_CODE_REFRESHING UINT32_C(1)
#define EDEN_ROOM_V3_CODE_CURRENT UINT32_C(2)

typedef struct {
    eden_dht_endpoint binding, peer;
    uint8_t key[32];
    uint32_t can_replay;
} eden_room_v3_handoff;

/* Local room-code helpers. Buffers have the stated byte counts and no NUL.
   Canonicalize accepts ASCII space/hyphen separators, ignores case, and maps
   O to 0 and I/L to 1. Display takes eight symbols and inserts one hyphen.
   Input and output may alias. On error a non-null output is zeroed. Use an
   OS entropy callback for generation. The live host already generates its own
   code; format that snapshot instead of generating a separate display value. */
uint32_t eden_room_code_canonicalize(const uint8_t* input, size_t len, uint8_t out[8]);
uint32_t eden_room_code_display(const uint8_t input[8], uint8_t out[9]);
uint32_t eden_room_code_generate(eden_room_v3_entropy entropy, void* context, uint8_t out[8]);

/* One worker per handle. Entropy writes the requested bytes and returns zero on success.
   Host passes NULL for code_in. Guest provides eight canonical ASCII symbols without a NUL.
   Pass NULL for the reserved code_out argument and read a host code through eden_room_v3_display.
   Wall time is UTC Unix seconds. Monotonic milliseconds must share one origin. */
uint32_t eden_room_v3_open(const eden_room_v3_config*, const eden_dht_endpoint*, uint32_t,
    const uint8_t (*code_in)[8], uint8_t (*code_out)[8], uint64_t utc_seconds,
    uint64_t now_ms, eden_room_v3_handle**);
uint32_t eden_room_v3_next_mark(eden_room_v3_handle*, eden_room_v3_mark*);
/* Drain after each tick. NO_RESULT means empty. Log the copied record
   after releasing caller locks. Non-null output is cleared on error. */
uint32_t eden_room_v3_next_room_full(eden_room_v3_handle*, eden_room_v3_room_full*);
/* Read a local snapshot after tick. Only CURRENT carries a code and countdown. */
uint32_t eden_room_v3_display(eden_room_v3_handle*, eden_room_v3_display_state*);
/* 0.3.4, the host asks for a new code before the timer. OK: the display is REFRESHING from now on, the next code
   follows as at a timed renewal, and the replaced code works for 60 s more. NO_RESULT, and nothing changes: no code
   is displayed, it has been displayed for less than 10 s, or somebody is joining with it (ask again). */
uint32_t eden_room_v3_request_new_code(eden_room_v3_handle*);
/* Read the port after binding, or exchange current numeric routing contacts. */
uint32_t eden_room_v3_bound(eden_room_v3_handle*, eden_dht_endpoint*);
uint32_t eden_room_v3_seed(eden_room_v3_handle*, const eden_dht_endpoint*, uint32_t);
/* 0.3.4: a joiner, after open and before the first tick, lets the host speak first: it says nothing to a public
   address of the host for wait_ms (1 to 10000) from the moment it knows one, or until the host is heard, and opens
   only its own router with datagrams that die after `hops` routers (1 to 32), some more later. A host's router
   that is spoken to first from outside may move the host to another port for good. Ordinary punching follows by itself
   and keeps its whole time. SSC and Eden use 6000 and 2. An address in the same home never waits.
   NO_RESULT, and the join goes as before: a host, too late, or a socket that takes no hop limit. */
uint32_t eden_room_v3_host_first(eden_room_v3_handle*, uint32_t wait_ms, uint32_t hops);
/* 0.3.4: the local address and mask the room's socket uses now, chosen as for lan_ipv4 and lan_mask at open. Call
   it on the handle's worker for a room or a search, every 2 to 5 s; not per tick, not on a game thread, not for a
   volunteer-only handle. The core publishes a change with the next tick, a further one 10 s later at the earliest;
   the code and use_lan's 1 or 2 stay. Without a local address now, do not call.
   OK: a change. NO_RESULT: nothing new, or no room left. INVALID: no address a room can use; nothing changed.
   Optional: a caller that never calls it keeps the address of open. */
uint32_t eden_room_v3_lan_now(eden_room_v3_handle*, const uint8_t (*ipv4)[4], const uint8_t (*mask)[4]);
/* Opt in before the first tick. Omit to leave persistence disabled.
   ROUTING_COLD permanently disables import and export. The input is borrowed
   for this call only. Invalid cache bytes fall back to ordinary bootstrap. */
uint32_t eden_room_v3_routing_start(eden_room_v3_handle*, uint32_t flags,
    const uint8_t* cache, size_t cache_len, uint64_t utc_seconds);
/* Snapshot on the room worker before socket take or stop. NO_RESULT sets
   out_len to zero. The output buffer and out_len must not overlap. */
uint32_t eden_room_v3_routing_export(eden_room_v3_handle*, uint8_t* out,
    size_t capacity, uint64_t utc_seconds, size_t* out_len);
uint32_t eden_room_v3_contacts(eden_room_v3_handle*, eden_dht_endpoint*, uint32_t, uint32_t*);
/* Read HANDOFF_READY and call take before handling Full or Closed.
   Keep ticking a Full room with FINAL_SEND_PENDING until the bounded repair ends.
   ACK times remain set across retired generations and use the attempt's monotonic origin. */
uint32_t eden_room_v3_tick(eden_room_v3_handle*, uint64_t utc_seconds,
    uint64_t now_ms, eden_room_v3_poll*);
/* 0 registers trusted local activity; 1 marks full; 2 closes. */
uint32_t eden_room_v3_local_state(eden_room_v3_handle*, uint32_t action, uint64_t now_ms);
/* Success stops DHT reads and transfers ownership of the original bound nonblocking UDP
   socket to the caller. The handle retains marks and confirmation replay but cannot close
   the transferred socket. Adopt it for gameplay or close it once using close (POSIX) or
   closesocket (Windows). The socket output is a POSIX fd or Winsock SOCKET as uintptr_t.
   Zero can be valid. On failure both outputs remain unchanged. A room hands off once.
   Gate gameplay packets on peer and key. Wipe the key once installed. */
uint32_t eden_room_v3_take_socket(eden_room_v3_handle*, eden_room_v3_handoff*, uintptr_t* out_socket);
/* Successful handoff only. Writes 32 lowercase ASCII hex bytes, without NUL.
 * Wipe the handoff key and password buffer after use. */
uint32_t eden_room_v3_room_password(const eden_room_v3_handoff*, uint8_t out[32]);
/* Feed matching-size pre-ENet host datagrams after a successful handoff.
   On success, send the returned exact reply to peer. NO_RESULT leaves other traffic to gameplay. */
uint32_t eden_room_v3_replay(eden_room_v3_handle*, eden_dht_endpoint,
    const uint8_t (*packet)[EDEN_ROOM_V3_PACKET_LEN], uint64_t now_ms,
    uint8_t (*reply)[EDEN_ROOM_V3_PACKET_LEN]);
uint32_t eden_room_v3_stop(eden_room_v3_handle**);

#define EDEN_ROOM_M1 UINT32_C(1)
#define EDEN_ROOM_M1_GUEST_FULL (UINT32_C(1) << 7)
/* Ruling 1407: the volunteer search runs ("Looking for a volunteer..."). */
#define EDEN_ROOM_V3_VOLUNTEER_SEARCH (UINT32_C(1) << 8)
#define EDEN_ROOM_M1_NOT_MINE UINT32_C(0)
#define EDEN_ROOM_M1_QUEUED UINT32_C(1)
#define EDEN_ROOM_M1_CONSUMED UINT32_C(2)

typedef uint32_t (*eden_room_m1_send)(void*, eden_dht_endpoint, const uint8_t*, size_t);
typedef struct {
    uint32_t version, size;
    eden_room_v3_config common;
    uint32_t capacity;
    eden_room_m1_send send;
    void* send_context;
} eden_room_m1_host_config;
typedef struct { uint64_t seat; eden_dht_endpoint peer; uint64_t until_ms; } eden_room_m1_attachment;
typedef struct { uint32_t capacity, reserved, attaching, members; } eden_room_m1_seats;
typedef struct { eden_dht_endpoint binding, peer; uint32_t capacity; } eden_room_m1_guest;

/* The caller owns the bound socket and supplies the only reader. common.bind
   is its actual endpoint (nonzero port) and common.host is one. Callback
   returns 0 if sent, 1 if no bytes sent and would block, or 2 on hard error.
   It must not reenter the adapter. All calls use the same room worker.
   Caller callback pointers and contexts remain valid until stop returns. */
typedef struct eden_room_m1_pending_work eden_room_m1_pending_work;
typedef struct eden_room_m1_completed_work eden_room_m1_completed_work;

uint32_t eden_room_m1_open_host(const eden_room_m1_host_config*, const eden_dht_endpoint*,
    uint32_t, uint64_t utc_seconds, uint64_t now_ms, eden_room_v3_handle**);
/* Immutable room policy. The legacy factory selects STRICT. */
#define EDEN_ROOM_TRANSFER_STRICT 0u
#define EDEN_ROOM_TRANSFER_PRIVATE_VOLUNTARY 1u
uint32_t eden_room_m3b_open_host(const eden_room_m1_host_config*, const eden_dht_endpoint*,
    uint32_t, uint64_t utc_seconds, uint64_t now_ms, uint32_t transfer_policy, eden_room_v3_handle**);
/* Queue protocol ingress before applying transport tuple gating. Packets in
   the caller buffer are borrowed only for the call. Forward only NOT_MINE
   datagrams to transport after an independent exact route check. */
uint32_t eden_room_m1_ingest(eden_room_v3_handle*, eden_dht_endpoint, const uint8_t* bytes,
    size_t len, uint32_t* disposition);
/* Host cumulative counters. Malformed counts rejected room envelopes at
   ingress, excluding failed authentication and unknown transport packets. */
typedef struct { uint64_t control_full, dht_full, malformed, allocation; } eden_room_m1_drops;
uint32_t eden_room_m1_ingress_drops(eden_room_v3_handle*, eden_room_m1_drops*);
uint32_t eden_room_m1_next_attachment(eden_room_v3_handle*, eden_room_m1_attachment*);
uint32_t eden_room_m1_occupancy(eden_room_v3_handle*, uint64_t now_ms, eden_room_m1_seats*);
/* Seat actions: 0 checks liveness, 1 commits after Join, 2 releases. */
uint32_t eden_room_m1_seat(eden_room_v3_handle*, uint64_t seat, uint32_t action, uint64_t now_ms);
/* The application associates a fresh challenge with exactly one connection.
   The Join bytes exclude its proof. Verification consumes the proof on success. */
/** Optional local endpoint on the first authenticated Join. Enable before the first tick.
 * On a guest, enable only when the physical room tuple and its LAN are known.
 * A coordinator may enable even when it has no eligible LAN of its own. */
#define EDEN_ROOM_LOCAL_REPORT_BYTES 38u
uint32_t eden_room_enable_local_reports(eden_room_v3_handle*);
/** With the guest handle after socket take and before taking its member control.
 * NO_RESULT = legacy Join; OK = append the complete report to its signed fields (before the proof).
 * A negotiated report can only be sealed once. */
uint32_t eden_room_local_report_seal(eden_room_v3_handle*, eden_dht_endpoint local,
                                    uint8_t out[EDEN_ROOM_LOCAL_REPORT_BYTES]);
/** Validate the full signed fields and the exact report length (0 or 38).
 * OK with a zero endpoint indicates legacy Join. The verifier consumes the attach only on success. */
uint32_t eden_room_verify_attach_with_local_report(eden_room_v3_handle*, uint64_t seat,
    eden_dht_endpoint peer, uint64_t now_ms, const uint8_t challenge[16],
    const uint8_t* signed_fields, size_t len, size_t report_len, const uint8_t proof[32],
    eden_dht_endpoint* local);
uint32_t eden_room_local_pair_candidate(eden_dht_endpoint own_observed,
    eden_dht_endpoint other_observed, eden_dht_endpoint own_local, eden_dht_endpoint other_local,
    eden_dht_endpoint* candidate);
/** Call for the appended candidate only, using the current physical interface.
 * The caller also excludes all its other local interface addresses. */
uint32_t eden_room_local_pair_candidate_allowed(eden_dht_endpoint own,
    const uint8_t mask[4], const uint8_t gateway[4], eden_dht_endpoint candidate);
uint32_t eden_room_m1_verify_attach(eden_room_v3_handle*, uint64_t seat, eden_dht_endpoint peer,
    uint64_t now_ms, const uint8_t (*challenge)[16], const uint8_t* join, size_t len,
    const uint8_t (*proof)[32]);
/* Open the guest using eden_room_v3_open. After a verified Grant, this call
   transfers the bound guest socket to the caller, once, and leaves the proof
   capability in the handle. Host sockets are never taken. */
uint32_t eden_room_m1_take_guest(eden_room_v3_handle*, eden_room_m1_guest*, uintptr_t* socket);
uint32_t eden_room_m1_attach_proof(eden_room_v3_handle*, const uint8_t (*challenge)[16],
    const uint8_t* join, size_t len, uint8_t (*proof)[32]);


/* In-room admission through an attached member. Enable before the first tick
   to offer this capability. A legacy or direct guest has no tunnel endpoint. */
#define EDEN_ROOM_M3B_ADMISSION_DATAGRAM_MAX 1024u
#define EDEN_ROOM_M3B_ADMISSION_WIRE_MAX 1144u
typedef struct eden_room_m3b_admission_endpoint eden_room_m3b_admission_endpoint;
uint32_t eden_room_m3b_member_admission_enable(eden_room_v3_handle*, uint32_t enabled);
/* Use instead of take_guest when offering member admission. It moves the
   one socket reader to the caller and retains the DHT worker. Feed discovery
   packets to m1_ingest and keep ticking the same room handle. Applies to both
   direct and carried guests. The transferred native socket remains caller-owned. */
uint32_t eden_room_m3b_take_guest_with_admission(eden_room_v3_handle*,
    eden_room_m1_guest*, uintptr_t* socket);
/* co11 (FFI-CHANGES-paths R6): the same, plus creator_room beside peer: for a carried
   guest (peer = its carrier's tuple) the creator's room endpoints from the record of the
   room it joined, in the record's order; give them to the creator pair as its direct
   candidates. All zero for a direct guest or when the search gave none: today's behaviour. */
typedef struct {
    eden_dht_endpoint binding, peer;
    eden_dht_endpoint creator_room[4];
    uint32_t capacity;
} eden_room_m3b_guest_v2;
uint32_t eden_room_m3b_take_guest_with_admission_v2(eden_room_v3_handle*,
    eden_room_m3b_guest_v2*, uintptr_t* socket);
/* Use after take_guest, on the same worker. OK transfers unique ownership.
   NO_RESULT leaves endpoint NULL. Keep the guest handle for the attach proof. */
uint32_t eden_room_m3b_guest_admission_take(eden_room_v3_handle*,
    eden_room_m3b_admission_endpoint** endpoint);
void eden_room_m3b_admission_endpoint_stop(eden_room_m3b_admission_endpoint*);
/* Call only after the creator has accepted this endpoint's Join. */
uint32_t eden_room_m3b_admission_endpoint_attached(eden_room_m3b_admission_endpoint*, uint64_t now_ms);
/* Use nonoverlapping buffers and the same monotonic clock as room tick.
   Send only the written span, to the returned physical destination.
   The input to open comes from the actual UDP receive source. */
uint32_t eden_room_m3b_admission_endpoint_seal(eden_room_m3b_admission_endpoint*, uint64_t now_ms,
    const uint8_t* plain, size_t length, uint8_t* wire, size_t capacity,
    eden_dht_endpoint* target, size_t* written);
uint32_t eden_room_m3b_admission_endpoint_open(eden_room_m3b_admission_endpoint*, uint64_t now_ms,
    eden_dht_endpoint source, const uint8_t* wire, size_t length, uint8_t* plain, size_t capacity,
    size_t* written);

/* On the socket worker, request rotation work (reopen=0) or an explicit
 * expired-invite reopen (reopen=1). NO_RESULT means no pending work.
 * Run once off-worker, then finish once on the originating handle's worker.
 * run consumes pending work when both pointers are valid. finish always
 * consumes the result. A stale result returns NO_RESULT.
 * If the host is destroyed first, discard its outstanding work. */
uint32_t eden_room_m1_host_work(eden_room_v3_handle*, uint32_t reopen, uint64_t utc,
                               uint64_t now_ms, eden_room_m1_pending_work**);
uint32_t eden_room_m1_run_host_work(eden_room_m1_pending_work*, eden_room_m1_completed_work**);
uint32_t eden_room_m1_finish_host_work(eden_room_v3_handle*, eden_room_m1_completed_work*,
                                      uint64_t utc, uint64_t now_ms);
void eden_room_m1_drop_host_work(void*, uint32_t complete);



/* Stage-two worker. Opaque pointers have unique ownership. Call each stop
   once. Buffers passed into these functions must not overlap and are never
   retained. Send all roster, intro and switch frames on the reliable ordered
   authenticated room channel. A guest takes its control after Join success
   with seat 0. The host takes it with its exact just-committed seat.
   Use a single stable creator ID plus exactly the host's active guests.
   Roster generation starts at zero and increments on each committed guest
   and each released active guest. Seal after committing the change.
   Keep guest control alive throughout pair use. Applying a roster removal
   revokes that member's pair handles. Still call pair_stop for each. */
#define EDEN_ROOM_M2_PROBE_BYTES 120
#define EDEN_ROOM_M2_PAIR_OVERHEAD 56
#define EDEN_ROOM_M2_PAIR_PAYLOAD_MAX 1024
typedef struct eden_room_m2_control eden_room_m2_control;
typedef struct eden_room_m2_pair eden_room_m2_pair;
typedef struct eden_room_m3b_retained_pairs eden_room_m3b_retained_pairs;
typedef struct eden_room_m3b_installed eden_room_m3b_installed;
typedef struct eden_room_m3b_shadow eden_room_m3b_shadow;
typedef struct eden_room_m3b_reports eden_room_m3b_reports;
typedef struct {
    uint8_t room[16], member[16];
    uint64_t coordinator_generation, roster_generation;
    uint32_t capacity;
} eden_room_m2_member_info;
typedef struct {
    uint64_t generation;
    uint8_t coordinator[16], members[8][16];
} eden_room_m2_roster_info;
typedef struct {
    uint64_t generation;
    uint8_t addrs[8][4]; /* IPv4 octets in roster order; empty slots zero. */
} eden_room_m2_roster_addresses;
typedef struct {
    uint8_t room[16], pair[16];
    uint64_t coordinator_generation, roster_generation;
    uint8_t members[2][16];
    eden_dht_endpoint candidates[4];
    uint32_t lifetime_ms;
} eden_room_m2_intro_info;
typedef struct {
    uint32_t kind, bytes;
    uint64_t first_sequence, incarnation;
    eden_dht_endpoint endpoint;
} eden_room_m2_result;
uint32_t eden_room_m2_take_control(eden_room_v3_handle*, uint64_t seat, uint64_t now_ms,
    eden_room_m2_control**, eden_room_m2_member_info*);
void eden_room_m2_control_stop(eden_room_m2_control*);
size_t eden_room_m2_seal_roster(eden_room_m2_control*, const eden_room_m2_roster_info*, uint8_t*, size_t);
/* DESIGN-paths 4a (Ruling b'): the roster frame again with the creator's changed volunteer lane list; call for
 * each member control on every pass and send what it writes (0: nothing changed). A member's open_roster takes
 * it and reports no new roster (EDEN_ROOM_V3_NO_RESULT). */
size_t eden_room_m2_reseal_lanes(eden_room_m2_control*, uint8_t*, size_t);
uint32_t eden_room_m2_open_roster(eden_room_m2_control*, const uint8_t*, size_t, eden_room_m2_roster_info*);
#define EDEN_ROOM_M2_ROSTER_ADDRESSES_LEN 72
/* Use the committed room server addresses in the same sorted order as the roster. */
uint32_t eden_room_m2_roster_generation(eden_room_v3_handle*, uint64_t* generation);
size_t eden_room_m2_seal_addresses(eden_room_m2_control*, const eden_room_m2_roster_addresses*,
    uint8_t*, size_t);
uint32_t eden_room_m2_open_addresses(eden_room_m2_control*, const uint8_t*, size_t,
    eden_room_m2_roster_addresses*);
size_t eden_room_m2_seal_intro(eden_room_m2_control*, const eden_room_m2_intro_info*,
    const uint8_t secret[32], uint8_t*, size_t);
/* Creates the creator's single pair for this admission. All candidate slots
 * must be zero; each caller probes only the established room address.
 * pair_out is cleared on failure. Release the pair with eden_room_m2_pair_stop. */
size_t eden_room_m2_seal_own_intro(eden_room_m2_control*, const eden_room_m2_intro_info*,
    const uint8_t secret[32], uint64_t now_ms, const uint8_t challenge[16], uint8_t* out,
    size_t capacity, eden_room_m2_pair** pair_out);
uint32_t eden_room_m2_open_intro(eden_room_m2_control*, const uint8_t*, size_t, uint64_t now_ms,
    const uint8_t challenge[16], eden_room_m2_intro_info*, eden_room_m2_pair**);
void eden_room_m2_pair_stop(eden_room_m2_pair*);
/* Probe result kind 1 proves the observed tuple. Nonzero bytes requests its reply. */
uint32_t eden_room_m2_probe(eden_room_m2_pair*, uint64_t now_ms, uint8_t out[120]);
uint32_t eden_room_m2_receive_probe(eden_room_m2_pair*, eden_dht_endpoint, const uint8_t input[120],
    uint64_t now_ms, uint8_t out[120], eden_room_m2_result*);
/* Switch action 0 offer / 1 acknowledge accepted offer / 2 fallback.
   A data seal result kind 0 uses hub and kind 1 uses its direct endpoint.
   Keep sealed bytes until authenticated delivery. Limit the sequence span
   from oldest missing to newest to 64 inclusive. Retry outstanding frames
   unchanged and in order over the hub on fallback. Caller owns delivery,
   ordering and backpressure. No ACK is implied by an unsuccessful open.
   Open: NULL direct means hub. Kind 1 data, 2 offer, 3 active, 4 fallback. */
size_t eden_room_m2_switch(eden_room_m2_pair*, uint32_t action, uint64_t incarnation,
    uint64_t first_sequence, uint8_t*, size_t);
uint32_t eden_room_m2_seal_data(eden_room_m2_pair*, const uint8_t*, size_t,
    uint8_t*, size_t, eden_room_m2_result*);
/* Seal returns RELAY_REQUIRED when the direct window is full or a retained
   frame has yet to enter the reliable ordered hub queue. No sequence is spent.
   Activate fallback, peek in order, send those exact bytes by hub and then
   report queued. Do not report queued for a failed enqueue. */
#define EDEN_ROOM_M2_RELAY_REQUIRED UINT32_C(7)
/* Seal during a planned drain consumes no sequence. Keep the plaintext in
   bounded caller order until install/cancel. Do not initiate fallback. */
#define EDEN_ROOM_M3B_HANDOVER_PENDING UINT32_C(8)
#define EDEN_ROOM_M2_DELIVERY_ACK_LEN (EDEN_ROOM_M2_PAIR_OVERHEAD + 8)
uint32_t eden_room_m2_delivery_ack(eden_room_m2_pair*, uint8_t out[EDEN_ROOM_M2_DELIVERY_ACK_LEN],
    eden_room_m2_result*);
uint32_t eden_room_m2_awaiting_delivery(const eden_room_m2_pair*);
/* After an open that returned a stream frame from the pair's direct route: 1
   exactly once when that frame completed this end's return to direct (the
   peer's ACCEPT was late or crossed; the open cannot also return kind 3).
   Act as on open kind 3. A late ACCEPT for it still opens as kind 3 while
   this was not taken. 0 otherwise, also for NULL. */
uint32_t eden_room_m2_direct_active_take(eden_room_m2_pair*);
uint32_t eden_room_m2_relay_peek(const eden_room_m2_pair*, uint8_t*, size_t,
    eden_room_m2_result*);
uint32_t eden_room_m2_relay_queued(eden_room_m2_pair*, uint64_t sequence);
/* Open kind 5 is a received delivery acknowledgement, with zero data bytes. */
/* On result.kind == 5, first_sequence carries the cumulative delivery watermark. */
uint32_t eden_room_m2_open_packet(eden_room_m2_pair*, const eden_dht_endpoint* direct, const uint8_t*,
    size_t, uint8_t*, size_t, eden_room_m2_result*);

/* Host migration authority. Use the same worker serialization as member control.
   Voting keys stay on authenticated member channels. Stop handles once after ownership transfer.
   Pair seal kind 0 uses the hub, kind 1 the proved direct endpoint.
   eden_room_m2_open_packet result kind 6 is authenticated authority data.
   Authenticated delivery of an authority message does not make it a valid vote. */
#define EDEN_ROOM_M3_AUTHORITY_PAYLOAD_MAX 512
/* EDAE uses v1 for kinds 1-8 and v2 for 9-18 inside authenticated carriers.
 * Encode inputs/output must not alias. Kind returns zero for invalid input.
 * A valid shape does not prove a signature or grant authority. */
#define EDEN_ROOM_M3_AUTHORITY_HEADER 8
#define EDEN_ROOM_M3_AUTHORITY_MAX 512
#define EDEN_ROOM_M3_REQUEST 1
#define EDEN_ROOM_M3_LEASE_VOTE 2
#define EDEN_ROOM_M3_LEASE_CERTIFICATE 3
#define EDEN_ROOM_M3_TRANSITION_PROPOSAL 4
#define EDEN_ROOM_M3_TRANSITION_VOTE 5
#define EDEN_ROOM_M3_TRANSITION_CERTIFICATE 6
#define EDEN_ROOM_M3_SUCCESSOR_ATTACHED 7
#define EDEN_ROOM_M3_PRIOR_COHORT 8
#define EDEN_ROOM_M3B_REACHABILITY_COLLECTION 9
#define EDEN_ROOM_M3B_REACHABILITY_REPORT 10
#define EDEN_ROOM_M3B_PLANNED_PREPARE 11
#define EDEN_ROOM_M3B_PLANNED_READY 12
#define EDEN_ROOM_M3B_PLANNED_INSTALLED 13
#define EDEN_ROOM_M3B_PLANNED_RETIRE 14
#define EDEN_ROOM_M3B_PRIVATE_TRANSFER_VOTE 16
#define EDEN_ROOM_M3B_PRIVATE_TRANSFER_CERTIFICATE 17
/* Old coordinator to survivor via EDMI 7. Body is tag 0 and a 16-byte collection
 * nonce, or tag 1 and a 32-byte manifest digest. Apply only to a matching current
 * attempt before verified Retire. */
#define EDEN_ROOM_M3B_PLANNED_ABORT 18
uint32_t eden_room_m3_authority_encode(uint8_t kind, const uint8_t* body, size_t body_len,
                                     uint8_t output[512], size_t* written);
uint8_t eden_room_m3_authority_kind(const uint8_t* frame, size_t len);
uint32_t eden_room_m3_lease_reference(const uint8_t request[184], uint8_t digest[32]);
/* Reliable EDMI kind 7 and the same framing on both old and successor controls. */
/* Old host only. Fence the expected term but leave active transport and seats alive. */
uint32_t eden_room_m3_retire(void* host, uint64_t expected_term, uint64_t now_ms);
uint32_t eden_room_m3_control_seal(eden_room_m2_control*, const uint8_t* payload, size_t len,
                                 uint8_t output[544], size_t* written);
uint32_t eden_room_m3_control_open(eden_room_m2_control*, const uint8_t* frame, size_t len,
                                 uint8_t output[512], size_t* written);
uint32_t eden_room_m3_pair_seal(eden_room_m2_pair*, const uint8_t*, size_t,
    uint8_t*, size_t, eden_room_m2_result*);
#define EDEN_ROOM_M3_VOTER_KEY_LEN 64
#define EDEN_ROOM_M3_VOTER_ROSTER_LEN 296
#define EDEN_ROOM_M3B_PLANNED_VOTER_ROSTER_LEN 328
#define EDEN_ROOM_M3_LEASE_REQUEST_LEN 184
#define EDEN_ROOM_M3_BALLOT_LEN 80
typedef struct eden_room_m3_voter eden_room_m3_voter;
typedef struct eden_room_m3_roster eden_room_m3_roster;
typedef struct eden_room_m3_lease_attempt eden_room_m3_lease_attempt;
typedef struct eden_room_m3_lease eden_room_m3_lease;
typedef struct {
    uint8_t member[16], verification_key[32];
} eden_room_m3_voter_info;
uint32_t eden_room_m3_voter_open(const uint8_t room[16], const uint8_t member[16],
    eden_room_v3_entropy, void*, eden_room_m3_voter**, eden_room_m3_voter_info*);
void eden_room_m3_voter_stop(eden_room_m3_voter*);
void eden_room_m3_voter_suspend(eden_room_m3_voter*);
uint32_t eden_room_m3_seal_voter_key(eden_room_m2_control*, const eden_room_m3_voter*,
    uint8_t out[EDEN_ROOM_M3_VOTER_KEY_LEN]);
uint32_t eden_room_m3_open_voter_key(eden_room_m2_control*,
    const uint8_t frame[EDEN_ROOM_M3_VOTER_KEY_LEN], eden_room_m3_voter_info*);
/* Proactive certification uses the existing reliable migration channel.
   Keep one member state per admitted control. Use disjoint input/work storage.
   submit copies the frame before returning success and must not re-enter.
   The caller retries on spare capacity, and both control cursors remain ordered.
   current returns an owned roster freed with eden_room_m3_roster_stop.
   depart releases the seat even when it produces no token. Retain only the
   original control for a returned token, then free both within five seconds. */
typedef struct eden_room_m3b_cert_member eden_room_m3b_cert_member;
typedef struct eden_room_m3b_cert_departure eden_room_m3b_cert_departure;
typedef struct eden_room_m3b_cert_buffers {
    uint8_t wire[544];
    uint8_t plain[512];
    uint8_t scratch[512];
} eden_room_m3b_cert_buffers;
typedef uint32_t (*eden_room_m3b_cert_submit)(void*, const uint8_t*, size_t);
/* Before admitting anyone, read the creator room scope for the singleton
   voter and generation-one roster. No room secret or network endpoint. */
uint32_t eden_room_m3b_certify_genesis_room(eden_room_v3_handle*, uint8_t out[16]);
uint32_t eden_room_m3b_certify_enable(eden_room_v3_handle*, eden_room_m3_voter*, const eden_room_m3_roster*);
uint32_t eden_room_m3b_certify_poll(eden_room_v3_handle*, eden_room_m3_voter*, uint64_t now_ms);
uint32_t eden_room_m3b_certify_current(const eden_room_v3_handle*, eden_room_m3_roster**);
uint32_t eden_room_m3b_certify_depart(eden_room_v3_handle*, const eden_room_m2_control*, uint64_t seat,
    uint64_t now_ms, eden_room_m3b_cert_departure**);
void eden_room_m3b_certify_depart_stop(eden_room_m3b_cert_departure*);
uint32_t eden_room_m3b_certify_host_send(eden_room_v3_handle*, eden_room_m2_control*,
    eden_room_m3b_cert_departure*, uint64_t now_ms, eden_room_m3b_cert_buffers*,
    eden_room_m3b_cert_submit, void*);
uint32_t eden_room_m3b_certify_host_receive(eden_room_v3_handle*, eden_room_m2_control*,
    const eden_room_m3b_cert_departure*, uint64_t now_ms, const uint8_t*, size_t, eden_room_m3b_cert_buffers*);
eden_room_m3b_cert_member* eden_room_m3b_certify_member_open(void);
void eden_room_m3b_certify_member_stop(eden_room_m3b_cert_member*);
uint32_t eden_room_m3b_certify_member_send(eden_room_m2_control*, eden_room_m3b_cert_member*,
    eden_room_m3b_cert_buffers*, eden_room_m3b_cert_submit, void*);
uint32_t eden_room_m3b_certify_member_receive(eden_room_m2_control*, eden_room_m3b_cert_member*,
    eden_room_m3_voter*, uint32_t leaving, uint64_t now_ms, const uint8_t*, size_t, eden_room_m3b_cert_buffers*);

uint32_t eden_room_m3_roster_open(const uint8_t room[16], uint64_t generation,
    const eden_room_m3_voter_info*, size_t count, eden_room_m3_roster**);
void eden_room_m3_roster_stop(eden_room_m3_roster*);
uint32_t eden_room_m3_seal_voter_roster(eden_room_m2_control*, const eden_room_m3_roster*,
    const eden_room_m3_voter*, uint8_t out[EDEN_ROOM_M3_VOTER_ROSTER_LEN]);
/* Seal all unarmed planned cohort records on the frozen worker before the snapshot.
   The ordinary legacy lease-backed roster entry point is separate. */
uint32_t eden_room_m3b_seal_planned_voter_roster(eden_room_v3_handle*,
    eden_room_m2_control*, const eden_room_m3_roster*, const eden_room_m3_voter*,
    uint64_t now_ms, uint8_t out[EDEN_ROOM_M3B_PLANNED_VOTER_ROSTER_LEN]);
uint32_t eden_room_m3b_open_planned_voter_roster(eden_room_m2_control*, const eden_room_m3_voter*,
    const uint8_t frame[EDEN_ROOM_M3B_PLANNED_VOTER_ROSTER_LEN], eden_room_m3_roster**);
uint32_t eden_room_m3_open_voter_roster(eden_room_m2_control*, const eden_room_m3_voter*,
    const uint8_t frame[EDEN_ROOM_M3_VOTER_ROSTER_LEN], eden_room_m3_roster**);
uint32_t eden_room_m3_voter_register(eden_room_m3_voter*, const eden_room_m3_roster*);
/* An exact planned retry preserves the current electorate and vote state. */
uint32_t eden_room_m3b_voter_register_planned(eden_room_m3_voter*, const eden_room_m3_roster*);
uint32_t eden_room_m3_lease_begin(const eden_room_m3_voter*, const eden_room_m3_roster*,
    uint64_t term, uint64_t sequence, uint64_t now_ms, eden_room_v3_entropy, void*,
    eden_room_m3_lease_attempt**, uint8_t out[EDEN_ROOM_M3_LEASE_REQUEST_LEN]);
uint32_t eden_room_m3_lease_vote(eden_room_m3_voter*, const eden_room_m3_roster*, uint64_t now_ms,
    const uint8_t request[EDEN_ROOM_M3_LEASE_REQUEST_LEN], uint8_t out[EDEN_ROOM_M3_BALLOT_LEN]);
typedef struct {
    uint8_t member[16];
    uint64_t term, sequence;
} eden_room_m3_authority_info;
/* Verify the survivor's live vote and quorum before selecting a proved route. */
uint32_t eden_room_m3_accept_certificate(eden_room_m3_voter*, const eden_room_m3_roster*,
    uint64_t now_ms, const uint8_t request[EDEN_ROOM_M3_LEASE_REQUEST_LEN],
    const uint8_t (*ballots)[EDEN_ROOM_M3_BALLOT_LEN], size_t count, eden_room_m3_authority_info*);
/* Consumes and nulls the attempt once argument parsing succeeds, including a refused quorum. */
uint32_t eden_room_m3_lease_finish(eden_room_m3_lease_attempt**, const eden_room_m3_roster*,
    uint64_t now_ms, const uint8_t (*ballots)[EDEN_ROOM_M3_BALLOT_LEN], size_t count,
    eden_room_m3_lease**);
void eden_room_m3_lease_attempt_stop(eden_room_m3_lease_attempt*);
void eden_room_m3_lease_stop(eden_room_m3_lease*);
uint32_t eden_room_m3_transition_reference(const eden_room_m3_roster* old_roster,
                                            const eden_room_m3_roster* next_roster, uint8_t digest[32]);
uint32_t eden_room_m3_transition_vote(eden_room_m3_voter*, const eden_room_m3_roster* old_roster,
    const eden_room_m3_roster* new_roster, uint64_t now_ms, uint8_t out[EDEN_ROOM_M3_BALLOT_LEN]);
uint32_t eden_room_m3_transition_commit(eden_room_m3_voter*, const eden_room_m3_roster* old_roster,
    const eden_room_m3_roster* new_roster, const uint8_t (*old_ballots)[EDEN_ROOM_M3_BALLOT_LEN],
    size_t old_count, const uint8_t (*new_ballots)[EDEN_ROOM_M3_BALLOT_LEN], size_t new_count);

#define EDEN_ROOM_M3_SNAPSHOT_LEN 284
typedef struct eden_room_m3_snapshot eden_room_m3_snapshot;
typedef struct {
    uint64_t seat;
    uint8_t member[16], virtual_ip[4];
    eden_dht_endpoint peer;
    eden_room_m2_control* control;
} eden_room_m3_restored_route;
/* Create a follower control for a verified successor on the existing pair.
   On success stop the returned handle with eden_room_m2_control_stop. */
uint32_t eden_room_m3_follow(const eden_room_m3_snapshot*, eden_room_m3_voter*,
    const eden_room_m3_roster*, eden_room_m2_pair*, uint64_t now_ms,
    const uint8_t request[EDEN_ROOM_M3_LEASE_REQUEST_LEN],
    const uint8_t (*ballots)[EDEN_ROOM_M3_BALLOT_LEN], size_t count, eden_room_m2_control**);
uint32_t eden_room_m3_seal_snapshot(eden_room_v3_handle*, eden_room_m2_control*,
    uint64_t utc_ms, uint64_t now_ms, uint8_t out[EDEN_ROOM_M3_SNAPSHOT_LEN]);
uint32_t eden_room_m3_open_snapshot(eden_room_m2_control*,
    const uint8_t frame[EDEN_ROOM_M3_SNAPSHOT_LEN], eden_room_m3_snapshot**);
void eden_room_m3_snapshot_stop(eden_room_m3_snapshot*);
uint32_t eden_room_m3_room_lease(eden_room_v3_handle*, eden_room_m3_lease**, uint64_t now_ms);
uint32_t eden_room_m3_suspend(eden_room_v3_handle*, uint64_t now_ms);
/* Lend the same bound socket via the send callback. Keep the live pair handles.
   Install the returned routes and controls before the first tick. An empty slot has seat == 0.
   Stop each owned control with eden_room_m2_control_stop on departure or replacement.
   The lease is consumed and nulled when verification starts. The snapshot stays owned by the caller. */
uint32_t eden_room_m3_open_successor(const eden_room_m1_host_config*, const eden_dht_endpoint* seeds,
    size_t seed_count, const eden_room_m3_snapshot*, const eden_room_m3_voter*,
    const eden_room_m3_roster*, eden_room_m3_lease**, uint64_t term, uint64_t utc_ms,
    uint64_t now_ms, eden_room_m2_pair* const* pairs, size_t pair_count,
    eden_room_m3_restored_route routes[7], eden_room_v3_handle**);

/* One worker owns the room and its final admission/UDP dispatch. A frozen
 * attempt can cancel, but a retired attempt can only resend the same receipt.
 * Process and local room handles must stay live for preparation/activation.
 * Use the normal multi-host work API to perform a due reopen off-worker.
 * Initial host construction requires a positive current waiting observation.
 * Revoke before dispatch on scene exit. Freeze revokes it too. After cancel
 * or activation supply a fresh observation on the owner before any admission.
 * Waiting changes retain scratch memory and are independent of resource pause.
 */
enum { EDEN_ROOM_M3B_RECEIPT_BYTES = 144, EDEN_ROOM_M3B_MANIFEST_BYTES = 32 };
enum { EDEN_ROOM_M3B_PAIR_MARKER_LEN = EDEN_ROOM_M2_PAIR_OVERHEAD + 8 };

/* Direct stream sends are single-use. On OK, result gives the
 * UDP destination and byte count. NO_RESULT on seal permits a hub copy.
 * Stream ack also services the direct hold probe on the existing turn.
 * On open, result kind 7 has the proxy length (0 for feedback or probe), authenticated
 * sequence in first_sequence and term in incarnation. Only direct ingress
 * is accepted. Open needs up to EDEN_ROOM_M2_PAIR_PAYLOAD_MAX bytes scratch. */
#define EDEN_ROOM_M3B_STREAM_PAYLOAD_MAX (EDEN_ROOM_M2_PAIR_PAYLOAD_MAX - 8u)
uint32_t eden_room_m3b_pair_stream_seal(eden_room_m2_pair*, const uint8_t* packet, size_t length,
    uint8_t* out, size_t capacity, eden_room_m2_result*, uint64_t now_ms);
uint32_t eden_room_m3b_pair_stream_ack(eden_room_m2_pair*, uint8_t* out, size_t capacity,
    eden_room_m2_result*, uint64_t now_ms);
uint32_t eden_room_m3b_pair_stream_stalled(const eden_room_m2_pair*, uint64_t now_ms);
/* Worker monotonic time of an authenticated progress sample. NO_RESULT leaves out untouched. */
uint32_t eden_room_m3b_pair_stream_last_progress(const eden_room_m2_pair*, uint64_t* out);
uint64_t eden_room_m3b_pair_stream_holds(const eden_room_m2_pair*);
uint32_t eden_room_m3b_open_pair_packet(eden_room_m2_pair*, const eden_dht_endpoint* direct,
    const uint8_t*, size_t, uint8_t*, size_t, eden_room_m2_result*, uint64_t now_ms);
uint32_t eden_room_m3b_open_replacement_packet(eden_room_m2_pair*, const eden_room_m3b_retained_pairs*,
    const eden_dht_endpoint* direct, const uint8_t*, size_t, uint8_t*, size_t, eden_room_m2_result*);
uint32_t eden_room_m3b_pair_begin(eden_room_m2_pair*, const eden_room_m3b_retained_pairs*);
uint32_t eden_room_m3b_pair_marker(const eden_room_m2_pair*, uint8_t out[EDEN_ROOM_M3B_PAIR_MARKER_LEN]);
/* Commit only the exact bytes accepted by the reliable replacement carrier. */
uint32_t eden_room_m3b_pair_marker_queued(eden_room_m2_pair*, const uint8_t sent[EDEN_ROOM_M3B_PAIR_MARKER_LEN]);
uint32_t eden_room_m3b_pair_receive_marker(eden_room_m2_pair*, const uint8_t frame[EDEN_ROOM_M3B_PAIR_MARKER_LEN]);
uint32_t eden_room_m3b_pair_drained(const eden_room_m2_pair*);
/* Compute before installing the new term. Each endpoint supplies its local
 * handle for the shared pair on a successor-follower shadow. For an Installed
 * report on the old control, supply all the reporting member's retained pairs
 * (up to seven). Check the exact leg inventory before calling. Only a
 * sole survivor or a pairless former-chair leg can use the empty set.
 * Do not reuse a boundary across snapshot or membership changes.
 * A valid output buffer is zeroed on failure. */
uint32_t eden_room_m3b_shadow_boundary(const eden_room_m3b_retained_pairs*,
    const eden_room_m2_pair* const* pairs, size_t count, uint8_t out[32]);
uint32_t eden_room_m3b_pair_cancel(eden_room_m2_pair*, const eden_room_m3b_retained_pairs*);
uint32_t eden_room_m3b_pair_install(eden_room_m2_pair*, eden_room_m3b_retained_pairs*);

typedef struct eden_room_m3b_plan {
    const eden_room_m3_roster* predecessor;
    const eden_room_m3_roster* survivors;
    uint8_t candidate[16];
    uint8_t manifest[EDEN_ROOM_M3B_MANIFEST_BYTES];
} eden_room_m3b_plan;

uint32_t eden_room_m3b_pairs_prepare(const eden_room_m3_snapshot*, const eden_room_m3b_plan*,
    const uint8_t prepared[144], eden_room_m3b_retained_pairs**);
uint32_t eden_room_m3b_pairs_retire(eden_room_m3b_retained_pairs*, const eden_room_m3_snapshot*,
    const eden_room_m3b_plan*, const uint8_t retired[144]);
uint32_t eden_room_m3b_pairs_remove(eden_room_m3b_retained_pairs*, const uint8_t member[16]);
void eden_room_m3b_pairs_stop(eden_room_m3b_retained_pairs*);

/* Retiring host: after prepare use this live-worker collector, accept each
   old-control Installed once, retire_ready, then installed_stop. Close the
   receipt retry window immediately on authenticated completion. */
uint32_t eden_room_m3b_planned_survivors(eden_room_v3_handle*, const eden_room_m3b_plan*,
    const eden_room_m3_voter*, uint64_t now_ms, eden_room_m3b_installed**);
uint32_t eden_room_m3b_finish_retired_control(eden_room_v3_handle*);
/* Snapshot-side constructor. Only a recipient can open a snapshot. */
uint32_t eden_room_m3b_installed_start(const eden_room_m3_snapshot*, const eden_room_m3b_plan*,
    const uint8_t prepared[144], eden_room_m3b_installed**);
uint32_t eden_room_m3b_installed_accept(eden_room_m3b_installed*, eden_room_m2_control*,
    const uint8_t*, size_t);
void eden_room_m3b_installed_stop(eden_room_m3b_installed*);
uint32_t eden_room_m3b_retire_ready(eden_room_v3_handle*, const eden_room_m3b_plan*,
    const eden_room_m3_voter*, const eden_room_m3b_installed*, uint64_t now_ms, uint8_t out[144]);

/* Side 1 is successor, side 2 is follower. Phase 1 is Ready, phase 2 Installed.
   Seal once, keep the exact bytes across backpressure and report enqueue only
   on successful entry into the reliable replacement carrier. */
#define EDEN_ROOM_M3B_SHADOW_LEN 96
uint32_t eden_room_m3b_shadow_prepare(const eden_room_m3_snapshot*, const eden_room_m3b_plan*,
    const uint8_t prepared[144], const uint8_t member[16], uint32_t side, eden_room_m2_pair*,
    eden_room_m3b_shadow**);
uint32_t eden_room_m3b_shadow_seal(eden_room_m3b_shadow*, uint32_t phase, const uint8_t boundary[32],
    uint8_t out[EDEN_ROOM_M3B_SHADOW_LEN]);
uint32_t eden_room_m3b_shadow_queued(eden_room_m3b_shadow*, uint32_t phase);
uint32_t eden_room_m3b_shadow_open(eden_room_m3b_shadow*, uint32_t phase, const uint8_t boundary[32],
    const uint8_t input[EDEN_ROOM_M3B_SHADOW_LEN]);
uint32_t eden_room_m3b_shadow_confirmed(const eden_room_m3b_shadow*, uint32_t phase);
void eden_room_m3b_shadow_stop(eden_room_m3b_shadow*);
uint32_t eden_room_m3b_open_staged_successor(
    const eden_room_m1_host_config*, const eden_dht_endpoint* seeds, size_t seed_count,
    const eden_room_m3_snapshot*, const eden_room_m3_voter*, const eden_room_m3b_plan*,
    const uint8_t prepared[144], const uint8_t retired[144], eden_room_m3_lease**,
    uint64_t term, uint64_t utc_ms, uint64_t now_ms, const eden_room_m3b_shadow* const* shadows,
    size_t count, eden_room_m3_restored_route routes[7], eden_room_v3_handle**);
uint32_t eden_room_m3b_follow_staged(
    const eden_room_m3_snapshot*, eden_room_m3_voter*, eden_room_m2_pair*, const eden_room_m3b_plan*,
    const uint8_t prepared[144], const uint8_t retired[144], const eden_room_m3b_shadow*,
    uint64_t now_ms, const uint8_t request[EDEN_ROOM_M3_LEASE_REQUEST_LEN],
    const uint8_t (*ballots)[EDEN_ROOM_M3_BALLOT_LEN], size_t count, eden_room_m2_control**);
/* Optional one-hop participant relay. The room worker owns all handles and
 * installs only consent opened on the current admitted control. Let the
 * existing admission, control and gameplay queues dispatch first. Send
 * endpoint frames once under the caller's existing room allowance. If the
 * underlying carrier rejects a send, retain the immutable inner pair frame
 * and do not commit it as queued. Every pointer except the optional standby
 * must be valid for the call. Buffers and distinct pair handles must not alias.
 */
enum {
    EDEN_ROOM_M3B_RELAY_INNER = 1080, EDEN_ROOM_M3B_RELAY_FRAME = 1144,
    EDEN_ROOM_M3B_RELAY_INTENT = 49, EDEN_ROOM_M3B_RELAY_CONSENT = 57,
    EDEN_ROOM_M3B_RELAY_GRANT = 304,
    EDEN_ROOM_M3B_ROUTE_REPORT_KIND = 15, EDEN_ROOM_M3B_RELAY_RELEASE_KIND = 16,
    EDEN_ROOM_M3B_RELAY_RETURN_KIND = 21,
    EDEN_ROOM_M3B_ROUTE_REPORT = 74, EDEN_ROOM_M3B_RELAY_RELEASE = 72,
    EDEN_ROOM_M3B_RELAY_PROOF = 1, EDEN_ROOM_M3B_RELAY_CONTROL = 2, EDEN_ROOM_M3B_RELAY_DATA = 3,
    EDEN_ROOM_M3B_RELAY_STREAM = 4,
};
typedef struct eden_room_m3b_relay_pool eden_room_m3b_relay_pool;
typedef struct eden_room_m3b_relay_consent eden_room_m3b_relay_consent;
typedef struct eden_room_m3b_relay_path eden_room_m3b_relay_path;
typedef struct eden_room_m3b_relay_forwarder eden_room_m3b_relay_forwarder;
typedef struct eden_room_m3b_relay_standby eden_room_m3b_relay_standby;
typedef struct eden_room_m3b_relay_promotion eden_room_m3b_relay_promotion;
typedef struct {
    uint8_t relay[16];
    uint16_t leg_rtt_ms[2], spare_bytes_per_second;
} eden_room_m3b_relay_option;
typedef struct {
    uint32_t slot;
    uint64_t serial;
} eden_room_m3b_relay_choice;
typedef struct {
    const eden_room_m2_roster_info* roster;
    const eden_room_m3b_relay_consent* consent;
} eden_room_m3b_relay_state;
typedef struct {
    eden_dht_endpoint endpoint;
    uint32_t size, frame_class;
} eden_room_m3b_relay_output;
typedef uint32_t (*eden_room_m3b_relay_submit)(void*, eden_dht_endpoint, const uint8_t*, size_t);

uint32_t eden_room_m3b_relay_frame(const uint8_t*, size_t);
eden_room_m3b_relay_pool* eden_room_m3b_relay_pool_new(const eden_room_m2_roster_info*,
    const uint8_t room[16], uint64_t term, uint8_t capacity);
void eden_room_m3b_relay_pool_stop(eden_room_m3b_relay_pool*);
uint32_t eden_room_m3b_relay_intent(eden_room_m2_control*, uint32_t permit, uint8_t out[49]);
uint32_t eden_room_m3b_relay_pool_receive(eden_room_m3b_relay_pool*, eden_room_m2_control*,
    const uint8_t intent[49], uint32_t* changed);
uint32_t eden_room_m3b_relay_seal_consent(const eden_room_m3b_relay_pool*, eden_room_m2_control*,
    uint8_t out[57]);
eden_room_m3b_relay_consent* eden_room_m3b_relay_open_consent(eden_room_m2_control*,
    const uint8_t consent[57]);
/* Owned snapshot. Refresh when the pool seals a new one; free with consent_stop. */
eden_room_m3b_relay_consent* eden_room_m3b_relay_pool_consent(const eden_room_m3b_relay_pool*);
void eden_room_m3b_relay_consent_stop(eden_room_m3b_relay_consent*);
/* Options come only from two recent authenticated direct legs. One held
   allocation per relay. Active and standby each have an independent serial.
   Release only the removed path by serial. Cancel all pending paths with clear_standby.
   A standby allocation is owned by the single frozen attempt, not a new seat. */
uint32_t eden_room_m3b_relay_allocate(eden_room_m3b_relay_pool*, const uint8_t endpoints[2][16],
    const eden_room_m3b_relay_option*, size_t count, const eden_room_m3b_relay_standby*,
    eden_room_v3_entropy, void* entropy_context, eden_room_m3b_relay_choice*);
/* Use current authenticated reachability options. Metrics come from admitted
   reports and the other fields of the options are ignored for reported ranking. */
uint32_t eden_room_m3b_relay_allocate_reported(eden_room_m3b_relay_pool*, const uint8_t endpoints[2][16],
    const eden_room_m3b_relay_option*, size_t count, const eden_room_m3b_relay_standby*, uint64_t now,
    eden_room_v3_entropy, void* entropy_context, eden_room_m3b_relay_choice*);
typedef struct {
    uint16_t hub_rtt_ms[2];
    uint32_t rejected_sum_ms, selected_sum_ms;
} eden_room_m3b_relay_hub_rtt;
/* Initialize hub_rtt_ms in endpoint order, with zero for a missing sample.
   Compare authenticated sampled candidates with the known hub sum plus 33 ms.
   The output sums are the lowest rejected sum and the allocated relay sum,
   respectively, or zero when absent. The outputs must not alias other inputs. */
uint32_t eden_room_m3b_relay_allocate_reported_with_hub_rtt(eden_room_m3b_relay_pool*,
    const uint8_t endpoints[2][16], const eden_room_m3b_relay_option*, size_t count,
    const eden_room_m3b_relay_standby*, uint64_t now, eden_room_v3_entropy, void* entropy_context,
    eden_room_m3b_relay_hub_rtt*, eden_room_m3b_relay_choice*);
typedef struct eden_room_m3b_relay_release_receipt eden_room_m3b_relay_release_receipt;
typedef struct {
    uint64_t report_throttled, release_unapplied, release_throttled;
} eden_room_m3b_relay_feedback_counts;
/* Direct proof turnaround for the live pair, or zero if absent (including NULL).
   Read in the report pass. Includes peer processing and proof dispatch.
   Frozen at proof time, even over a long match. Data and ACKs do not
   refresh it. Fallback clears it. A new proof can replace it after both
   recovery cutovers. Ambiguous samples are zero, same-tick samples one. */
uint16_t eden_room_m3b_relay_leg_rtt_ms(const eden_room_m2_pair*);
/* RTTs are in authenticated roster order. Own and unused entries are zero.
   Use zero spare immediately on local withdrawal, even before the new consent
   snapshot arrives. Keep sealed frames in control order across backpressure. */
/* forwarder (nullable): this member's forwarder. With it, a non-zero spare_bytes_per_second means
   willing and the core reports the forwarder's measured headroom (32 B units, R1366); zero stays zero. */
uint32_t eden_room_m3b_relay_report_seal(eden_room_m2_control*, const eden_room_m3b_relay_consent*,
    const eden_room_m3b_relay_forwarder* forwarder, const uint16_t rtt_ms[8], uint16_t spare_bytes_per_second, uint64_t now,
    uint8_t out[EDEN_ROOM_M3B_ROUTE_REPORT]);
/* A report delivered before the receive interval opens returns NO_RESULT.
   The most recent authenticated row is retained until the next ranking slot. */
uint32_t eden_room_m3b_relay_report_accept(eden_room_m3b_relay_pool*, eden_room_m2_control*,
    const uint8_t report[EDEN_ROOM_M3B_ROUTE_REPORT], uint64_t now);
#define EDEN_ROOM_M3B_ROUTE_REPORT_V2 108
#define EDEN_ROOM_M3B_ACK_DELAY_UNKNOWN UINT16_MAX
#define EDEN_ROOM_M3B_ROUTE_LOSS_UNKNOWN UINT16_MAX
#define EDEN_ROOM_M3B_ROUTE_REQUEST_DETOUR 1
#define EDEN_ROOM_M3B_ROUTE_RETURN_DIRECT 2
typedef struct eden_room_m3b_relay_leg_sample {
    uint16_t srtt_ms, rttvar_ms, loss_basis_points;
} eden_room_m3b_relay_leg_sample;
typedef struct eden_room_m3b_relay_stream_timing {
    eden_room_m3b_relay_leg_sample leg;
    uint16_t mean_ack_delay_ms;
    uint64_t sampled_at_ms;
} eden_room_m3b_relay_stream_timing;
/* Note a successful UDP submission of a direct stream frame immediately
   after send, before sealing another frame on this pair. No sample is
   recorded for a failed send. This never changes delivery or proof state. */
uint32_t eden_room_m3b_relay_note_stream_dispatch(eden_room_m2_pair*, const uint8_t* frame,
    size_t bytes, uint64_t now_ms);
/* Read live direct-leg timing after processing this turn's gameplay ACKs. */
uint32_t eden_room_m3b_relay_stream_sample(const eden_room_m2_pair*, uint64_t now_ms,
    eden_room_m3b_relay_stream_timing* out);
typedef struct eden_room_m3b_route_evidence {
    uint64_t roster_generation;
    uint8_t capable;
    uint8_t proved[8], stranded[8], forwarding[8];
} eden_room_m3b_route_evidence;
typedef struct eden_room_m3b_route_decision {
    uint32_t action;
    uint8_t endpoints[2][16];
    uint8_t relay[16];
    uint64_t serial;
} eden_room_m3b_route_decision;

uint32_t eden_room_enable_room_routing(eden_room_v3_handle*);
/* Enable before ticking. Bit 3 is effective only with room routing (bit 2). */
uint32_t eden_room_enable_creator_links(eden_room_v3_handle*, uint32_t on);
uint32_t eden_room_m3b_creator_links_capable(const eden_room_m2_control*);
uint32_t eden_room_m3b_member_admission_capable(const eden_room_m2_control*);

/* Creator's admission control uses the carrier's existing ordered channel.
   A submit callback returns zero only after queueing the complete frame.
   It must not reenter the adapter, and the frame is borrowed for the call. */
#define EDEN_ROOM_M3B_ADMISSION_NOMINATION_BYTES 84u
#define EDEN_ROOM_M3B_ADMISSION_CONTROL_MAX 196u
typedef uint32_t (*eden_room_m3b_admission_submit_control)(void*, const uint8_t*, size_t);
typedef struct {
    uint64_t seat, until_ms;
    eden_dht_endpoint observed;
} eden_room_m3b_admission_attachment;
uint32_t eden_room_m3b_admission_nominate(eden_room_v3_handle*, uint64_t carrier_seat,
    eden_room_m2_control*, uint64_t utc_seconds, uint64_t now_ms,
    uint8_t out[EDEN_ROOM_M3B_ADMISSION_NOMINATION_BYTES]);
uint32_t eden_room_m3b_admission_control(eden_room_v3_handle*, uint64_t carrier_seat,
    eden_room_m2_control*, const uint8_t* frame, size_t length, uint64_t utc_seconds,
    uint64_t now_ms, eden_room_m3b_admission_submit_control, void* context);
uint32_t eden_room_m3b_admission_service(eden_room_v3_handle*, uint64_t carrier_seat,
    eden_room_m2_control*, uint64_t now_ms, eden_room_m3b_admission_submit_control, void* context);
/* Carried connections are keyed by the seat returned here and by open_carried.
   The observed tuple is an optional untrusted introduction hint, zero when
   absent. It is never an ENet peer address or a tunnel destination.
   Consume the Join proof before committing the seat. */
uint32_t eden_room_m3b_next_carried_attachment(eden_room_v3_handle*, uint64_t now_ms,
    eden_room_m3b_admission_attachment*);
uint32_t eden_room_m3b_verify_carried_attach(eden_room_v3_handle*, uint64_t seat, uint64_t now_ms,
    const uint8_t challenge[16], const uint8_t* fields, size_t length, const uint8_t proof[32]);
uint32_t eden_room_m3b_commit_carried(eden_room_v3_handle*, uint64_t seat, uint64_t now_ms);
uint32_t eden_room_m3b_seal_carried(eden_room_v3_handle*, uint64_t seat, uint64_t now_ms,
    const uint8_t* plain, size_t length, uint8_t* wire, size_t capacity,
    eden_dht_endpoint* target, size_t* written);
uint32_t eden_room_m3b_open_carried(eden_room_v3_handle*, eden_dht_endpoint source, uint64_t now_ms,
    const uint8_t* wire, size_t length, uint8_t* plain, size_t capacity, uint64_t* seat,
    size_t* written);

/* Member side. Reuse the same forwarder as ordinary room traffic. UDP
   callbacks use eden_room_m1_send's status values, and control callbacks
   borrow the admitted creator control's ordered transport for this call.
   Feed only the datagram's actual receive source. The selected destination
   always comes from the core's bound path. */
uint32_t eden_room_m3b_admission_member_begin(eden_room_m3b_relay_forwarder*,
    eden_room_m2_control*, uint64_t now_ms, eden_room_v3_entropy, void* context);
uint32_t eden_room_m3b_admission_member_control(eden_room_m3b_relay_forwarder*,
    eden_room_m2_control*, uint64_t now_ms, const uint8_t* frame, size_t length,
    eden_room_m1_send send_udp, void* context);
uint32_t eden_room_m3b_admission_member_receive(eden_room_m3b_relay_forwarder*,
    eden_room_m2_control*, uint64_t now_ms, eden_dht_endpoint source,
    const uint8_t* wire, size_t length, eden_room_m1_send send_udp,
    eden_room_m3b_admission_submit_control, void* context);
uint32_t eden_room_m3b_admission_member_forward(eden_room_m3b_relay_forwarder*,
    eden_room_m2_control*, uint64_t now_ms, eden_dht_endpoint source,
    const uint8_t* wire, size_t length, eden_room_m1_send send_udp, void* context);
/* Tear down forwarding and withdraw publication before dropping the control. */
void eden_room_m3b_admission_member_clear(eden_room_v3_handle*, eden_room_m3b_relay_forwarder*);
/* Reconcile the carrier's admitted nomination on its original DHT handle
   before ticking, including after clearing the forwarder or a failed route. */
uint32_t eden_room_m3b_admission_sync_publications(eden_room_v3_handle*,
    eden_room_m3b_relay_forwarder*, eden_room_m2_control*, uint64_t now_ms);
/* Returns 1 if the last synchronization left a nomination on the DHT worker,
   else 0. Synchronize before reading to apply expiry and revocation. */
uint32_t eden_room_m3b_admission_publishing(const eden_room_v3_handle*);

/* Outside admission and volunteering. Enable before the first tick to
   discover and use an outside path. Forwarding for other rooms is controlled
   separately by the activity flags and starts disabled. Call service on the
   room worker as activity changes, including opt-out. For a joining guest,
   use take_guest_with_admission and the usual guest_admission_take endpoint. */
#define EDEN_ROOM_M3B_VOLUNTEER_OPTED_IN 1u
#define EDEN_ROOM_M3B_VOLUNTEER_ALLOW_NEW 2u
#define EDEN_ROOM_M3B_VOLUNTEER_RECLAIM 4u
#define EDEN_ROOM_M3B_VOLUNTEER_REFRESH 8u
#define EDEN_ROOM_M3B_VOLUNTEER_RENEWAL_WIRE 73u
/* Code-free worker for a volunteer outside a room. The caller owns the UDP
   socket; configure host=0 and use_lan=0, with a real bound port. Use the
   existing ingress, routing start, tick and stop operations on the handle. */
uint32_t eden_room_m3b_volunteer_open(const eden_room_v3_config*,
    const eden_dht_endpoint* seeds, uint32_t count, eden_room_m1_send send_udp,
    void* context, uint64_t utc_seconds, uint64_t now_ms, eden_room_v3_handle** out);
uint32_t eden_room_m3b_volunteer_admission_enable(eden_room_v3_handle*, uint32_t enabled);
uint32_t eden_room_m3b_volunteer_service(eden_room_v3_handle*, uint64_t now_ms, uint32_t activity);
uint32_t eden_room_m3b_volunteer_counts(eden_room_v3_handle*, uint64_t* busy, uint64_t* unused);
/* Call on the owning room worker. The send callback must not re-enter the
   core. Pass the actual UDP receive source. Reuse the room's forwarder for its
   byte window and pass a send callback backed by the existing queue. Service
   local admission and gameplay first. Apply RECLAIM before granting a local
   blocked pair. OK consumes the frame, possibly with no renewal reply. */
uint32_t eden_room_m3b_volunteer_forward(eden_room_v3_handle*, eden_room_m3b_relay_forwarder*,
    uint64_t now_ms, eden_dht_endpoint source, const uint8_t* wire, size_t length,
    eden_room_m1_send send_udp, void* context);

/* Outside seats use the same attachment record and Join proof contract as
   member-carried seats. Use these entry points for the outside route. */
uint32_t eden_room_m3b_next_outside_attachment(eden_room_v3_handle*, uint64_t now_ms,
    eden_room_m3b_admission_attachment*);
uint32_t eden_room_m3b_verify_outside_attach(eden_room_v3_handle*, uint64_t seat, uint64_t now_ms,
    const uint8_t challenge[16], const uint8_t* fields, size_t length, const uint8_t proof[32]);
uint32_t eden_room_m3b_commit_outside(eden_room_v3_handle*, uint64_t seat, uint64_t now_ms);
uint32_t eden_room_m3b_seal_outside(eden_room_v3_handle*, uint64_t seat, uint64_t now_ms,
    const uint8_t* plain, size_t length, uint8_t* wire, size_t capacity,
    eden_dht_endpoint* target, size_t* written);
uint32_t eden_room_m3b_open_outside(eden_room_v3_handle*, eden_dht_endpoint source, uint64_t now_ms,
    const uint8_t* wire, size_t length, uint8_t* plain, size_t capacity, uint64_t* seat,
    size_t* written);

/* Send renewals on existing mapping maintenance opportunities. Keep the
   monotonic room clock and use the actual receive source for ACKs. The open
   functions consume a lease ACK and have no application-data output. */
uint32_t eden_room_m3b_admission_endpoint_seal_volunteer_renewal(
    eden_room_m3b_admission_endpoint*, uint64_t now_ms, uint32_t opportunity,
    uint8_t* wire, size_t capacity, eden_dht_endpoint* target, size_t* written);
uint32_t eden_room_m3b_admission_endpoint_open_volunteer_renewal(
    eden_room_m3b_admission_endpoint*, uint64_t now_ms, eden_dht_endpoint source,
    const uint8_t* wire, size_t length);
uint32_t eden_room_m3b_seal_outside_renewal(eden_room_v3_handle*, uint64_t seat, uint64_t now_ms,
    uint32_t opportunity, uint8_t* wire, size_t capacity, eden_dht_endpoint* target, size_t* written);
uint32_t eden_room_m3b_open_outside_renewal(eden_room_v3_handle*, eden_dht_endpoint source,
    uint64_t now_ms, const uint8_t* wire, size_t length);

/* Use the admission-aware step and allocation together in a creator room.
   The handle supplies the live carried seats; callers cannot mark a pair.
   worker_now uses the worker clock for seat liveness. pool_now uses the
   pool clock for route timing, in milliseconds. */
uint32_t eden_room_m3b_admission_route_step(eden_room_v3_handle*, eden_room_m3b_relay_pool*,
    const eden_room_m3b_route_evidence*, uint64_t worker_now, uint64_t pool_now,
    eden_room_m3b_route_decision* out);
uint32_t eden_room_m3b_admission_allocate_route(eden_room_v3_handle*, eden_room_m3b_relay_pool*,
    const eden_room_m3b_route_evidence*, const eden_room_m3b_route_decision*,
    uint64_t worker_now, uint64_t pool_now,
    eden_room_v3_entropy, void* entropy_context, eden_room_m3b_relay_choice* out);
uint32_t eden_room_m3b_relay_control_capable(const eden_room_m2_control*);
/* proved, stranded and forwarding are mutual graph masks in authenticated
   roster order. A decision does not change any grant or carrier. */
uint32_t eden_room_m3b_relay_route_step(eden_room_m3b_relay_pool*, const eden_room_m3b_route_evidence*,
    uint64_t now_ms, eden_room_m3b_route_decision* out);
/* Revalidate a request from relay_route_step, allocate, then seal the
   existing grant frame to the remote participants. Prove before switching. */
uint32_t eden_room_m3b_relay_allocate_room_route(eden_room_m3b_relay_pool*,
    const eden_room_m3b_route_evidence*, const eden_room_m3b_route_decision*,
    uint64_t now_ms, eden_room_v3_entropy, void* entropy_context, eden_room_m3b_relay_choice*);
typedef struct {
    uint8_t nonce[16], members[2][16];
} eden_room_m3b_relay_room_grant;
uint32_t eden_room_m3b_relay_forwarder_install_room(eden_room_m3b_relay_forwarder*, eden_room_m2_control*,
    const eden_room_m3b_relay_consent*, const uint8_t grant[EDEN_ROOM_M3B_RELAY_GRANT],
    eden_room_m3b_relay_room_grant* out);
uint32_t eden_room_m3b_relay_forwarder_clear_room(eden_room_m3b_relay_forwarder*, const uint8_t nonce[16]);
/* A grant naming this member as relay that no install path took: OK seals the
   existing release (EDMI 16) for it, to send on the same control; the
   coordinator frees the pair's slot. Once per grant; NO_RESULT for a forged,
   replayed, already held or foreign grant, or over the release allowance. */
uint32_t eden_room_m3b_relay_forwarder_refusal_seal(eden_room_m3b_relay_forwarder*, eden_room_m2_control*,
    const eden_room_m3b_relay_consent*, const uint8_t grant[EDEN_ROOM_M3B_RELAY_GRANT], uint64_t now_ms,
    uint8_t out[EDEN_ROOM_M3B_RELAY_RELEASE]);
/* OK if this exact room allocation is still installed, NO_RESULT if absent. */
uint32_t eden_room_m3b_relay_forwarder_has_room(const eden_room_m3b_relay_forwarder*, const uint8_t nonce[16]);
/* Call only after install_room returned OK, with the returned nonce and
   current admitted control and consent. OK means this live grant serves a
   blocked pair: reclaim the outside place through the existing Close path.
   NO_RESULT means no reclaim (including latency, unspecified, or stale).
   Never reuse a nonce from an earlier install when processing a refusal. */
uint32_t eden_room_m3b_relay_forwarder_room_reclaims(const eden_room_m3b_relay_forwarder*,
    const eden_room_m2_control*, const eden_room_m3b_relay_consent*, const uint8_t nonce[16]);
/* OK when a join of this member's own room found no room beside the outside route it carries, within the
   last Join window (R1366): give the outside route back through the existing Close path. Else NO_RESULT. */
uint32_t eden_room_m3b_relay_forwarder_join_reclaims_outside(const eden_room_m3b_relay_forwarder*, uint64_t now);
/* R1366: stream copies this helper dropped because it holds no route for them (refused, released, never granted). */
uint64_t eden_room_m3b_relay_forwarder_stream_unrouted(const eden_room_m3b_relay_forwarder*);
/* R1366: the application's expected busiest-window bytes per 1.071 s window, both directions, of one routed
   pair and of a join tunnel per other member (the core holds no game figure). 0 = unknown:
   acceptance is then by the byte budget's drop order alone. Set on each member's forwarder and the creator's pool. */
uint32_t eden_room_m3b_relay_forwarder_set_peaks(eden_room_m3b_relay_forwarder*, uint32_t pair_bytes,
    uint32_t tunnel_bytes_per_member);
uint32_t eden_room_m3b_relay_pool_set_peaks(eden_room_m3b_relay_pool*, uint32_t pair_bytes,
    uint32_t tunnel_bytes_per_member);
/* OK for an authenticated room grant, NO_RESULT for a legacy or transfer grant. */
uint32_t eden_room_m3b_relay_path_is_room_route(const eden_room_m3b_relay_path*);
/* Pass the two proved legs in grant member order. All grants on a
   forwarder share its queues and allowances, after local gameplay. */
uint32_t eden_room_m3b_relay_forwarder_receive_room(eden_room_m3b_relay_forwarder*, eden_room_m2_pair* leg_a,
    eden_room_m2_pair* leg_b, const eden_room_m3b_relay_state*, eden_dht_endpoint source,
    const uint8_t* wire, size_t bytes);
uint32_t eden_room_m3b_relay_forwarder_stream_room(eden_room_m3b_relay_forwarder*, eden_room_m2_pair* leg_a,
    eden_room_m2_pair* leg_b, const eden_room_m3b_relay_state*, eden_dht_endpoint source,
    const uint8_t* wire, size_t bytes, uint64_t now, uint8_t scratch[EDEN_ROOM_M3B_RELAY_FRAME],
    eden_room_m3b_relay_submit, void* context);
uint32_t eden_room_m3b_relay_forwarder_dispatch_room(eden_room_m3b_relay_forwarder*, eden_room_m2_pair* leg_a,
    eden_room_m2_pair* leg_b, const eden_room_m3b_relay_state*, const uint8_t nonce[16], uint64_t now,
    uint8_t scratch[EDEN_ROOM_M3B_RELAY_FRAME], eden_room_m3b_relay_submit, void* context);
/* sampled_at_ms is the local time of the newest gameplay observation. Keep
   already sealed frames in member control order across backpressure. */
/* forwarder: as for eden_room_m3b_relay_report_seal. */
uint32_t eden_room_m3b_relay_report_v2_seal(eden_room_m2_control*, const eden_room_m3b_relay_consent*,
    const eden_room_m3b_relay_forwarder* forwarder, const eden_room_m3b_relay_leg_sample legs[8], uint16_t spare_bytes_per_second,
    uint16_t mean_ack_delay_ms, uint64_t sampled_at_ms, uint64_t now_ms, uint8_t out[EDEN_ROOM_M3B_ROUTE_REPORT_V2]);
/* spare_bytes_per_second: 0 = the creator carries no routes; any other value = willing, and the pool
   fills the creator's row with its measured headroom (its one helper allowance, its carried routes at
   the pool's pair figure from relay_pool_set_peaks). */
uint32_t eden_room_m3b_relay_observe_local(eden_room_m3b_relay_pool*,
    const eden_room_m3b_relay_leg_sample legs[8], uint16_t spare_bytes_per_second,
    uint16_t mean_ack_delay_ms, uint64_t sampled_at_ms, uint64_t now_ms);
/* Supply PAIR samples for the creator as an endpoint. Continue supplying
 * admitted-transport RTTs separately through relay_observe_local. */
uint32_t eden_room_m3b_relay_observe_creator_pairs(eden_room_m3b_relay_pool*,
    const eden_room_m3b_relay_leg_sample legs[8], uint16_t mean_ack_delay_ms,
    uint64_t sampled_at_ms, uint64_t now_ms);
uint32_t eden_room_m3b_relay_report_v2_accept(eden_room_m3b_relay_pool*, eden_room_m2_control*,
    const uint8_t* frame, size_t length, uint64_t now_ms);
uint32_t eden_room_m3b_relay_path_release_seal(const eden_room_m3b_relay_path*, eden_room_m2_control*,
    uint64_t now, uint8_t out[EDEN_ROOM_M3B_RELAY_RELEASE]);
uint32_t eden_room_m3b_relay_forwarder_release_seal(const eden_room_m3b_relay_forwarder*, eden_room_m2_control*,
    uint32_t standby, uint64_t now, uint8_t out[EDEN_ROOM_M3B_RELAY_RELEASE]);
/* A successful accept frees the exact grant. Fan out once to the other live
   grant participants. Free the receipt after sealing their notices. */
uint32_t eden_room_m3b_relay_release_accept(eden_room_m3b_relay_pool*, eden_room_m2_control*,
    const uint8_t release[EDEN_ROOM_M3B_RELAY_RELEASE], uint64_t now, eden_room_m3b_relay_release_receipt** out);
/* Use the issuing pool's room, term and roster generation with its serial.
   On success, seal one notice for each admitted grant participant and queue
   the notices in control order before a replacement grant. Free the receipt
   with eden_room_m3b_relay_release_receipt_stop. A stale or repeated release
   returns NO_RESULT. A nonnull output slot is cleared on failure. */
uint32_t eden_room_m3b_relay_release_with_notice(eden_room_m3b_relay_pool*, const uint8_t room[16],
    uint64_t term, uint64_t roster_generation, uint64_t serial, eden_room_m3b_relay_release_receipt** out);
/* Call for RETURN_DIRECT using the same clock sample as relay_route_step.
 * The receipt seals either a healthy EDMI 21 or an immediate EDMI 16. */
uint32_t eden_room_m3b_relay_return_room_route(eden_room_m3b_relay_pool*, const uint8_t room[16],
    uint64_t term, uint64_t roster_generation, uint64_t serial, uint64_t now,
    eden_room_m3b_relay_release_receipt** out);
/* End the creator's own route and notify the other participants. A failed
 * carrier is barred for this pair. On a healthy return use return_room_route
 * instead, then apply that receipt to the local endpoint with return_own. */
uint32_t eden_room_m3b_relay_release_own(eden_room_m3b_relay_pool*, uint64_t serial,
    uint32_t failed, uint64_t now_ms, eden_room_m3b_relay_release_receipt** out);
uint32_t eden_room_m3b_relay_return_own(const eden_room_m3b_relay_release_receipt*,
    eden_room_m3b_relay_path*, uint64_t* drain_until_ms);
uint32_t eden_room_m3b_relay_release_notice_seal(eden_room_m3b_relay_release_receipt*, eden_room_m2_control*,
    uint8_t out[EDEN_ROOM_M3B_RELAY_RELEASE]);
/* Pass up to six live endpoint paths (current and standby) and an optional
   forwarder. For each set bit 0–5 drop the matching indexed endpoint path
   and run its pair route-loss handling. Bit 8 reports that the core cleared
   the matching forwarder grant and its queue. With no match this is a no-op. */
uint32_t eden_room_m3b_relay_release_notice_open(eden_room_m2_control*,
    const uint8_t notice[EDEN_ROOM_M3B_RELAY_RELEASE], const eden_room_m3b_relay_path* const* paths,
    size_t count, eden_room_m3b_relay_forwarder*, uint32_t* matched_paths);
typedef struct eden_room_m3b_chair_stream eden_room_m3b_chair_stream;
/* Opens an authenticated EDMI 21 once. Keep the matching nonce for receiving
 * until drain_until_ms; stop sending immediately and erase it on EDMI 16 or
 * when no longer authorized. At expiry free the paths and remove the grant
 * from the local room carrier. Nonnull outputs are zeroed on failure.
 * Arrays are optional at count zero; live handles and outputs must not alias. */
uint32_t eden_room_m3b_relay_return_notice_open(eden_room_m2_control*,
    const uint8_t notice[EDEN_ROOM_M3B_RELAY_RELEASE], uint64_t now,
    eden_room_m3b_relay_path* const* paths, size_t path_count,
    eden_room_m3b_chair_stream* const* chair_paths, size_t chair_count,
    eden_room_m3b_relay_forwarder* room_relay, uint8_t nonce[16], uint64_t* drain_until_ms);
void eden_room_m3b_relay_release_receipt_stop(eden_room_m3b_relay_release_receipt*);
uint32_t eden_room_m3b_relay_feedback_stats(const eden_room_m3b_relay_pool*, eden_room_m3b_relay_feedback_counts*);
uint32_t eden_room_m3b_relay_release(eden_room_m3b_relay_pool*, uint64_t serial);
uint32_t eden_room_m3b_relay_grant(const eden_room_m3b_relay_pool*, eden_room_m2_control*,
    uint8_t slot, uint32_t standby, uint8_t out[304]);
eden_room_m3b_relay_path* eden_room_m3b_relay_path_new(eden_room_m2_pair*, eden_room_m2_control*,
    const eden_room_m3b_relay_consent*, const uint8_t grant[304], const eden_room_m3b_relay_standby*,
    uint64_t now, eden_room_v3_entropy, void* entropy_context);
/* The creator opens its own end of its allocation exactly once. */
eden_room_m3b_relay_path* eden_room_m3b_relay_path_own(eden_room_m3b_relay_pool*, uint8_t slot,
    eden_room_m2_pair*, uint64_t now_ms, eden_room_v3_entropy, void* entropy_context);
void eden_room_m3b_relay_path_stop(eden_room_m3b_relay_path*);
/* Copy the installed EDMR nonce as a routing hint, available before proof.
 * A valid 16-byte output is zeroed on failure. The receiver still verifies the frame. */
uint32_t eden_room_m3b_relay_path_nonce(const eden_room_m3b_relay_path*, uint8_t out[16]);
uint32_t eden_room_m3b_relay_prove(eden_room_m3b_relay_path*, eden_room_m2_pair* leg,
    const eden_room_m3b_relay_state*, uint64_t now, uint8_t frame[1144], eden_room_m3b_relay_output*);
uint32_t eden_room_m3b_relay_receive_proof(eden_room_m3b_relay_path*, eden_room_m2_pair* leg,
    const eden_room_m3b_relay_state*, eden_dht_endpoint source, const uint8_t*, size_t, uint64_t now,
    uint8_t reply[1144], eden_room_m3b_relay_output*);
uint32_t eden_room_m3b_relay_proved(const eden_room_m3b_relay_path*);
/* 1 for a room grant's unproved expiry or stream stall. Read-only. */
uint32_t eden_room_m3b_relay_room_route_failed(const eden_room_m3b_relay_path*, uint64_t now_ms);
/* Opened inner bytes still need the named end-to-end pair or control check. */
uint32_t eden_room_m3b_relay_wrap(eden_room_m3b_relay_path*, const eden_room_m2_pair*,
    eden_room_m2_pair* leg, const eden_room_m3b_relay_state*, uint32_t frame_class, const uint8_t*, size_t,
    uint8_t frame[1144], eden_room_m3b_relay_output*);
uint32_t eden_room_m3b_relay_open(eden_room_m3b_relay_path*, const eden_room_m2_pair*,
    eden_room_m2_pair* leg, const eden_room_m3b_relay_state*, eden_dht_endpoint source,
    const uint8_t*, size_t, uint8_t inner[1080], eden_room_m3b_relay_output*);
/* Live stream relay, using different pair and leg handles and disjoint buffers.
   NO_RESULT allows the DATA copy to use the hub. The budget counter distinguishes
   allowance declines from holds. On successful open, kind 7 with zero bytes
   is internal feedback. The result's first_sequence and incarnation are the
   authenticated sequence and term. Tick stream_ack on each worker pass. */
/* A chair grant reuses an admitted room connection. Reliable pair data never
 * uses this carrier. Empty input to seal requests paced stream feedback.
 * A successful open with zero bytes is feedback. Buffers may not alias. */
typedef uint32_t (*eden_room_m3b_chair_submit)(void*, const uint8_t*, size_t);
eden_room_m3b_chair_stream* eden_room_m3b_chair_grant_open(
    eden_room_m2_pair*, eden_room_m2_control*, const eden_room_m3b_relay_consent*, const uint8_t[304]);
void eden_room_m3b_chair_stream_stop(eden_room_m3b_chair_stream*);
uint32_t eden_room_m3b_chair_stream_nonce(const eden_room_m3b_chair_stream*, uint8_t[16]);
uint32_t eden_room_m3b_chair_stream_stalled(const eden_room_m3b_chair_stream*, uint64_t);
uint32_t eden_room_m3b_chair_stream_seal(eden_room_m3b_chair_stream*, eden_room_m2_pair*,
    const eden_room_m2_control*, const uint8_t*, size_t, uint64_t, uint8_t[1080], size_t*);
uint32_t eden_room_m3b_chair_stream_open(eden_room_m3b_chair_stream*, eden_room_m2_pair*,
    const eden_room_m2_control*, const uint8_t*, size_t, uint64_t, uint8_t[1024], size_t*);
uint32_t eden_room_m3b_chair_stream_forward(eden_room_m3b_relay_pool*,
    const eden_room_m2_control* sender, const eden_room_m2_control* recipient,
    const uint8_t*, size_t, uint64_t, eden_room_m3b_chair_submit, void*);
uint32_t eden_room_m3b_chair_stream_release_seal(
    const eden_room_m3b_chair_stream*, eden_room_m2_control*, uint64_t, uint8_t[72]);
/* Open once. Bit 8/9 reports release at the old/room forwarder respectively.
 * A chair stream is withdrawn only when its grant nonce matches the result. */
uint32_t eden_room_m3b_relay_release_notice_open_v2(eden_room_m2_control*, const uint8_t[72],
    const eden_room_m3b_relay_path* const*, size_t, eden_room_m3b_relay_forwarder*,
    eden_room_m3b_relay_forwarder*, uint32_t*, uint8_t[16]);

/* stream_seal declines game data (NO_RESULT: send it the old way) until this
   end has opened a stream frame from the far end on this route. Until then
   stream_ack, called on every pass as before, sends this proved end's empty
   announcement at most once per pass. */
uint32_t eden_room_m3b_relay_stream_seal(eden_room_m3b_relay_path*, eden_room_m2_pair*,
    eden_room_m2_pair* leg, const eden_room_m3b_relay_state*, const uint8_t*, size_t, uint64_t now,
    uint8_t frame[1144], eden_room_m3b_relay_output*);
uint32_t eden_room_m3b_relay_stream_ack(eden_room_m3b_relay_path*, eden_room_m2_pair*,
    eden_room_m2_pair* leg, const eden_room_m3b_relay_state*, uint64_t now,
    uint8_t frame[1144], eden_room_m3b_relay_output*);
uint32_t eden_room_m3b_relay_stream_open(eden_room_m3b_relay_path*, eden_room_m2_pair*,
    eden_room_m2_pair* leg, const eden_room_m3b_relay_state*, eden_dht_endpoint source,
    const uint8_t*, size_t, uint64_t now, uint8_t inner[1080], uint8_t* plaintext, size_t capacity,
    eden_room_m2_result*);
uint64_t eden_room_m3b_relay_stream_budget_dropped(const eden_room_m3b_relay_path*);
/* Feed the sealed pair output through relay_peek and relay_queued as with
   coordinator fallback. On loss, rewind the same retained frames. */
uint32_t eden_room_m3b_relay_stage(eden_room_m2_pair*, const uint8_t*, size_t, uint64_t* sequence);
void eden_room_m3b_relay_lost(eden_room_m2_pair*);
eden_room_m3b_relay_forwarder* eden_room_m3b_relay_forwarder_new(const uint8_t member[16]);
void eden_room_m3b_relay_forwarder_stop(eden_room_m3b_relay_forwarder*);
/* Copy the installed EDMR nonce for the current (0) or standby (1) grant.
 * An empty slot has no result. A valid output is zeroed on failure. */
uint32_t eden_room_m3b_relay_forwarder_nonce(const eden_room_m3b_relay_forwarder*,
    uint32_t standby, uint8_t out[16]);
void eden_room_m3b_relay_forwarder_consent(eden_room_m3b_relay_forwarder*, uint32_t permit);
uint32_t eden_room_m3b_relay_forwarder_install(eden_room_m3b_relay_forwarder*, eden_room_m2_control*,
    const eden_room_m3b_relay_consent*, const uint8_t grant[304], const eden_room_m3b_relay_standby*,
    uint8_t ordered_members[2][16]);
uint32_t eden_room_m3b_relay_forwarder_receive(eden_room_m3b_relay_forwarder*,
    eden_room_m2_pair* leg_a, eden_room_m2_pair* leg_b, const eden_room_m3b_relay_state*,
    eden_dht_endpoint source, const uint8_t*, size_t, uint32_t standby);
typedef struct {
    uint64_t forwarded, budget_dropped, send_dropped;
} eden_room_m3b_relay_stream_stats;
/* The frame and output scratch cannot alias. Submit accepts one physical
   send with room allowance and must not re-enter the adapter. A rejected
   stream datagram is dropped, never queued. */
uint32_t eden_room_m3b_relay_forwarder_stream(eden_room_m3b_relay_forwarder*,
    eden_room_m2_pair* leg_a, eden_room_m2_pair* leg_b, const eden_room_m3b_relay_state*,
    eden_dht_endpoint source, const uint8_t*, size_t, uint64_t now, uint8_t frame[1144],
    eden_room_m3b_relay_submit, void* context);
uint32_t eden_room_m3b_relay_forwarder_stream_stats(const eden_room_m3b_relay_forwarder*,
    eden_room_m3b_relay_stream_stats*);
/* The callback accepts one physical send only with room allowance. Return
   1 on ownership transfer, 0 on backpressure. It must not re-enter the adapter.
   Packet and byte ceilings include the accepted physical datagram. */
uint32_t eden_room_m3b_relay_forwarder_dispatch(eden_room_m3b_relay_forwarder*,
    eden_room_m2_pair* leg_a, eden_room_m2_pair* leg_b, const eden_room_m3b_relay_state*,
    uint64_t now, uint8_t frame[1144], uint32_t standby, eden_room_m3b_relay_submit, void* context);

/* Prepare on the live frozen host or on an authenticated recipient snapshot.
   Cancel clears standby state and drops handles before admitting again.
   Promotion consumes no seat and requires the local successor lease proof.
   A relayed shadow carries a logical identity distinct from the direct seat
   that shares the relay's physical tuple. Check the inner control as usual.
 */
uint32_t eden_room_m3b_relay_standby_new(eden_room_v3_handle*, const eden_room_m3_snapshot*,
    const eden_room_m3b_plan*, const uint8_t prepared[144], uint64_t now, eden_room_m3b_relay_standby**);
void eden_room_m3b_relay_standby_stop(eden_room_m3b_relay_standby*);
void eden_room_m3b_relay_clear_standby(eden_room_m3b_relay_pool*, eden_room_m3b_relay_forwarder*);
uint32_t eden_room_m3b_relay_shadow_prepare(const eden_room_m3_snapshot*, const eden_room_m3b_plan*,
    const uint8_t prepared[144], const uint8_t member[16], uint32_t side, eden_room_m2_pair*,
    eden_room_m2_pair* leg, const eden_room_m3b_relay_path*, const eden_room_m3b_relay_state*,
    uint64_t now, eden_room_m3b_shadow**);
uint32_t eden_room_m3b_relay_shadow_binding(const eden_room_m3b_shadow*,
    uint8_t intermediary[16], uint8_t nonce[16]);
eden_room_m3b_relay_promotion* eden_room_m3b_relay_promotion_new(const eden_room_m3_snapshot*,
    const eden_room_m3b_plan*, const uint8_t prepared[144], const uint8_t retired[144],
    eden_room_m3_voter*, const uint8_t lease[EDEN_ROOM_M3_LEASE_REQUEST_LEN],
    const uint8_t (*ballots)[EDEN_ROOM_M3_BALLOT_LEN], size_t count, uint64_t now);
void eden_room_m3b_relay_promotion_stop(eden_room_m3b_relay_promotion*);
uint32_t eden_room_m3b_relay_promote_path(const eden_room_m3b_relay_promotion*,
    eden_room_m3b_relay_path*, uint64_t now);
uint32_t eden_room_m3b_relay_promote_forwarder(const eden_room_m3b_relay_promotion*,
    eden_room_m3b_relay_forwarder*, uint64_t now);
eden_room_m3b_relay_consent* eden_room_m3b_relay_carry_consent(const eden_room_m3b_relay_promotion*,
    const eden_room_m3b_relay_state*, const eden_room_m2_roster_info* next, uint64_t now);
uint32_t eden_room_m3b_relay_promote_pool(eden_room_m3b_relay_pool*, const eden_room_m3b_relay_promotion*,
    const eden_room_m3b_relay_consent*, uint64_t now);
uint32_t eden_room_m3b_relay_reserve_promoted(eden_room_m3b_relay_pool*, const eden_room_m3b_relay_promotion*,
    const eden_room_m3b_relay_path*, uint64_t now);

/* Stay only. Exactly one of the retiring host and the successor snapshot
   is non-NULL. Pass the existing admitted A-B control for that side.
   Send proof and reply frames on the room socket at the pair-proof cadence.
   Use the proved endpoint for the replacement reliable control. Keep the
   proof handle and shadow alive through attach. Both are caller-owned. */
typedef struct eden_room_m3b_former_chair eden_room_m3b_former_chair;
uint32_t eden_room_m3b_former_begin(eden_room_v3_handle* retiring, const eden_room_m3_snapshot* successor,
    eden_room_m2_control*, const eden_room_m3b_plan*, const uint8_t prepared[144], uint64_t now_ms,
    eden_room_v3_entropy, void* entropy_context, eden_room_m3b_former_chair**);
uint32_t eden_room_m3b_former_probe(eden_room_m3b_former_chair*, uint64_t now_ms,
    uint8_t out[EDEN_ROOM_M2_PROBE_BYTES]);
/* When reply is 1 send out back to from; reply is reset on entry. */
uint32_t eden_room_m3b_former_receive(eden_room_m3b_former_chair*, eden_dht_endpoint from,
    const uint8_t frame[EDEN_ROOM_M2_PROBE_BYTES], uint64_t now_ms,
    uint8_t out[EDEN_ROOM_M2_PROBE_BYTES], uint32_t* reply);
uint32_t eden_room_m3b_former_shadow(eden_room_m3b_former_chair*, uint64_t now_ms,
    eden_dht_endpoint* proved, eden_room_m3b_shadow**);
void eden_room_m3b_former_stop(eden_room_m3b_former_chair*);
uint32_t eden_room_m3b_retire_staying(eden_room_v3_handle*, const eden_room_m3b_plan*,
    const eden_room_m3_voter*, const eden_room_m3b_installed*, const eden_room_m3b_shadow* former,
    uint64_t now_ms, uint8_t out[144]);
/* One-use former-chair attachment after Retire. The returned member control
   has normal member ownership. Finish the old control only after the switch. */
uint32_t eden_room_m3b_follow_former(eden_room_v3_handle*, const eden_room_m3b_plan*,
    eden_room_m3_voter*, const eden_room_m3b_shadow*, uint64_t now_ms,
    const uint8_t request[EDEN_ROOM_M3_LEASE_REQUEST_LEN],
    const uint8_t (*ballots)[EDEN_ROOM_M3_BALLOT_LEN], size_t count, eden_room_m2_control**);

/* Only needed if the outgoing chair already owns retained direct pairs.
   Stage before retirement. Commit after Retire and before following. */
uint32_t eden_room_m3b_staying_pairs_prepare(eden_room_v3_handle*, const eden_room_m3b_plan*,
    uint64_t now_ms, eden_room_m3b_retained_pairs**);
uint32_t eden_room_m3b_staying_pairs_commit(eden_room_v3_handle*, eden_room_m3b_retained_pairs*, uint64_t now_ms);

/* One owner per physical room socket, retained across transfers. Poll pairs
   fairly only after gameplay/admission and only with a spare physical send.
   Send OK output once immediately. A failed send still spends the slot.
   candidate may be NULL (last proved endpoint) or a fresh authenticated hint.
   Dispatch a classified frame to its pair; receive never sends directly. */
typedef struct eden_room_m3b_recovery eden_room_m3b_recovery;
uint32_t eden_room_m3b_recovery_open(eden_room_m3b_recovery**);
void eden_room_m3b_recovery_stop(eden_room_m3b_recovery*);
uint32_t eden_room_m3b_recovery_frame(const uint8_t* frame, size_t len);
uint32_t eden_room_m3b_recovery_poll(eden_room_m2_pair*, eden_room_m3b_recovery*,
    const eden_dht_endpoint* candidate, uint64_t now_ms, eden_room_v3_entropy, void* entropy_context,
    eden_dht_endpoint* endpoint, uint8_t out[EDEN_ROOM_M2_PROBE_BYTES]);
uint32_t eden_room_m3b_recovery_receive(eden_room_m2_pair*, eden_dht_endpoint,
    const uint8_t frame[EDEN_ROOM_M2_PROBE_BYTES], uint64_t now_ms, eden_room_v3_entropy, void* entropy_context);

typedef struct eden_room_m3b_handover_ask eden_room_m3b_handover_ask;
#define EDEN_ROOM_M3B_COLLECTION_LEN 48
#define EDEN_ROOM_M3B_HANDOVER_ASK_BYTES 88
/* Send once after the matching EDMI 10 on each ordered old control. Open before the
 * general authority handler. Keep the ask until the collection ends so a
 * fresh member can answer a stale peer after filing its own report. Stop on
 * matching Abort, on completion, or before retiring the admitted control. */
uint32_t eden_room_m3b_handover_ask_seal(eden_room_v3_handle*, eden_room_m2_control*,
    const uint8_t collection[EDEN_ROOM_M3B_COLLECTION_LEN], uint64_t now_ms,
    uint8_t out[EDEN_ROOM_M3B_HANDOVER_ASK_BYTES]);
uint32_t eden_room_m3b_handover_ask_open(eden_room_m2_control*, const uint8_t* frame, size_t len,
    uint64_t now_ms, uint8_t collection[EDEN_ROOM_M3B_COLLECTION_LEN], eden_room_m3b_handover_ask**);
void eden_room_m3b_handover_ask_stop(eden_room_m3b_handover_ask*);
uint32_t eden_room_m3b_handover_check_arm(eden_room_m2_pair*, const eden_room_m3b_handover_ask*,
    uint64_t now_ms, eden_room_v3_entropy, void* entropy_context);
/* Use the same room recovery allowance and spare socket dispatch slots.
 * Attempt the returned datagram once. Receive only authenticates and queues. */
uint32_t eden_room_m3b_handover_check_poll(eden_room_m2_pair*, eden_room_m3b_recovery*, uint64_t now_ms,
    eden_dht_endpoint*, uint8_t out[EDEN_ROOM_M2_PROBE_BYTES]);
uint32_t eden_room_m3b_handover_check_receive(eden_room_m2_pair*, eden_dht_endpoint,
    const uint8_t* frame, size_t len, uint64_t now_ms);
/* OK means this checked leg is still waiting for an echo. */
uint32_t eden_room_m3b_handover_check_pending(const eden_room_m2_pair*,
    const eden_room_m3b_handover_ask*, uint64_t now_ms);
#define EDEN_ROOM_M3B_REPORT_LEN 184
#define EDEN_ROOM_M3B_MANIFEST_LEN 258
#define EDEN_ROOM_M3B_PREPARE_MESSAGE_LEN (EDEN_ROOM_M3B_MANIFEST_LEN + 144)
uint32_t eden_room_m3b_collect_report(const uint8_t collection[EDEN_ROOM_M3B_COLLECTION_LEN],
    const eden_room_m2_roster_info*, const uint8_t member[16],
    const eden_room_m2_pair* const* pairs, size_t count, uint64_t now_ms,
    uint8_t out[EDEN_ROOM_M3B_REPORT_LEN]);
uint32_t eden_room_m3b_collection_start(const uint8_t collection[EDEN_ROOM_M3B_COLLECTION_LEN],
    const eden_room_m2_roster_info*, eden_room_m3b_reports**);
uint32_t eden_room_m3b_collection_accept(eden_room_m3b_reports*, eden_room_m2_control*,
    const uint8_t* frame, size_t len);
/* Read the mutual graph of this collection. Row i, bit j means both
   seats reported the same direct pair incarnation. Indices follow the
   collection's roster. Eligible selects candidate seats and must include
   at least one non-coordinator seat, with no coordinator or unused bits.
   The collection can be opened and read in ordinary room life. Replace it
   when its room, term or roster changes. A nonnull out is zeroed on failure. */
uint32_t eden_room_m3b_collection_graph(const eden_room_m3b_reports*, uint8_t eligible, uint8_t out[8]);
/* Turn-zero Leave preflight on the authenticated collection. Pass the exact
   next Leave roster and the eligibility mask used for manifest sealing.
   All survivors need a proved edge to the candidate, including ineligible
   voters. On NO_RESULT cancel by collection nonce before sealing. A valid
   output is zeroed on failure. Stay has a separate former-chair proof. */
uint32_t eden_room_m3b_direct_leave_qualifier(const eden_room_m3b_reports*,
    const eden_room_m3_roster* survivors, uint8_t eligible, uint8_t candidate[16]);
/* Read-only preflight for the exact Leave roster. A successful result with
   zero legs is fully direct. For each returned leg, submit its intermediary
   as the sole route option to eden_room_m3b_relay_allocate_reported.
   The signed standby grants and authenticated live proofs are still required before Retire.
   On any failure the result is zeroed. */
#define EDEN_ROOM_M3B_STANDBY_ASSIGNMENT_MAX 3
typedef struct eden_room_m3b_standby_leg {
    uint8_t follower[16], intermediary[16];
} eden_room_m3b_standby_leg;
typedef struct eden_room_m3b_standby_assignment {
    uint8_t candidate[16], count;
    eden_room_m3b_standby_leg legs[EDEN_ROOM_M3B_STANDBY_ASSIGNMENT_MAX];
} eden_room_m3b_standby_assignment;
uint32_t eden_room_m3b_relay_preflight_leave(const eden_room_m3b_relay_pool*,
    const eden_room_m3b_reports*, const eden_room_m3_roster* survivors,
    uint8_t eligible, uint64_t now_ms, eden_room_m3b_standby_assignment* out);
void eden_room_m3b_collection_stop(eden_room_m3b_reports*);
/* New attempts are strict unless the private-at-creation policy is set and
   a certified majority is unavailable. Freeze returns the collection nonce.
   The returned predecessor roster is owned and freed by m3_roster_stop. */
uint32_t eden_room_m3b_private_freeze(eden_room_v3_handle*, const eden_room_m3_voter*,
    uint64_t now_ms, uint8_t nonce[16]);
uint32_t eden_room_m3b_certified_predecessor(eden_room_v3_handle*, eden_room_m3_roster**);
uint32_t eden_room_m3b_open_snapshot_at(eden_room_m2_control*,
    const uint8_t frame[EDEN_ROOM_M3_SNAPSHOT_LEN], uint64_t now_ms, eden_room_m3_snapshot**);
uint32_t eden_room_m3b_snapshot_is_private(const eden_room_m3_snapshot*);
uint32_t eden_room_m3b_private_reference(const uint8_t prepare[144], uint8_t out[32]);
uint32_t eden_room_m3b_private_vote(const eden_room_m3_snapshot*, const eden_room_m3_voter*,
    const eden_room_m3b_plan*, const uint8_t prepare[144], uint64_t now_ms,
    uint8_t out[EDEN_ROOM_M3_BALLOT_LEN]);
uint32_t eden_room_m3b_private_vote_staying(eden_room_v3_handle*, const eden_room_m3_voter*,
    const eden_room_m3b_plan*, uint64_t now_ms, uint8_t out[EDEN_ROOM_M3_BALLOT_LEN]);
/* former is required for Stay and null for Leave. Carry the validated
   successor ballots along the authenticated old control before adoption. */
uint32_t eden_room_m3b_private_retire(eden_room_v3_handle*, const eden_room_m3_voter*,
    const eden_room_m3b_plan*, const eden_room_m3b_installed*, const eden_room_m3b_shadow* former,
    const uint8_t (*ballots)[EDEN_ROOM_M3_BALLOT_LEN], size_t count, uint64_t now_ms,
    uint8_t retired[144]);
uint32_t eden_room_m3b_private_install(const eden_room_m3_snapshot*, eden_room_m3_voter*,
    const eden_room_m3b_plan*, const uint8_t prepare[144], const uint8_t retired[144],
    const uint8_t (*ballots)[EDEN_ROOM_M3_BALLOT_LEN], size_t count, uint64_t now_ms);
uint32_t eden_room_m3b_private_install_former(eden_room_v3_handle*, eden_room_m3_voter*,
    const eden_room_m3b_plan*, const eden_room_m3b_shadow*, uint64_t now_ms);

uint32_t eden_room_m3b_freeze_collection(eden_room_v3_handle*, const uint8_t nonce[16], uint64_t now_ms);
/* Cancel by nonce before manifest_seal succeeds. Afterwards use cancel with the sealed manifest digest. */
uint32_t eden_room_m3b_cancel_collection(eden_room_v3_handle*, const uint8_t nonce[16]);
uint32_t eden_room_m3b_manifest_seal(eden_room_v3_handle*, const eden_room_m3b_reports*,
    const eden_room_m3_roster* prior, const eden_room_m3_roster* live, const eden_room_m3_roster* survivors,
    uint8_t eligible, size_t turn, uint8_t out[EDEN_ROOM_M3B_MANIFEST_LEN], eden_room_m3b_plan*);
/* Derive the next roster from the authenticated live roster: disposition 0
   removes chair (Leave), 1 retains chair (Stay). The result keeps live voter
   order at generation + 1. On success free it with eden_room_m3_roster_stop;
   any failure clears a supplied output. Verify it with manifest_open before use. */
uint32_t eden_room_m3b_planned_survivors_roster(const eden_room_m3_roster* live,
    const uint8_t chair[16], uint8_t disposition, eden_room_m3_roster** out);
uint32_t eden_room_m3b_manifest_open(const uint8_t frame[EDEN_ROOM_M3B_PREPARE_MESSAGE_LEN],
    const eden_room_m3_snapshot*, const eden_room_m2_roster_info*, const eden_room_m3_roster* prior,
    const eden_room_m3_roster* live, const eden_room_m3_roster* survivors, size_t turn,
    eden_room_m3b_plan*, uint8_t prepared[144]);
uint32_t eden_room_m3b_freeze(eden_room_v3_handle*, const uint8_t manifest[32], uint64_t now_ms);
uint32_t eden_room_m3b_cancel(eden_room_v3_handle*, const uint8_t manifest[32]);
uint32_t eden_room_m3b_prepare(eden_room_v3_handle*, const eden_room_m3b_plan*, const eden_room_m3_voter*,
                              uint64_t now_ms, uint8_t out[EDEN_ROOM_M3B_RECEIPT_BYTES]);
/* Retransmission only. The first retirement requires eden_room_m3b_retire_ready. */
uint32_t eden_room_m3b_retire(eden_room_v3_handle*, const eden_room_m3b_plan*, const eden_room_m3_voter*,
                             uint64_t now_ms, uint8_t out[EDEN_ROOM_M3B_RECEIPT_BYTES]);
uint32_t eden_room_m3b_activate(eden_room_v3_handle*, const uint8_t manifest[32],
                               const uint64_t* installed, size_t installed_count, uint64_t now_ms);
/* Retired may be null for preparation-only validation on a following member. */
uint32_t eden_room_m3b_verify_receipts(const eden_room_m3_snapshot*, const eden_room_m3b_plan*,
                                      const uint8_t prepared[EDEN_ROOM_M3B_RECEIPT_BYTES],
                                      const uint8_t retired[EDEN_ROOM_M3B_RECEIPT_BYTES]);
uint32_t eden_room_m3b_waiting(eden_room_v3_handle*, uint32_t waiting, uint64_t now_ms);
uint32_t eden_room_m3b_reopen_due(eden_room_v3_handle*, uint64_t now_ms);
/* Only for a sole survivor. With followers use open_staged_successor and follow_staged. */
uint32_t eden_room_m3b_open_successor(
    const eden_room_m1_host_config*, const eden_dht_endpoint* seeds, size_t seed_count,
    const eden_room_m3_snapshot*, const eden_room_m3_voter*, const eden_room_m3b_plan*,
    const uint8_t prepared[EDEN_ROOM_M3B_RECEIPT_BYTES],
    const uint8_t retired[EDEN_ROOM_M3B_RECEIPT_BYTES],
    eden_room_m3_lease**, uint64_t term, uint64_t utc_ms, uint64_t now_ms,
    eden_room_m2_pair* const* pairs, size_t pair_count, eden_room_m3_restored_route routes[7],
    eden_room_v3_handle**);

/* Untrusted framing hints. Use a scoped open call to authenticate them. */
#define EDEN_ROOM_WIRE_DIRECT_WINDOW 8u
#define EDEN_ROOM_WIRE_STEADY_WINDOW_MS 60000u
#define EDEN_ROOM_WIRE_PLANNED_TRANSFER_MS 20000u
#define EDEN_ROOM_WIRE_MAX_SHADOW_PAIRS 7u
#define EDEN_ROOM_WIRE_PAIR_OVERHEAD 56u
#define EDEN_ROOM_WIRE_PAIR_PAYLOAD_MAX 1024u
#define EDEN_ROOM_WIRE_PROBE_LEN 120u
#define EDEN_ROOM_WIRE_DRAIN_FRAME_BYTES 64u
#define EDEN_ROOM_WIRE_SHADOW_FRAME_BYTES 96u
#define EDEN_ROOM_WIRE_CARRIED_FRAME_BYTES 97u
#define EDEN_ROOM_WIRE_RELAY_INNER_MAX 1080u
#define EDEN_ROOM_WIRE_RELAY_FRAME_MAX 1144u
#define EDEN_ROOM_WIRE_PROBE 1u
#define EDEN_ROOM_WIRE_RECOVERY 2u
#define EDEN_ROOM_WIRE_PAIR 3u
#define EDEN_ROOM_WIRE_MEMBER 4u
#define EDEN_ROOM_WIRE_AUTHORITY 5u
#define EDEN_ROOM_WIRE_RELAY 6u
#define EDEN_ROOM_WIRE_HANDOVER_REACHABILITY 7u
#define EDEN_ROOM_WIRE_ADMISSION 8u
#define EDEN_ROOM_WIRE_ADMISSION_HELLO 1u
#define EDEN_ROOM_WIRE_ADMISSION_COOKIE 2u
#define EDEN_ROOM_WIRE_ADMISSION_RETURNED_HELLO 3u
#define EDEN_ROOM_WIRE_ADMISSION_FLIGHT 4u
#define EDEN_ROOM_WIRE_ADMISSION_SEALED 5u
#define EDEN_ROOM_WIRE_PROBE_PROBE 1u
#define EDEN_ROOM_WIRE_PROBE_ANSWER 2u
#define EDEN_ROOM_WIRE_PROBE_CONFIRM 3u
#define EDEN_ROOM_WIRE_PROBE_CONFIRMED 4u
#define EDEN_ROOM_WIRE_PAIR_DATA 1u
#define EDEN_ROOM_WIRE_PAIR_OFFER 2u
#define EDEN_ROOM_WIRE_PAIR_ACCEPT 3u
#define EDEN_ROOM_WIRE_PAIR_FALLBACK 4u
#define EDEN_ROOM_WIRE_PAIR_DELIVERY_ACK 5u
#define EDEN_ROOM_WIRE_PAIR_AUTHORITY 6u
#define EDEN_ROOM_WIRE_PAIR_DRAIN_BOUNDARY 7u
#define EDEN_ROOM_WIRE_PAIR_DRAIN_ACK 8u
#define EDEN_ROOM_WIRE_PAIR_STREAM 9u
#define EDEN_ROOM_WIRE_MEMBER_INTRODUCTION 1u
#define EDEN_ROOM_WIRE_MEMBER_ROSTER 2u
#define EDEN_ROOM_WIRE_MEMBER_MIGRATION 3u
#define EDEN_ROOM_WIRE_MEMBER_ADDRESSES 4u
#define EDEN_ROOM_WIRE_MEMBER_VOTER_KEY 5u
#define EDEN_ROOM_WIRE_MEMBER_VOTER_ROSTER 6u
#define EDEN_ROOM_WIRE_MEMBER_AUTHORITY 7u
#define EDEN_ROOM_WIRE_MEMBER_SHADOW_READY 8u
#define EDEN_ROOM_WIRE_MEMBER_SHADOW_INSTALLED 9u
#define EDEN_ROOM_WIRE_MEMBER_PLANNED_VOTER_ROSTER 10u
#define EDEN_ROOM_WIRE_MEMBER_CERTIFICATION 11u
#define EDEN_ROOM_WIRE_MEMBER_RELAY_INTENT 12u
#define EDEN_ROOM_WIRE_MEMBER_RELAY_CONSENT 13u
#define EDEN_ROOM_WIRE_MEMBER_RELAY_GRANT 14u
#define EDEN_ROOM_WIRE_MEMBER_ROUTE_REPORT 15u
#define EDEN_ROOM_WIRE_MEMBER_RELAY_RELEASE 16u
#define EDEN_ROOM_WIRE_MEMBER_RELAY_RETURN 21u
#define EDEN_ROOM_WIRE_MEMBER_ADMISSION_NOMINATION 22u
#define EDEN_ROOM_WIRE_MEMBER_ADMISSION_FLIGHT 23u
#define EDEN_ROOM_WIRE_MEMBER_ADMISSION_ROUTE 24u
#define EDEN_ROOM_WIRE_AUTHORITY_REQUEST 1u
#define EDEN_ROOM_WIRE_AUTHORITY_LEASE_VOTE 2u
#define EDEN_ROOM_WIRE_AUTHORITY_LEASE_CERTIFICATE 3u
#define EDEN_ROOM_WIRE_AUTHORITY_TRANSITION_PROPOSAL 4u
#define EDEN_ROOM_WIRE_AUTHORITY_TRANSITION_VOTE 5u
#define EDEN_ROOM_WIRE_AUTHORITY_TRANSITION_CERTIFICATE 6u
#define EDEN_ROOM_WIRE_AUTHORITY_SUCCESSOR_ATTACHED 7u
#define EDEN_ROOM_WIRE_AUTHORITY_PRIOR_COHORT 8u
#define EDEN_ROOM_WIRE_AUTHORITY_REACHABILITY_COLLECTION 9u
#define EDEN_ROOM_WIRE_AUTHORITY_REACHABILITY_REPORT 10u
#define EDEN_ROOM_WIRE_AUTHORITY_PLANNED_PREPARE 11u
#define EDEN_ROOM_WIRE_AUTHORITY_PLANNED_READY 12u
#define EDEN_ROOM_WIRE_AUTHORITY_PLANNED_INSTALLED 13u
#define EDEN_ROOM_WIRE_AUTHORITY_PLANNED_RETIRE 14u
#define EDEN_ROOM_WIRE_AUTHORITY_TRANSITION_INSTALLED 15u
#define EDEN_ROOM_WIRE_AUTHORITY_PRIVATE_TRANSFER_VOTE 16u
#define EDEN_ROOM_WIRE_AUTHORITY_PRIVATE_TRANSFER_CERTIFICATE 17u
#define EDEN_ROOM_WIRE_AUTHORITY_PLANNED_ABORT 18u
#define EDEN_ROOM_WIRE_AUTHORITY_PLANNED_REACHABILITY_COLLECTION 19u
#define EDEN_ROOM_WIRE_RELAY_PROOF 1u
#define EDEN_ROOM_WIRE_RELAY_CONTROL 2u
#define EDEN_ROOM_WIRE_RELAY_DATA 3u
#define EDEN_ROOM_WIRE_RELAY_STREAM 4u

typedef struct {
    uint8_t family, kind, reserved[6];
    uint64_t sequence, term; /* Zero outside the pair family. */
    uint8_t pair[16];        /* Zero outside the pair family. */
} eden_room_wire_fields;

/* Inspect untrusted framing. On failure a non-null output is cleared. */
uint32_t eden_room_wire_view(const uint8_t* wire, size_t wire_len, eden_room_wire_fields*);

/* Pair setup policy and fixed caller windows, expressed in milliseconds
   except for ack_strikes and direct_window (counts). */
typedef struct {
    uint32_t probe_interval_ms, introduction_lifetime_ms;
    uint32_t ack_wait_ms, ack_strikes, direct_window;
    uint32_t successor_turn_ms, successor_ask_again_ms;
    uint32_t planned_transfer_ms, steady_window_ms;
} eden_room_timing;

/* Pass the complete existing profile (200, 10000) or (500, 12000).
   Do not use output unless the return status is success. On invalid input,
   a non-null output is cleared. This function does not configure core timers. */
uint32_t eden_room_timing_config(uint32_t probe_interval_ms, uint32_t introduction_lifetime_ms,
                                eden_room_timing* out);

/* The one path system (FFI-CHANGES-paths rows 1, 3, 8, R3, R5, R7, 4a/12). Every call checks its pointers and
   sizes (INVALID, outputs cleared) and returns PANIC instead of unwinding. Times are the product's steady ms. */
#define EDEN_ROOM_M3C_SEAT_OVERHEAD 53u   /* seal_seat output = plain + this */
#define EDEN_ROOM_M3C_SEAT_REPLY_MAX 69u  /* the longest seat reply (an echo) */
#define EDEN_ROOM_M3C_LANE_WIRE_MAX 116u  /* the longest member-lane datagram (proof) */
/* Row 1: offer session paths (creator and guest), before the first tick. NO_RESULT after it. */
uint32_t eden_room_m3c_session_paths_enable(eden_room_v3_handle*, uint32_t enabled);
/* 0.3.4, a joining player, before the first tick (NO_RESULT after it): say in the join that this player could hold a
   room of eight as its host. Off by default. Older creators ignore it. */
uint32_t eden_room_m3c_hosts_eight_enable(eden_room_v3_handle*, uint32_t enabled);
/* 0.3.4, the creator: the members of the roster that said so, bit i = roster->members[i], the order of the
   eligibility mask (collection_graph, direct_leave_qualifier, manifest_seal). A claim, not a proof. The creator's own
   bit is never set; a member with an older version has none. */
uint32_t eden_room_m3c_hosts_eight_mask(eden_room_v3_handle*, const eden_room_m2_roster_info* roster, uint8_t* out);
/* 0.3.4, a joining player, before the first tick (NO_RESULT after it): say in the join that this player can follow or
   take a room more than once in one stay. Off by default. Older creators ignore it. */
uint32_t eden_room_m3c_moves_again_enable(eden_room_v3_handle*, uint32_t enabled);
/* 0.3.4, any host: the members that said so, as hosts_eight_mask. Both claims go over to the next host with the room
   when everybody who stays can move again. If somebody cannot, the next host knows neither claim of those who stayed:
   it must not hand the room on and closes it instead. */
uint32_t eden_room_m3c_moves_again_mask(eden_room_v3_handle*, const eden_room_m2_roster_info* roster, uint8_t* out);
/* Row 3: the transport ended seat (not a Leave). OK: ended now; NO_RESULT: held, ends when its hold allows. */
uint32_t eden_room_m3c_seat_transport_ended(eden_room_v3_handle*, uint64_t seat, uint64_t now);
/* Row 8: drain each pass: a seat whose path came back (resend its pending reliable data at once). */
uint32_t eden_room_m3c_take_path_restored(eden_room_v3_handle*, uint64_t* seat);

/* R3/R5: the seat's session, once, after take_guest_with_admission*. */
typedef struct eden_room_m3c_seat eden_room_m3c_seat;
uint32_t eden_room_m3c_seat_take(eden_room_v3_handle*, eden_room_m3c_seat** out);
void eden_room_m3c_seat_stop(eden_room_m3c_seat*);
/* After a move: seal room traffic for the creator, send to the pass's direct. */
uint32_t eden_room_m3c_seat_seal(eden_room_m3c_seat*, uint64_t now, const uint8_t* plain, size_t len,
    uint8_t* out, size_t capacity, size_t* written);
/* A datagram on the seat's own socket. kind: 1 send out back to source; 2 room traffic; 3 room traffic and the
   room connection moved to source (seal there from now on, stop the tunnel endpoint). NO_RESULT: not ours. */
uint32_t eden_room_m3c_seat_inbound(eden_room_m3c_seat*, eden_dht_endpoint source, uint64_t now,
    const uint8_t* frame, size_t len, uint8_t* out, size_t capacity, uint32_t* kind, size_t* written);
/* The creator pair's direct cutover completed on `to`: the proof's first datagram, to send there (once). */
uint32_t eden_room_m3c_seat_start_direct_proof(eden_room_m3c_seat*, eden_dht_endpoint to, uint64_t now,
    uint8_t* out, size_t capacity, size_t* written);
typedef struct {
    uint32_t version, size;      /* 1, sizeof */
    eden_dht_endpoint send_to;   /* send send_len bytes of out there (the proof's step again) */
    uint64_t send_len;
    eden_dht_endpoint direct;    /* the creator's tuple after a completed proof (zero: none) */
    uint32_t resume_due;         /* 1: run the volunteer and member resumes */
    uint32_t reserved;
} eden_room_m3c_seat_pass_result;
/* Once per pass. unacked_since: the oldest unacknowledged data's time, or NULL when all is acknowledged. */
uint32_t eden_room_m3c_seat_pass(eden_room_m3c_seat*, uint64_t now, const uint64_t* unacked_since,
    uint8_t* out, size_t capacity, eden_room_m3c_seat_pass_result* result);

/* 4a/12 steps: 0 waiting, 1 proof out, 2 the given endpoint was rebound onto the new lane, 3 a direct seat's new
   endpoint in *new_endpoint (stop it with eden_room_m3b_admission_endpoint_stop), 4 send out to the member. */
/* 4a: on EVERY pass while seated, also before resume_due: a seat carried by a volunteer keeps its spare ready that way
   (step 0, nothing moves). While nothing comes through, the endpoint changes lanes by itself: step 2 comes for
   the first such move, and once more when the creator is heard after further ones. So a product may restart its
   timeout clock at step 2; always send to the address the endpoint's seal returns. End it with volunteer_resume_end only when the seat ends. Lanes, room and term from control; generation: the last roster's. */
uint32_t eden_room_m3c_volunteer_resume(eden_room_v3_handle*, eden_room_m3c_seat*,
    eden_room_m3b_admission_endpoint* endpoint, const eden_room_m2_control*, uint64_t generation, uint64_t now,
    uint32_t* step, eden_room_m3b_admission_endpoint** new_endpoint);
uint32_t eden_room_m3c_volunteer_resume_end(eden_room_v3_handle*);
/* 12: a lane through the member at member (its room tuple): the ask, to send there. */
typedef struct eden_room_m3c_member_resume eden_room_m3c_member_resume;
uint32_t eden_room_m3c_member_resume_start(eden_room_v3_handle*, eden_dht_endpoint member, uint64_t now,
    uint8_t* out, size_t capacity, size_t* written, eden_room_m3c_member_resume** lane);
/* Each pass: the step again when due (send `written` bytes to `to`); given_up 1: stop the lane. */
uint32_t eden_room_m3c_member_resume_pass(eden_room_m3c_member_resume*, uint64_t now, uint8_t* out,
    size_t capacity, eden_dht_endpoint* to, size_t* written, uint32_t* given_up);
/* A datagram from the member's tuple for this lane (step 4, 2 or 3); NO_RESULT: not for it. */
uint32_t eden_room_m3c_member_resume_receive(eden_room_m3c_member_resume*, eden_room_m3c_seat*,
    eden_room_m3b_admission_endpoint* endpoint, const eden_room_m2_control*, uint64_t generation,
    eden_dht_endpoint source, uint64_t now, const uint8_t* frame, size_t len, uint8_t* out, size_t capacity,
    size_t* written, uint32_t* step, eden_room_m3b_admission_endpoint** new_endpoint);
void eden_room_m3c_member_resume_stop(eden_room_m3c_member_resume*);
#ifdef __cplusplus
}
static_assert(sizeof(eden_room_v3_display_state) == 16);
static_assert(sizeof(eden_room_m3c_seat_pass_result) == 40);
static_assert(sizeof(eden_room_v3_poll) == 40);
static_assert(sizeof(eden_room_v3_handoff) == 52);
static_assert(sizeof(eden_room_m3b_admission_attachment) == 24);
#endif
#endif
