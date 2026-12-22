#ifndef EDEN_DHT_MAINLINE_V1_H
#define EDEN_DHT_MAINLINE_V1_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EDEN_DHT_ABI_VERSION UINT32_C(1)
#define EDEN_DHT_MAX_CONTACTS UINT32_C(64)

typedef struct eden_dht_handle eden_dht_handle;
typedef struct {
    uint8_t ip[4], port_be[2], reserved[2];
} eden_dht_endpoint;
typedef struct {
    uint32_t version, size;
    eden_dht_endpoint bind;
    uint32_t lan, reserved;
} eden_dht_config;
typedef struct {
    uint32_t kind, flags;
    uint64_t sequence, time_ms, socket_epoch, generation;
    uint32_t transaction, value_offset, value_count, raw_offset, raw_count, detail;
    eden_dht_endpoint issuer, observed;
    uint8_t node_id[20], target[20];
} eden_dht_event;
typedef struct {
    uint32_t event_count, value_count, raw_count, need_values, need_raw;
    uint32_t dropped_events, dropped_raw, send_failures;
} eden_dht_poll_result;
typedef struct {
    eden_dht_poll_result base;
    uint32_t traversal_refusals;
} eden_dht_poll_result_v2;
typedef struct {
    uint32_t acks, published;
} eden_dht_publication_counts;

enum eden_dht_status {
    EDEN_DHT_OK, EDEN_DHT_INVALID, EDEN_DHT_IO_ERROR, EDEN_DHT_FULL,
    EDEN_DHT_SHORT, EDEN_DHT_PANIC
};

enum eden_dht_event_kind {
    EDEN_DHT_OBSERVED = 1, EDEN_DHT_PEERS, EDEN_DHT_RAW, EDEN_DHT_TOKEN,
    EDEN_DHT_ANNOUNCE_SENT, EDEN_DHT_ANNOUNCE_ACK, EDEN_DHT_ANNOUNCE_ERROR
};

/* A handle has one calling thread and one receiving socket. The caller authenticates EDP2. */
uint32_t eden_dht_start(const eden_dht_config*, const eden_dht_endpoint*, uint32_t, eden_dht_handle**);
uint32_t eden_dht_bound(eden_dht_handle*, eden_dht_endpoint*);
uint32_t eden_dht_seed(eden_dht_handle*, const eden_dht_endpoint*, uint32_t);
uint32_t eden_dht_lookup(eden_dht_handle*, const uint8_t target[20], uint64_t generation);
/* Supply route validation from the caller. Clear usable when the route is
   lost. A cached peer value alone leaves foreground discovery active. */
uint32_t eden_dht_set_lookup_usable(eden_dht_handle*, const uint8_t target[20],
    uint64_t generation, uint32_t usable);
uint32_t eden_dht_announce(eden_dht_handle*, const uint8_t target[20], uint64_t generation,
                           uint16_t explicit_port, uint32_t implied);
uint32_t eden_dht_cancel(eden_dht_handle*, uint64_t generation);
/* Raw datagrams have the existing EDP2 v1 shape. A successful send does not verify a peer. */
uint32_t eden_dht_send_raw(eden_dht_handle*, eden_dht_endpoint, const uint8_t*, uint32_t);
/* Outputs are independent caller buffers. SHORT leaves the leading blocked event in queue. */
uint32_t eden_dht_poll(eden_dht_handle*, eden_dht_event*, uint32_t, eden_dht_endpoint*, uint32_t,
                        uint8_t*, uint32_t, eden_dht_poll_result*);
/* Same drain semantics as v1, with cumulative traversal WouldBlock attempts. */
uint32_t eden_dht_poll_v2(eden_dht_handle*, eden_dht_event*, uint32_t, eden_dht_endpoint*, uint32_t,
                           uint8_t*, uint32_t, eden_dht_poll_result_v2*);
/* Matched ACKs including refreshes and currently tracked fresh issuer ACKs.
   An absent target/generation gives two zero counts. */
uint32_t eden_dht_publication_stats(eden_dht_handle*, const uint8_t target[20], uint64_t generation,
                                     eden_dht_publication_counts*);
/* Export/seed uses public addresses only. The caller owns the optional on-disk format. */
uint32_t eden_dht_export(eden_dht_handle*, eden_dht_endpoint*, uint32_t, uint32_t*);
/* Stop retires the socket synchronously and clears the handle. */
uint32_t eden_dht_stop(eden_dht_handle**);

#ifdef __cplusplus
}
static_assert(sizeof(eden_dht_endpoint) == 8);
static_assert(sizeof(eden_dht_config) == 24);
static_assert(sizeof(eden_dht_event) == 120);
static_assert(offsetof(eden_dht_event, issuer) == 64);
static_assert(offsetof(eden_dht_event, target) == 100);
static_assert(sizeof(eden_dht_poll_result) == 32);
static_assert(sizeof(eden_dht_poll_result_v2) == 36);
static_assert(sizeof(eden_dht_publication_counts) == 8);
#endif
#endif
