#include "../eden_room_v3.h"
#include <string.h>

#define REQUIRE(condition) do { if (!(condition)) return __LINE__; } while (0)

static uint32_t fixture_entropy(void* context, uint8_t* out, size_t count) {
    const uint8_t* fixture = context;
    if (fixture == NULL || count != 5) {
        return 1;
    }
    memcpy(out, fixture, count);
    return 0;
}

static uint32_t room_entropy(void* context, uint8_t* out, size_t count) {
    uint8_t* next = context;
    memset(out, *next, count);
    ++*next;
    return 0;
}

static uint32_t room_send(void* context, eden_dht_endpoint peer, const uint8_t* bytes,
                          size_t count) {
    (void)context;
    (void)peer;
    (void)bytes;
    (void)count;
    return 0;
}

static int persistent_host_abi(void) {
    const eden_dht_endpoint local = {{127, 0, 0, 1}, {12, 43}, {0, 0}};
    const eden_dht_endpoint other = {{127, 0, 0, 1}, {12, 44}, {0, 0}};
    uint8_t next = 1;
    const eden_room_m1_host_config config = {
        .version = EDEN_ROOM_M1,
        .size = sizeof(config),
        .common = {
            .version = EDEN_ROOM_V3,
            .size = sizeof(eden_room_v3_config),
            .bind = local,
            .host = 1,
            .entropy = room_entropy,
            .entropy_context = &next,
        },
        .capacity = 4,
        .send = room_send,
    };
    const uint8_t game[] = {1, 2, 3};
    const uint8_t malformed_control[] = {'E', 'D', 'P', '3'};
    eden_room_v3_handle* host = NULL;
    eden_room_m1_seats seats = {0};
    eden_room_m1_attachment attachment = {0};
    eden_room_m1_pending_work* work = NULL;
    uint32_t outcome = 0;
    REQUIRE(eden_room_m1_open_host(&config, NULL, 0, 37800, 0, &host) == 0);
    REQUIRE(eden_room_m1_ingest(host, other, game, sizeof(game), &outcome) == 0);
    REQUIRE(outcome == EDEN_ROOM_M1_NOT_MINE);
    REQUIRE(eden_room_m1_ingest(host, other, malformed_control, sizeof(malformed_control), &outcome) == 0);
    REQUIRE(outcome == EDEN_ROOM_M1_CONSUMED);
    eden_room_m1_drops drops = {0};
    REQUIRE(eden_room_m1_ingress_drops(host, &drops) == 0);
    REQUIRE(drops.malformed == 1 && drops.control_full == 0 && drops.dht_full == 0);
    REQUIRE(eden_room_m1_occupancy(host, 1, &seats) == 0);
    REQUIRE(seats.capacity == 4 && seats.members == 1 && seats.reserved == 0 && seats.attaching == 0);
    REQUIRE(eden_room_m1_next_attachment(host, &attachment) == EDEN_ROOM_V3_NO_RESULT);
    REQUIRE(eden_room_m1_host_work(host, 0, 37800, 1, &work) == EDEN_ROOM_V3_NO_RESULT);
    REQUIRE(work == NULL);
    eden_room_m2_control* empty = NULL;
    eden_room_m2_member_info info = {0};
    REQUIRE(eden_room_m2_take_control(host, 0, 1, &empty, &info) == EDEN_ROOM_V3_NO_RESULT);
    REQUIRE(empty == NULL);
    eden_room_m2_control_stop(empty);
    uint64_t generation = UINT64_MAX;
    REQUIRE(eden_room_m2_roster_generation(host, &generation) == 0);
    REQUIRE(generation == 0);
    eden_room_m2_roster_addresses addrs = {0};
    uint8_t map[EDEN_ROOM_M2_ROSTER_ADDRESSES_LEN] = {0};
    REQUIRE(eden_room_m2_seal_addresses(NULL, &addrs, map, sizeof(map)) == 0);
    REQUIRE(eden_room_m2_open_addresses(NULL, map, sizeof(map), &addrs) == 1);
    REQUIRE(EDEN_ROOM_M2_PAIR_OVERHEAD == 48);
    REQUIRE(EDEN_ROOM_M2_DELIVERY_ACK_LEN == 56 && EDEN_ROOM_M2_RELAY_REQUIRED == 7);
    eden_room_m2_result pair_result = {0};
    uint8_t ack[EDEN_ROOM_M2_DELIVERY_ACK_LEN] = {0};
    REQUIRE(eden_room_m2_awaiting_delivery(NULL) == 0);
    REQUIRE(eden_room_m2_delivery_ack(NULL, ack, &pair_result) == 1);
    REQUIRE(eden_room_m2_relay_peek(NULL, ack, sizeof(ack), &pair_result) == 1);
    REQUIRE(eden_room_m2_relay_queued(NULL, 1) == 1);
    REQUIRE(eden_room_v3_stop(&host) == 0 && host == NULL);
    return 0;
}

int main(void) {
    static const uint8_t input[] = "  oO-iL 1lzx";
    static const uint8_t expected[8] = {'0', '0', '1', '1', '1', '1', 'Z', 'X'};
    static const uint8_t formatted[9] = {'0', '0', '1', '1', '-', '1', '1', 'Z', 'X'};
    static const uint8_t invalid[8] = {'0', '1', '2', '3', 'U', '5', '6', '7'};
    static const uint8_t zero[8] = {0};
    static const uint8_t generated[8] = {'0', '0', '0', '0', '0', '0', '0', 'Z'};
    uint8_t sample[5] = {0, 0, 0, 0, 31};
    uint8_t canonical[8];
    uint8_t display[9];

    REQUIRE(eden_room_code_canonicalize(input, sizeof(input) - 1, canonical) == 0);
    REQUIRE(memcmp(canonical, expected, sizeof(canonical)) == 0);
    REQUIRE(eden_room_code_display(canonical, display) == 0);
    REQUIRE(memcmp(display, formatted, sizeof(display)) == 0);
    REQUIRE(eden_room_code_generate(fixture_entropy, sample, canonical) == 0);
    REQUIRE(memcmp(canonical, generated, sizeof(canonical)) == 0);
    REQUIRE(eden_room_code_generate(fixture_entropy, NULL, canonical) == 2);
    REQUIRE(memcmp(canonical, zero, sizeof(canonical)) == 0);
    REQUIRE(eden_room_code_canonicalize(invalid, sizeof(invalid), canonical) == 1);
    REQUIRE(memcmp(canonical, zero, sizeof(canonical)) == 0);
    return persistent_host_abi();
}
