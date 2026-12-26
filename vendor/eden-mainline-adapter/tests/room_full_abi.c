#include "../eden_room_v3.h"
#include <string.h>

#define REQUIRE(condition) do { if (!(condition)) return __LINE__; } while (0)

_Static_assert(sizeof(eden_room_v3_room_full) == 12, "room full record ABI");
_Static_assert(offsetof(eden_room_v3_room_full, same_group) == 8, "room full count offsets");

static uint32_t fixture_entropy(void* context, uint8_t* out, size_t count) {
    uint8_t* next = context;
    memset(out, *next, count);
    ++*next;
    return EDEN_DHT_OK;
}

static uint32_t fixture_send(void* context, eden_dht_endpoint peer, const uint8_t* bytes,
                             size_t count) {
    (void)context;
    (void)peer;
    (void)bytes;
    (void)count;
    return EDEN_DHT_OK;
}

int main(void) {
    const eden_room_v3_room_full cleared = {0};
    eden_room_v3_room_full room_full;
    REQUIRE(eden_room_v3_next_room_full(NULL, &room_full) == EDEN_DHT_INVALID);
    REQUIRE(memcmp(&room_full, &cleared, sizeof(room_full)) == 0);

    uint8_t next = 1;
    const eden_room_m1_host_config config = {
        .version = EDEN_ROOM_M1,
        .size = sizeof(config),
        .common = {
            .version = EDEN_ROOM_V3,
            .size = sizeof(eden_room_v3_config),
            .bind = {{127, 0, 0, 1}, {12, 43}, {0, 0}},
            .host = 1,
            .entropy = fixture_entropy,
            .entropy_context = &next,
        },
        .capacity = 4,
        .send = fixture_send,
    };
    eden_room_v3_handle* host = NULL;
    REQUIRE(eden_room_m1_open_host(&config, NULL, 0, 37800, 0, &host) == EDEN_DHT_OK);
    memset(&room_full, 0xa5, sizeof(room_full));
    REQUIRE(eden_room_v3_next_room_full(host, &room_full) == EDEN_ROOM_V3_NO_RESULT);
    REQUIRE(memcmp(&room_full, &cleared, sizeof(room_full)) == 0);
    REQUIRE(eden_room_v3_next_room_full(host, NULL) == EDEN_DHT_INVALID);

    eden_room_v3_mark mark;
    REQUIRE(eden_room_v3_next_mark(host, &mark) == EDEN_DHT_OK);
    REQUIRE(mark.step == EDEN_ROOM_V3_MARK_DERIVE);
    REQUIRE(eden_room_v3_next_mark(host, &mark) == EDEN_ROOM_V3_NO_RESULT);
    REQUIRE(eden_room_v3_stop(&host) == EDEN_DHT_OK && host == NULL);
    return 0;
}
