#include "eden_room_v3.h"

#include <assert.h>
#include <string.h>

enum { OK = 0, INVALID = 1 };

_Static_assert(EDEN_ROOM_M3B_VOLUNTEER_RENEWAL_WIRE == 73u, "outside renewal ABI");

static uint32_t entropy(void* context, uint8_t* out, size_t len) {
    (void)context;
    memset(out, 0x29, len);
    return OK;
}

static uint32_t count_send(void* context, eden_dht_endpoint dst, const uint8_t* data, size_t len) {
    unsigned* count = context;
    (void)dst;
    assert(data != NULL && len != 0);
    ++*count;
    return OK;
}

int main(void) {
    const uint64_t wall = 1700000000;
    const eden_room_v3_config config = {
        .version = 3,
        .size = sizeof(config),
        .bind = { .ip = {127, 0, 0, 1}, .port_be = {0xa4, 0x10} },
        .entropy = entropy,
    };
    unsigned sends = 0;
    eden_room_v3_handle* worker;
    assert(eden_room_m3b_volunteer_open(NULL, NULL, 0, count_send, &sends, wall, 0, &worker) == INVALID);
    assert(worker == NULL);
    assert(eden_room_m3b_volunteer_open(&config, NULL, 0, count_send, &sends, wall, 0, &worker) == OK);
    assert(worker != NULL);

    eden_room_v3_poll poll;
    assert(eden_room_v3_tick(worker, wall, 0, &poll) == OK);
    assert(sends == 0);
    uint64_t busy = 1, unused = 1;
    assert(eden_room_m3b_volunteer_counts(worker, &busy, &unused) == OK);
    assert(busy == 0 && unused == 0);

    assert(eden_room_m3b_volunteer_service(worker, 1,
        EDEN_ROOM_M3B_VOLUNTEER_OPTED_IN | EDEN_ROOM_M3B_VOLUNTEER_ALLOW_NEW) == OK);
    assert(eden_room_m3b_volunteer_service(worker, 2, 0) == OK);
    assert(eden_room_v3_tick(worker, wall, 2, &poll) == OK);
    assert(sends == 0);
    assert(eden_room_v3_stop(&worker) == OK);
    assert(worker == NULL);
    return 0;
}
