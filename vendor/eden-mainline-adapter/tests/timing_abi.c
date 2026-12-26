#include "../eden_room_v3.h"
#include <assert.h>
#include <string.h>

_Static_assert(sizeof(eden_room_timing) == 36, "timing ABI");

int main(void) {
    eden_room_timing timing;
    const eden_room_timing eden = {
        .probe_interval_ms = 200,
        .introduction_lifetime_ms = 10000,
        .ack_wait_ms = 250,
        .ack_strikes = 2,
        .direct_window = EDEN_ROOM_WIRE_DIRECT_WINDOW,
        .successor_turn_ms = 1000,
        .successor_ask_again_ms = 2000,
        .planned_transfer_ms = EDEN_ROOM_WIRE_PLANNED_TRANSFER_MS,
        .steady_window_ms = EDEN_ROOM_WIRE_STEADY_WINDOW_MS,
    };
    assert(eden_room_timing_config(200, 10000, &timing) == 0);
    assert(memcmp(&timing, &eden, sizeof(timing)) == 0);

    eden_room_timing ssc = eden;
    ssc.probe_interval_ms = 500;
    ssc.introduction_lifetime_ms = 12000;
    assert(eden_room_timing_config(500, 12000, &timing) == 0);
    assert(memcmp(&timing, &ssc, sizeof(timing)) == 0);

    const eden_room_timing empty = {0};
    assert(eden_room_timing_config(200, 12000, &timing) == 1);
    assert(memcmp(&timing, &empty, sizeof(timing)) == 0);
    assert(eden_room_timing_config(500, 10000, &timing) == 1);
    assert(memcmp(&timing, &empty, sizeof(timing)) == 0);
    assert(eden_room_timing_config(199, 12000, &timing) == 1);
    assert(memcmp(&timing, &empty, sizeof(timing)) == 0);
    assert(eden_room_timing_config(500, 12001, &timing) == 1);
    assert(memcmp(&timing, &empty, sizeof(timing)) == 0);
    assert(eden_room_timing_config(500, 12000, NULL) == 1);
    return 0;
}
