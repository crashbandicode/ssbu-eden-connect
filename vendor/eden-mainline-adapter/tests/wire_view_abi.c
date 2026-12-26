#include "../eden_room_v3.h"
#include <assert.h>
#include <string.h>

_Static_assert(sizeof(eden_room_wire_fields) == 40, "wire fields ABI");
_Static_assert(offsetof(eden_room_wire_fields, sequence) == 8, "sequence offset");
_Static_assert(offsetof(eden_room_wire_fields, pair) == 24, "pair offset");
_Static_assert(EDEN_ROOM_WIRE_DIRECT_WINDOW == 8, "direct window");
_Static_assert(EDEN_ROOM_WIRE_STEADY_WINDOW_MS == 60000, "steady window");
_Static_assert(EDEN_ROOM_WIRE_PLANNED_TRANSFER_MS == 20000, "transfer window");
_Static_assert(EDEN_ROOM_WIRE_DRAIN_FRAME_BYTES == 64, "drain frame");
_Static_assert(EDEN_ROOM_WIRE_SHADOW_FRAME_BYTES == 96, "shadow frame");
_Static_assert(EDEN_ROOM_WIRE_CARRIED_FRAME_BYTES == 97, "carried frame");

int main(void) {
    uint8_t pair[EDEN_ROOM_WIRE_DRAIN_FRAME_BYTES] = {'E', 'D', 'M', 'T', 2, 7};
    memset(pair + 8, 42, 16);
    pair[30] = 1;
    pair[31] = 1;
    pair[39] = 3;
    eden_room_wire_fields view; /* Deliberately uninitialised. */
    assert(eden_room_wire_view(pair, sizeof(pair), &view) == 0);
    assert(view.family == EDEN_ROOM_WIRE_PAIR);
    assert(view.kind == EDEN_ROOM_WIRE_PAIR_DRAIN_BOUNDARY);
    assert(view.sequence == 257 && view.term == 3);
    assert(memcmp(view.pair, pair + 8, sizeof(view.pair)) == 0);

    uint8_t recovery[EDEN_ROOM_WIRE_PROBE_LEN] = {'E', 'D', 'M', 'P', 2, 3};
    assert(eden_room_wire_view(recovery, sizeof(recovery), &view) == 0);
    assert(view.family == EDEN_ROOM_WIRE_RECOVERY && view.kind == EDEN_ROOM_WIRE_PROBE_CONFIRM);
    assert(view.sequence == 0 && view.term == 0);
    assert(eden_room_wire_view(recovery, 5, &view) == 6);
    const eden_room_wire_fields empty = {0};
    assert(memcmp(&view, &empty, sizeof(view)) == 0);
    assert(eden_room_wire_view(NULL, 0, &view) == 1);
    assert(memcmp(&view, &empty, sizeof(view)) == 0);
    assert(eden_room_wire_view(pair, sizeof(pair), NULL) == 1);
    /* Invalid Abort tag. Only the scoped opener decides body validity. */
    uint8_t authority[8 + 33] = {'E', 'D', 'A', 'E', 2,
                                 EDEN_ROOM_WIRE_AUTHORITY_PLANNED_ABORT, 0, 0, 255};
    assert(eden_room_wire_view(authority, sizeof(authority), &view) == 0);
    assert(view.family == EDEN_ROOM_WIRE_AUTHORITY);
    assert(view.kind == EDEN_ROOM_WIRE_AUTHORITY_PLANNED_ABORT);
    authority[6] = 1;
    assert(eden_room_wire_view(authority, sizeof(authority), &view) == 6);
    assert(memcmp(&view, &empty, sizeof(view)) == 0);
    return 0;
}
