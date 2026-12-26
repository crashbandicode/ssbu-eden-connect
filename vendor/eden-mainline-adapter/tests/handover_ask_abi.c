#include "eden_room_v3.h"
#include <assert.h>
#include <string.h>

int main(void) {
    uint8_t probe[EDEN_ROOM_WIRE_PROBE_LEN] = {'E', 'D', 'M', 'P', 3, 1};
    eden_room_wire_fields view;
    probe[24] = 1;
    probe[47] = 9;
    assert(eden_room_wire_view(probe, sizeof(probe), &view) == 0);
    assert(view.family == EDEN_ROOM_WIRE_HANDOVER_REACHABILITY);
    assert(view.kind == EDEN_ROOM_WIRE_PROBE_PROBE && view.pair[0] == 1 && view.term == 9);
    probe[5] = 3;
    assert(eden_room_wire_view(probe, sizeof(probe), &view) != 0);

    uint8_t frame[EDEN_ROOM_M3B_HANDOVER_ASK_BYTES] = {0};
    uint8_t collection[EDEN_ROOM_M3B_COLLECTION_LEN];
    eden_room_m3b_handover_ask *ask;
    memset(collection, 1, sizeof(collection));
    assert(eden_room_m3b_handover_ask_open(NULL, frame, sizeof(frame), 0, collection, &ask) != 0);
    assert(!ask && !memcmp(collection, (uint8_t[EDEN_ROOM_M3B_COLLECTION_LEN]){0}, sizeof(collection)));
    memset(frame, 1, sizeof(frame));
    assert(eden_room_m3b_handover_ask_seal(NULL, NULL, collection, 0, frame) != 0);
    assert(!memcmp(frame, (uint8_t[EDEN_ROOM_M3B_HANDOVER_ASK_BYTES]){0}, sizeof(frame)));
    assert(eden_room_m3b_handover_check_arm(NULL, NULL, 0, NULL, NULL) != 0);
    assert(eden_room_m3b_handover_check_poll(NULL, NULL, 0, NULL, NULL) != 0);
    assert(eden_room_m3b_handover_check_receive(NULL, (eden_dht_endpoint){0}, probe, sizeof(probe), 0) != 0);
    assert(eden_room_m3b_handover_check_pending(NULL, NULL, 0) != 0);
    eden_room_m3b_handover_ask_stop(NULL);
    return 0;
}
