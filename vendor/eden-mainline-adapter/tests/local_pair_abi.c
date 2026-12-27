#include "eden_room_v3.h"

#include <assert.h>
#include <string.h>

enum { OK = 0, INVALID = 1, NO_RESULT = 6 };

_Static_assert(sizeof(eden_dht_endpoint) == 8, "endpoint ABI");
_Static_assert(EDEN_ROOM_LOCAL_REPORT_BYTES == 38, "local report ABI");

static const eden_dht_endpoint empty;
static const uint8_t mask[4] = {255, 255, 255, 0};
static const uint8_t no_gateway[4];

/* These fixture integers are used only as in-memory arguments. */
static eden_dht_endpoint endpoint(uint32_t ip, uint16_t port) {
    return (eden_dht_endpoint){
        .ip = {(uint8_t)(ip >> 24), (uint8_t)(ip >> 16), (uint8_t)(ip >> 8), (uint8_t)ip},
        .port_be = {(uint8_t)(port >> 8), (uint8_t)port},
    };
}

static void admission_arguments(void) {
    const eden_dht_endpoint local = endpoint(0xc0a83203u, 1024);
    uint8_t report[EDEN_ROOM_LOCAL_REPORT_BYTES];
    const uint8_t empty_report[EDEN_ROOM_LOCAL_REPORT_BYTES] = {0};
    const uint8_t challenge[16] = {0};
    const uint8_t proof[32] = {0};
    const uint8_t fields[1] = {0};
    eden_dht_endpoint verified = local;

    assert(eden_room_enable_local_reports(NULL) == INVALID);
    assert(eden_room_local_report_seal(NULL, local, NULL) == INVALID);
    memset(report, 0xff, sizeof(report));
    assert(eden_room_local_report_seal(NULL, local, report) == INVALID);
    assert(memcmp(report, empty_report, sizeof(report)) == 0);

    assert(eden_room_verify_attach_with_local_report(
               NULL, 1, local, 0, challenge, fields, sizeof(fields), 0, proof, NULL) == INVALID);
    assert(eden_room_verify_attach_with_local_report(
               NULL, 1, local, 0, challenge, fields, sizeof(fields), 0, proof, &verified) == INVALID);
    assert(memcmp(&verified, &empty, sizeof(verified)) == 0);
}

static void observed_candidate(void) {
    const eden_dht_endpoint own_observed = endpoint(0x0b000001u, 4000);
    const eden_dht_endpoint same_ip = endpoint(0x0b000001u, 4001);
    const eden_dht_endpoint other_ip = endpoint(0x0b000002u, 4001);
    const eden_dht_endpoint own_local = endpoint(0xc0a83202u, 1024);
    const eden_dht_endpoint other_local = endpoint(0xc0a83203u, 1025);
    eden_dht_endpoint result;

    assert(eden_room_local_pair_candidate(
               own_observed, same_ip, own_local, other_local, NULL) == INVALID);
    assert(eden_room_local_pair_candidate(
               own_observed, same_ip, own_local, other_local, &result) == OK);
    assert(memcmp(&result, &other_local, sizeof(result)) == 0);

    assert(eden_room_local_pair_candidate(
               own_observed, other_ip, own_local, other_local, &result) == NO_RESULT);
    assert(memcmp(&result, &empty, sizeof(result)) == 0);

    result = other_local;
    assert(eden_room_local_pair_candidate(
               own_local, own_local, own_local, other_local, &result) == NO_RESULT);
    assert(memcmp(&result, &empty, sizeof(result)) == 0);
}

static void current_interface_filter(void) {
    const eden_dht_endpoint own = endpoint(0xc0a83202u, 1024);
    const eden_dht_endpoint gateway = endpoint(0xc0a83201u, 1024);
    const eden_dht_endpoint peer = endpoint(0xc0a83203u, 1024);
    const eden_dht_endpoint denied[] = {
        endpoint(0xc0a83303u, 1024), /* Different prefix. */
        own,
        endpoint(0xc0a83200u, 1024), /* Network. */
        endpoint(0xc0a832ffu, 1024), /* Broadcast. */
        gateway,
        endpoint(0xc0a83203u, 1023), /* Low port. */
    };

    assert(eden_room_local_pair_candidate_allowed(own, mask, gateway.ip, peer) == OK);
    for (size_t i = 0; i < sizeof(denied) / sizeof(denied[0]); ++i) {
        assert(eden_room_local_pair_candidate_allowed(own, mask, gateway.ip, denied[i]) == NO_RESULT);
    }
    assert(eden_room_local_pair_candidate_allowed(own, mask, no_gateway, peer) == NO_RESULT);
    assert(eden_room_local_pair_candidate_allowed(own, mask, NULL, peer) == INVALID);
    assert(eden_room_local_pair_candidate_allowed(own, NULL, gateway.ip, peer) == INVALID);
}

int main(void) {
    admission_arguments();
    observed_candidate();
    current_interface_filter();
    return 0;
}
