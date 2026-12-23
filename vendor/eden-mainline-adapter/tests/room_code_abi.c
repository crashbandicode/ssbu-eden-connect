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
    return 0;
}
