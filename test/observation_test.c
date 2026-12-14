#include "../examples/observation/observation.h"
#include <stdio.h>

static unsigned checks, failed;
#define CHECK(x) do { checks++; if (!(x)) { failed++; printf("FAIL line %d\n", __LINE__); } } while (0)

int main(void)
{
    aamio_observation device = {0}, other = {0};
    uint32_t uptime = UINT32_MAX;
    CHECK(aamio_observe(&device, 99) == AAMIO_NEVER_SEEN);
    aamio_record_accepted(&device, 100, &uptime);
    CHECK(aamio_observe(&device, 100) == AAMIO_RECENTLY_SEEN);
    CHECK(device.has_uptime && device.reported_uptime_s == UINT32_MAX);
    CHECK(aamio_observe(&other, 100) == AAMIO_NEVER_SEEN);
    CHECK(aamio_observe(&device, 129) == AAMIO_RECENTLY_SEEN);
    CHECK(aamio_observe(&device, 130) == AAMIO_STALE);
    CHECK(aamio_observe(&device, 129) == AAMIO_CLOCK_CHANGED);
    CHECK(aamio_observe(&device, 131) == AAMIO_CLOCK_CHANGED);
    uptime = 0;
    aamio_record_accepted(&device, 132, &uptime);
    CHECK(aamio_observe(&device, 132) == AAMIO_RECENTLY_SEEN);
    CHECK(device.has_uptime && device.reported_uptime_s == 0);
    aamio_record_accepted(&device, UINT64_MAX - 30, 0);
    CHECK(!device.has_uptime);
    CHECK(aamio_observe(&device, UINT64_MAX) == AAMIO_STALE);
    CHECK(aamio_observe(&device, 0) == AAMIO_CLOCK_CHANGED);
    device = (aamio_observation){0};
    CHECK(aamio_observe(&device, 1) == AAMIO_NEVER_SEEN);
    printf("%u observation checks, %u failed\n", checks, failed);
    return failed != 0;
}
