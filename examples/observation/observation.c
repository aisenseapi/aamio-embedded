#include "observation.h"

void aamio_record_accepted(aamio_observation *obs, uint64_t local_s, const uint32_t *uptime_s)
{
    obs->received_s = obs->checked_s = local_s;
    obs->seen = 1;
    obs->clock_changed = 0;
    obs->has_uptime = uptime_s != 0;
    obs->reported_uptime_s = uptime_s ? *uptime_s : 0;
}

aamio_observation_state aamio_observe(aamio_observation *obs, uint64_t local_s)
{
    if (!obs->seen) return AAMIO_NEVER_SEEN;
    if (obs->clock_changed || local_s < obs->checked_s) {
        obs->clock_changed = 1;
        return AAMIO_CLOCK_CHANGED;
    }
    obs->checked_s = local_s;
    return local_s - obs->received_s < 30 ? AAMIO_RECENTLY_SEEN : AAMIO_STALE;
}
