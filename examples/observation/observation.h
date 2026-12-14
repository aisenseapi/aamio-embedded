/* Local observation at a trusted receiving endpoint. One instance per peer.
 * Call record only for fresh, authenticated data accepted by the application.
 * Transport frames, read cursors and receipt events cannot make this decision.
 * Start with zeroed memory on each boot. Do not persist these timestamps. */
#ifndef AAMIO_OBSERVATION_H
#define AAMIO_OBSERVATION_H

#include <stdint.h>

typedef struct {
    uint64_t received_s, checked_s;
    uint32_t reported_uptime_s;
    int has_uptime, seen, clock_changed;
} aamio_observation;

typedef enum {
    AAMIO_NEVER_SEEN, AAMIO_RECENTLY_SEEN, AAMIO_STALE, AAMIO_CLOCK_CHANGED
} aamio_observation_state;

void aamio_record_accepted(aamio_observation *obs, uint64_t local_s, const uint32_t *uptime_s);
aamio_observation_state aamio_observe(aamio_observation *obs, uint64_t local_s);

#endif
