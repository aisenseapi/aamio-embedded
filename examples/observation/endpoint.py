"""An example for a Python receiver beside a blind bridge. One observer per configured peer.

For the receiving computer, not for the device. It compares with the kinds and flags that the
desktop client's carry module names (pip install aamio). This repository's python/aamio.py is
the device module of the same name and has no carry: where that folder comes first on the path,
hand the desktop client's module in as carry=. The import used to stand at the top of this file,
and from this repository it failed there (a review of 14 December 2026).
"""


def _desktop_carry():
    try:
        from aamio import carry
    except ImportError:
        raise ImportError(
            "endpoint.py needs aamio.carry of the desktop client (pip install aamio). The aamio on the path has "
            "none: it may be python/aamio.py of this repository, the device module. Pass the desktop client's "
            "module as PeerObservation(key, carry=...)") from None
    return carry


class PeerObservation:
    def __init__(self, expected_key, carry=None):
        if type(expected_key) is not bytes or len(expected_key) != 32:
            raise ValueError("expected a configured public key")
        self._key = expected_key
        self._carry = _desktop_carry() if carry is None else carry
        self._received = self._checked = self._uptime = None
        self._clock_changed = False

    def after_delivery(self, delivery, local_s, *, uptime_s=None):
        """Pass the unmodified result of the local CarryState.deliver, never network JSON."""
        carry = self._carry
        outcome, _, reading = delivery
        if (outcome != "accepted" or reading.kind != carry.MESSAGE or reading.sender != self._key
                or reading.mode != carry.SEALED or not (reading.flags & carry.BOUND)):
            return False
        if type(local_s) is not int or local_s < 0:
            raise ValueError("expected local monotonic seconds")
        if uptime_s is not None and (type(uptime_s) is not int or not 0 <= uptime_s <= 0xffffffff):
            raise ValueError("expected optional uint32 uptime")
        self._received = self._checked = local_s
        self._uptime = uptime_s
        self._clock_changed = False
        return True

    def sample(self, local_s):
        if self._received is None:
            return {"state": "unknown", "reason": "never_seen"}
        if self._clock_changed or type(local_s) is not int or local_s < self._checked:
            self._clock_changed = True
            return {"state": "unknown", "reason": "clock_changed"}
        self._checked = local_s
        age = local_s - self._received
        if age >= 30:
            return {"state": "unknown", "reason": "stale"}
        return {"state": "recently_seen", "age_s": age, "reported_uptime_s": self._uptime}
