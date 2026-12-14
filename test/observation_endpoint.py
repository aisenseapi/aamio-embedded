"""The receiver's side of the observation example, examples/observation/endpoint.py.

    python test/observation_endpoint.py

Run from this repository, with python/ first on the path as its other tests have it: that is
where the example used to fail at its first line, since the aamio found there is the device
module and has no carry (a review of 14 December 2026). The first part needs nothing but this
repository. The second runs the example against the desktop client's own carry receiver, two
of them in memory handing envelopes to each other, where that client is installed or checked
out beside this repository, and says why where it is not. Nothing here opens a socket.
"""

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
EXAMPLE = os.path.join(ROOT, "examples", "observation")

passed = 0
failed = 0


def check(condition, what):
    global passed, failed

    if condition:
        passed += 1
    else:
        failed += 1

    print("  %s  %s" % ("ok  " if condition else "FAIL", what))


def refuses(call, error):
    try:
        call()
    except error:
        return True

    return False


def with_the_desktop_client(source):
    """In a process of its own, where aamio is the desktop client and never the device module."""
    sys.path[:0] = [EXAMPLE] + ([source] if source else [])

    try:
        from aamio import carry, carry_state
        from aamio.crypto import Keys
    except ImportError as missing:
        print("skipped: %s" % missing)
        return 0

    from endpoint import PeerObservation

    device, receiver = carry_state.CarryState(Keys.generate()), carry_state.CarryState(Keys.generate())
    device_key, receiver_key = device.keys.public_raw, receiver.keys.public_raw
    profile = carry_state.profile()
    watch = PeerObservation(device_key)
    now = 100

    def to_receiver(envelope):
        return receiver.deliver(envelope, [device_key], profile, now, 1800000000 + now)

    session, ask = device.ask(receiver_key, profile, now)
    challenge = to_receiver(ask)
    opened = device.deliver(challenge[1], [receiver_key], profile, now, 1800000000 + now)
    connected = to_receiver(opened[1])
    check(not watch.after_delivery(challenge, now) and not watch.after_delivery(connected, now)
          and watch.sample(now) == {"state": "unknown", "reason": "never_seen"},
          "opening a session is no message from the device")
    envelope = device.send(receiver_key, session, b"\x00\x00\x01\xbc", profile)
    delivery = to_receiver(envelope)
    check(delivery[0] == "accepted" and watch.after_delivery(delivery, now, uptime_s=444)
          and watch.sample(now + 29) == {"state": "recently_seen", "age_s": 29, "reported_uptime_s": 444},
          "a sealed message bound to the session renews the watch for 29 seconds")
    now += 20
    copy = to_receiver(envelope)
    check(copy[0] == "duplicate" and not watch.after_delivery(copy, now)
          and watch.sample(now + 10) == {"state": "unknown", "reason": "stale"},
          "the same envelope again is a duplicate and renews nothing")
    check(not PeerObservation(receiver_key).after_delivery(delivery, now),
          "a watch for another key does not take it")
    print("%d passed, %d failed" % (passed, failed))
    return 1 if failed else 0


if len(sys.argv) > 1 and sys.argv[1] == "--with-the-desktop-client":
    sys.exit(with_the_desktop_client(sys.argv[2] if len(sys.argv) > 2 else ""))

sys.path[:0] = [os.path.join(ROOT, "python"), EXAMPLE]

import aamio  # noqa: E402

print("the example, from this repository")
check(not hasattr(aamio, "carry"), "the aamio first on the path is the device module, which has no carry")

import endpoint  # noqa: E402
from endpoint import PeerObservation  # noqa: E402

check(True, "endpoint.py is imported all the same")
check(refuses(lambda: PeerObservation(bytes(32)), ImportError),
      "without the desktop client's carry it says which aamio it needs, and does not go on without")


class Carry:
    """The names endpoint.py compares with, with numbers of this test's own."""

    MESSAGE, RECEIPT, ASK = 1, 2, 3
    READABLE, SEALED = 0, 1
    BOUND = 0x01


class Reading:
    def __init__(self, kind=Carry.MESSAGE, sender=bytes(range(32)), mode=Carry.SEALED, flags=Carry.BOUND):
        self.kind, self.sender, self.mode, self.flags = kind, sender, mode, flags


KEY = bytes(range(32))


def watch():
    return PeerObservation(KEY, carry=Carry)


check(refuses(lambda: PeerObservation("k" * 32, carry=Carry), ValueError)
      and refuses(lambda: PeerObservation(bytes(31), carry=Carry), ValueError),
      "a watch is made for one public key of thirty-two bytes")

seen = watch()
check(seen.sample(100) == {"state": "unknown", "reason": "never_seen"}, "nothing heard yet is never_seen")
check(seen.after_delivery(("accepted", None, Reading()), 100, uptime_s=7) is True
      and seen.sample(100) == {"state": "recently_seen", "age_s": 0, "reported_uptime_s": 7},
      "an accepted, sealed, bound message from the key is recorded, with the uptime it reported")
check(seen.sample(129)["state"] == "recently_seen" and seen.sample(130) == {"state": "unknown", "reason": "stale"},
      "recently seen for 29 seconds, stale at 30")

for what, delivery in (
        ("a duplicate", ("duplicate", None, Reading())),
        ("a receipt", ("accepted", None, Reading(kind=Carry.RECEIPT))),
        ("an ask", ("accepted", None, Reading(kind=Carry.ASK))),
        ("a message from another key", ("accepted", None, Reading(sender=bytes(32)))),
        ("a readable message", ("accepted", None, Reading(mode=Carry.READABLE))),
        ("a message bound to no session", ("accepted", None, Reading(flags=0)))):
    other = watch()
    check(other.after_delivery(delivery, 100) is False and other.sample(100)["reason"] == "never_seen",
          "%s renews nothing" % what)

stale = watch()
stale.after_delivery(("accepted", None, Reading()), 100)
check(stale.after_delivery(("duplicate", None, Reading()), 125) is False
      and stale.sample(130) == {"state": "unknown", "reason": "stale"},
      "a duplicate at 25 seconds does not keep the device fresh")

clock = watch()
clock.after_delivery(("accepted", None, Reading()), 100)
clock.sample(110)
check(clock.sample(105) == {"state": "unknown", "reason": "clock_changed"}
      and clock.sample(111) == {"state": "unknown", "reason": "clock_changed"},
      "a clock that went back is clock_changed, and stays so")
check(clock.after_delivery(("accepted", None, Reading()), 112)
      and clock.sample(113) == {"state": "recently_seen", "age_s": 1, "reported_uptime_s": None},
      "until the next accepted message")

strict = watch()
accepted = ("accepted", None, Reading())
check(all(refuses(lambda bad=bad: strict.after_delivery(accepted, bad), ValueError) for bad in (True, -1, 1.5, "7", None))
      and all(refuses(lambda bad=bad: strict.after_delivery(accepted, 100, uptime_s=bad), ValueError)
              for bad in (True, -1, 2 ** 32, 3.5))
      and strict.sample(100)["reason"] == "never_seen",
      "a clock or an uptime that is no whole number in range is refused, and nothing is recorded")

print("the example, with the desktop client")
beside = os.path.join(os.path.dirname(ROOT), "aamio-python", "src")
source = beside if os.path.exists(os.path.join(beside, "aamio", "carry_state.py")) else ""
done = subprocess.run([sys.executable, os.path.abspath(__file__), "--with-the-desktop-client", source],
                      capture_output=True, text=True, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
lines = done.stdout.rstrip().splitlines()

if done.returncode == 0 and lines and lines[-1].startswith("skipped: "):
    print("  skipped: no desktop client to run it with (%s)" % lines[-1][len("skipped: "):])
else:
    for line in lines[:-1]:
        print(line)

    check(done.returncode == 0 and bool(lines) and lines[-1].endswith(" 0 failed"),
          "two carry receivers of the desktop client%s, and the example beside one of them%s"
          % (" beside this repository" if source else "", "" if done.returncode == 0 else ": " + done.stderr.strip()[-300:]))

print()
print("%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
