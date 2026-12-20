"""One in-memory AirPlay registration scoped to a single paired Linux boot."""

from __future__ import annotations

from collections import deque
from copy import deepcopy
import random
import struct
import threading
import time


class ReceiverFeed:
    """Give the publisher a polling view of Discovery's guest announcements.

    The caller owns source filtering and must close this feed on link loss.
    A fresh boot needs a fresh feed. No frame, history or capture path is kept.
    """

    def __init__(self, *, clock=time.monotonic, jitter=random.uniform):
        # Discovery also sets up the ap_bridge imports. Defer this to allow
        # the projection link to import ReceiverFeed during its own setup.
        from a14_projection_link import GUEST, HOST, publication_plan
        from inspect_mdns import records

        self._guest, self._host = GUEST, HOST
        self._plan, self._records = publication_plan, records
        self._clock = clock
        self._jitter = jitter
        self._refresh = deque()
        self._lock = threading.Lock()
        self._record = self._spec = self._identity = None
        self._expires = 0.0
        self._served = self._closed = False

    def factory(self, _path) -> ReceiverFeed:
        """AirplayAdapter.feed_factory, with no filesystem dependency."""
        with self._lock:
            self._check_open()
            return self

    def _check_open(self) -> None:
        if self._closed:
            raise ValueError("receiver registration revoked")

    def _revoke(self) -> None:
        self._closed = True
        self._record = self._spec = self._identity = None
        self._refresh.clear()

    def close(self) -> None:
        with self._lock:
            self._revoke()

    revoke = close

    def _expire(self, now: float) -> None:
        if self._record is not None and now >= self._expires:
            # publish_until ignores None after registration. Once a record
            # has left this feed, expiry must force withdrawal, even if a
            # fresh announcement arrives before the publisher polls again.
            if self._served:
                self._revoke()
            else:
                self._record = self._spec = None
                self._refresh.clear()

    def accept(self, record: dict) -> bool:
        """Keep the latest complete registration from this guest only."""
        with self._lock:
            now = self._clock()
            self._expire(now)
            if self._closed:
                return False
            try:
                # The plan checks the fixed TXT/instance schema. Its AP host
                # replaces the guest target, so cap the latter separately.
                if len(record["srv"]["target"]) > 253:
                    raise ValueError
                record = deepcopy(record)
                spec = self._plan(record, 1, self._host, "gr86-fixture.local")
                addr = record["addresses"]
                if addr["A"]["value"] != self._guest:
                    return False
                ttls = [rr["ttl"] for rr in (record["ptr"], record["srv"],
                                             record["txt"], addr["A"], addr["AAAA"])]
                if any(type(t) is not int or not 0 < t <= 0xFFFFFFFF for t in ttls):
                    raise ValueError
            except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
                self._revoke()
                return False

            identity = record["instance"], record["pi"]
            # Match live_mdns.extract's single-boot rule. Once served, latch
            # publication changes even if reversed between consumer polls.
            if ((self._identity is not None and identity != self._identity)
                    or (self._served and spec != self._spec)):
                self._revoke()
                return False
            # RFC 6762 section 5.2. Draw each opportunity once per complete
            # announcement, relative to the shortest-lived part of the set.
            ttl = min(ttls)
            self._refresh = deque(
                (now + ttl * self._jitter(p, p + 2) / 100, now + ttl * (p + 2) / 100)
                for p in (80, 85, 90, 95))
            self._record, self._spec, self._identity = record, spec, identity
            self._expires = now + ttl
            return True

    def refresh_due(self) -> bool:
        """Consume one current refresh window without renewing or serving the record."""
        with self._lock:
            now = self._clock()
            self._expire(now)
            while self._refresh and now > self._refresh[0][1]:
                self._refresh.popleft()
            if not self._refresh or now < self._refresh[0][0]:
                return False
            self._refresh.popleft()
            return True

    def refresh_delay(self, maximum: float) -> float:
        """Wake at the sampled time even if the normal status interval is longer."""
        with self._lock:
            if not self._refresh:
                return maximum
            return min(maximum, max(0.0, self._refresh[0][0] - self._clock()))

    def status(self) -> str:
        """Report freshness without handing a record to the publisher."""
        with self._lock:
            self._expire(self._clock())
            if self._closed:
                return "withdrawn"
            return "ready" if self._record is not None else "waiting"

    def poll(self) -> dict | None:
        with self._lock:
            self._expire(self._clock())
            self._check_open()
            if self._record is None:
                return None
            self._served = True
            return deepcopy(self._record)

    def observe_withdrawal(self, dns: bytes) -> bool:
        """Observe one source-checked mDNS answer, including split goodbyes."""
        if not 12 <= len(dns) <= 65535 or (dns[2] & 0xF8) != 0x80 or dns[3] & 15:
            return False
        with self._lock:
            self._expire(self._clock())
            record = self._record
            if record is None:
                return False
            instance = record["ptr"]["instance"].lower()
            srv = record["srv"]
            try:
                for owner, kind, klass, ttl, value in self._records(dns):
                    if klass != 1 or ttl != 0:
                        continue
                    if kind == 12:
                        match = (owner.lower() == record["service_type"]
                                 and value.lower() == instance)
                    elif owner.lower() == instance and kind == 33:
                        match = (value["target"].lower() == srv["target"].lower()
                                 and all(value[k] == srv[k] for k in ("priority", "weight", "port")))
                    elif owner.lower() == instance and kind == 16:
                        match = value == record["txt"]["items"]
                    else:
                        continue
                    if match:
                        self._revoke()
                        return True
            except (ValueError, struct.error):
                # The shared parser rejects malformed names and binary TXT.
                pass
            return False
