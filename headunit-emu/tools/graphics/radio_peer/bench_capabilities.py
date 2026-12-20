"""A single virtual identification query. No physical transport or authentication.

Use the same virtual link and normal guest transmitter. Keep any response
in memory only until validation. All reports are fixed, non-identifying flags.
"""

from bench_iap import _Session
from local_iap_capabilities import CapabilityQuery
from local_iap_link import LocalLink


class VirtualCapabilities:
    """One validated stream per manually approved virtual comparison."""

    def __init__(self):
        self.used = False

    def __call__(self, service, dlc, link):
        if self.used:
            return None
        self.used = True
        return _CapabilitySession(service, dlc, link)


class _CapabilitySession(_Session):
    query = None

    def new_exchange(self):
        return LocalLink(on_complete=self._prepare)

    def _prepare(self, syn, sequence, accessory):
        self.query = CapabilityQuery(syn, sequence, accessory)

    def link_complete(self):
        self.service._report("link_ack")
        if not self.current() or self.query is None:
            return
        # Install the receiver first. A write may deliver a reply immediately.
        self.exchange, self.query = self.query, None
        self.service._report("cap_request")
        if self.current():
            self.dlc.write(self.exchange.request)

    def receive(self, data):
        if not isinstance(self.exchange, CapabilityQuery):
            return super().receive(data)
        try:
            if not self.current():
                return
            reply = self.exchange.feed(data)
            result = self.exchange.result
            if result is not None:
                # No other request or response follows this one. Drop the
                # parser before emitting the last ordinary link ACK.
                self.exchange = None
            if reply:
                self.dlc.write(reply)
            if (result is None or self.service._session is not self
                    or self.service._allowed(self.dlc) is not self.link):
                return
            for name in ("bluetooth", "wireless", "wifi_send", "wifi_request", "updates"):
                value = getattr(result, name)
                if type(value) is not bool:
                    raise ValueError
                self.service._report("cap_" + name + ("_yes" if value else "_no"))
            self.service._report("cap_complete")
        except Exception:
            self.fail()

    def detach(self, *_):
        self.query = None
        super().detach()
