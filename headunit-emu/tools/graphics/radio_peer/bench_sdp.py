"""Observe the private virtual peer's stock Bumble SDP replies.

Only public service categories and completed writes are reported. Each channel
gets its own Bumble continuation state. No UUID, handle or payload is logged.
"""

from bumble import core, l2cap, sdp


_PROFILES = (
    (sdp.SDP_PUBLIC_BROWSE_ROOT, "browse"),
    (core.BT_HANDSFREE_SERVICE, "handsfree"),
    (core.BT_HANDSFREE_AUDIO_GATEWAY_SERVICE, "gateway"),
    (core.BT_PNP_INFORMATION_SERVICE, "pnp"),
    (core.BT_SERIAL_PORT_SERVICE, "serial"),
    # A14 looks for this service on the phone. The reverse direction uses a
    # different UUID. This classifies a search only and adds no SDP record.
    (core.UUID("00000000-DECA-FADE-DECA-DEAFDECACAFE"), "iap_phone"),
    (core.BT_AUDIO_SOURCE_SERVICE, "audio"),
    (core.BT_AUDIO_SINK_SERVICE, "audio"),
    (core.BT_ADVANCED_AUDIO_DISTRIBUTION_SERVICE, "audio"),
    (core.BT_AV_REMOTE_CONTROL_TARGET_SERVICE, "audio"),
    (core.BT_AV_REMOTE_CONTROL_SERVICE, "audio"),
    (core.BT_AV_REMOTE_CONTROL_CONTROLLER_SERVICE, "audio"),
)


class Directory(sdp.Server):
    def __init__(self, device, authorize, report):
        super().__init__(device)
        self.service_records = device.sdp_service_records
        self.authorize = authorize
        self.report = report

    def _mark(self, event):
        if self.channel and self.authorize(self.channel.connection):
            self.report("sdp_" + event)

    def on_connection(self, channel):
        super().on_connection(channel)
        channel.on(channel.EVENT_OPEN, lambda *_: self._mark("open"))
        channel.on(channel.EVENT_CLOSE, lambda *_: self._mark("close"))
        if isinstance(channel, l2cap.ClassicChannel):
            self._observe_signaling(channel)

    def on_pdu(self, pdu):
        # Separate an L2CAP data delivery from a successfully decoded request.
        self._mark("data")
        super().on_pdu(pdu)

    def on_sdp_service_search_request(self, request):
        self._mark("search")
        super().on_sdp_service_search_request(request)

    def on_sdp_service_search_attribute_request(self, request):
        self._mark("search_attributes")
        super().on_sdp_service_search_attribute_request(request)

    def _observe_signaling(self, channel):
        # EVENT_CONNECTION fires on an incoming request, before either peer
        # has agreed on link parameters. Observe only this channel's replies.
        send = channel.send_control_frame
        receive = channel.on_configure_response
        configure = channel.on_configure_request
        remote_id = local_id = None

        def requested(frame):
            nonlocal remote_id
            remote_id = frame.identifier
            if frame.flags or frame.destination_cid != channel.source_cid:
                self._mark("request_unexpected")
            return configure(frame)

        def sent(frame):
            nonlocal local_id
            send(frame)
            if isinstance(frame, l2cap.L2CAP_Configure_Request):
                local_id = frame.identifier
                self._mark("config_sent")
            elif isinstance(frame, l2cap.L2CAP_Configure_Response):
                matched = (frame.identifier == remote_id and frame.flags == 0
                           and frame.source_cid == channel.destination_cid)
                self._mark("config_match" if matched else "config_mismatch")
                self._mark("config_ok" if frame.result == 0 else "config_reject")
                if frame.result == frame.Result.FAILURE_UNKNOWN_OPTIONS:
                    self._mark("config_unknown_option")

        def received(frame):
            matched = (frame.identifier == local_id and frame.flags == 0
                       and frame.source_cid == channel.source_cid)
            self._mark("peer_match" if matched else "peer_mismatch")
            self._mark("peer_ok" if frame.result == 0 else "peer_reject")
            return receive(frame)

        channel.on_configure_request = requested
        channel.send_control_frame = sent
        channel.on_configure_response = received

    def match_services(self, search_pattern):
        matches = super().match_services(search_pattern)
        for value in search_pattern.value:
            self._mark(next((event for uuid, event in _PROFILES
                             if uuid == value.value), "other"))
        self._mark("records" if matches else "empty")
        return matches

    def on_sdp_service_attribute_request(self, request):
        self._mark("attributes")
        super().on_sdp_service_attribute_request(request)

    def send_response(self, response):
        # Never claim reception by the remote peer based on this local write.
        super().send_response(response)
        if isinstance(response, sdp.SDP_ErrorResponse):
            self._mark("error")
        elif isinstance(response, (sdp.SDP_ServiceSearchAttributeResponse,
                                   sdp.SDP_ServiceAttributeResponse)):
            self._mark("attributes_sent")
            if len(response.continuation_state) > 1:
                self._mark("continue")
        elif not isinstance(response, sdp.SDP_ServiceSearchResponse):
            self._mark("unclassified")


def install(device, authorize, report):
    endpoint = device.l2cap_channel_manager.servers[sdp.SDP_PSM]
    if endpoint.handler != device.sdp_server.on_connection:
        raise ValueError("unexpected private SDP endpoint")

    def incoming(channel):
        report("guest_sdp")
        Directory(device, authorize, report).on_connection(channel)

    endpoint.handler = incoming
