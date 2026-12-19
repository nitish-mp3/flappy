"""Description and search responses the proxy gives about itself."""

from flappy.knxip.frames import (
    DESCRIPTION_RESP,
    make_frame,
    make_hpai,
)
from flappy.proxy.settings import (
    FRONTEND_MODE,
)


def _build_dib_payload() -> bytes:
    """Build the Device Information Block + Service Families DIB."""
    name = b'KNX Failover Proxy\x00'
    name = name + bytes(30 - len(name))

    dib_device = (
        b'\x36\x01'           # length=54, type=DEVICE_INFO
        b'\x02\x00'           # medium=TP, status=OK
        b'\xff\x00'           # individual address 15.15.0
        b'\x00\x00'           # project installation ID
        b'\xaa\xbb\xcc\x00\x01\x02'  # serial number
        b'\xe0\x00\x17\x0c'   # multicast 224.0.23.12
        b'\x00\x00\x00\x00\x00\x00'  # MAC
    ) + name

    # Build service families based on frontend mode
    if FRONTEND_MODE == 'udp':
        dib_svc = b'\x08\x02\x02\x02\x03\x02\x04\x01'  # Tunnelling v1 (UDP)
    elif FRONTEND_MODE == 'tcp':
        dib_svc = b'\x08\x02\x02\x02\x03\x02\x04\x02'  # Tunnelling v2 (TCP)
    else:
        dib_svc = b'\x0a\x02\x02\x02\x03\x02\x04\x02\x04\x01'  # Both v1 + v2

    return dib_device + dib_svc


DIB_PAYLOAD = _build_dib_payload()
DESCRIPTION_RESPONSE = make_frame(DESCRIPTION_RESP, DIB_PAYLOAD)


def build_search_resp(port: int, svc: int, proto: int) -> bytes:
    """Build a SEARCH_RESPONSE with HPAI + DIB."""
    body = make_hpai('0.0.0.0', port, proto) + DIB_PAYLOAD
    return make_frame(svc, body)
