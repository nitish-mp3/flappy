"""Minimal, allocation-light decoding of cEMI L_Data frames."""
from typing import NamedTuple, Optional

L_DATA_REQ = 0x11
L_DATA_CON = 0x2E
L_DATA_IND = 0x29

KINDS = {0x000: 'read', 0x040: 'response', 0x080: 'write'}


class Telegram(NamedTuple):
    code: int
    source: int         # raw individual address
    destination: int    # raw group or individual address
    group: bool
    kind: str
    data: bytes
    hops: int
    repeated: bool
    error: bool


def individual(raw: int) -> str:
    return f'{raw >> 12}.{(raw >> 8) & 0x0F}.{raw & 0xFF}'


def group(raw: int) -> str:
    return f'{raw >> 11}/{(raw >> 8) & 0x07}/{raw & 0xFF}'


def parse_group(text: str) -> int:
    """Any ETS style: 1/2/3, two-level 1/515 or free 2563."""
    parts = [int(part) for part in str(text).strip().split('/')]
    limits = {3: (32, 8, 256), 2: (32, 2048), 1: (65536,)}.get(len(parts))
    if not limits or not all(0 <= part < limit for part, limit in zip(parts, limits)):
        raise ValueError(f'Invalid group address {text!r}')
    if len(parts) == 3:
        return (parts[0] << 11) | (parts[1] << 8) | parts[2]
    return (parts[0] << 11) | parts[1] if len(parts) == 2 else parts[0]


def canonical(text: str) -> str:
    """The three-level form used everywhere addresses are stored or compared."""
    return group(parse_group(text))


def parse_individual(text: str) -> int:
    area, line, device = (int(part) for part in text.split('.'))
    if not (0 <= area < 16 and 0 <= line < 16 and 0 <= device < 256):
        raise ValueError(f'Invalid individual address {text!r}')
    return (area << 12) | (line << 8) | device


def decode(cemi: bytes) -> Optional[Telegram]:
    """Return the telegram inside an L_Data cEMI frame, or None for anything else."""
    if len(cemi) < 2 or cemi[0] not in (L_DATA_REQ, L_DATA_CON, L_DATA_IND):
        return None
    start = 2 + cemi[1]
    if len(cemi) < start + 8:
        return None
    ctrl1, ctrl2 = cemi[start], cemi[start + 1]
    source = int.from_bytes(cemi[start + 2:start + 4], 'big')
    destination = int.from_bytes(cemi[start + 4:start + 6], 'big')
    length = cemi[start + 6]
    tpdu = cemi[start + 7:start + 8 + length]
    if len(tpdu) != length + 1:
        return None
    if length == 0 or tpdu[0] & 0x80:
        kind, data = 'control', b''
    else:
        apci = (((tpdu[0] & 0x03) << 8) | tpdu[1]) & 0x3C0
        kind = KINDS.get(apci, 'other')
        data = bytes([tpdu[1] & 0x3F]) if length == 1 else bytes(tpdu[2:])
    return Telegram(cemi[0], source, destination, bool(ctrl2 & 0x80), kind, data, (ctrl2 >> 4) & 0x07,
                    cemi[0] == L_DATA_IND and not ctrl1 & 0x20,
                    cemi[0] == L_DATA_CON and bool(ctrl1 & 0x01))
