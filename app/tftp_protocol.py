"""TFTP wire protocol helpers (RFC 1350 + RFC 2348 blksize option).

Packet layouts (all multi-byte integers are network byte order):

    RRQ  | 01 | filename | 0 | mode | 0 | [option | 0 | value | 0] ...
    DATA | 03 | block# (2) | data ...
    ACK  | 04 | block# (2)
    OACK | 06 | option | 0 | value | 0 ...
    ERROR| 05 | code (2) | message | 0 |

The drill adds two RRQ options that real TFTP peers ignore gracefully:

    gsb-dlid   <token>   download id, used by the upstream to key its
                         delivery/usage ledger;
    gsb-detain <token>   ask the upstream to hold the first reply until
                         POST /upstream/tftp/detain/{token}/release.
"""
from __future__ import annotations

OP_RRQ = 1
OP_DATA = 3
OP_ACK = 4
OP_ERROR = 5
OP_OACK = 6

DEFAULT_BLOCK = 512
MIN_BLOCK = 8          # RFC 2348 minimum
MAX_BLOCK = 65464      # RFC 2348 maximum
DRILL_BLOCKS = (512, 256)

DLID_OPT = b"gsb-dlid"
DETAIN_OPT = b"gsb-detain"
BLKSIZE_OPT = b"blksize"


class TftpError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(f"TFTP error {code}: {message}")
        self.code = code
        self.message = message


def build_rrq(filename: str, mode: str = "octet",
              options: dict[bytes, str] | None = None) -> bytes:
    out = b"%c%c" % (0, OP_RRQ)
    out += filename.encode("ascii") + b"\x00"
    out += mode.encode("ascii") + b"\x00"
    if options:
        for name, value in options.items():
            out += name + b"\x00" + str(value).encode("ascii") + b"\x00"
    return out


def build_ack(block: int) -> bytes:
    return bytes((0, OP_ACK, (block >> 8) & 0xFF, block & 0xFF))


def build_data(block: int, payload: bytes) -> bytes:
    return bytes((0, OP_DATA, (block >> 8) & 0xFF, block & 0xFF)) + payload


def build_error(code: int, message: str) -> bytes:
    return (bytes((0, OP_ERROR, (code >> 8) & 0xFF, code & 0xFF))
            + message.encode("utf-8", "replace") + b"\x00")


def parse_data(data: bytes) -> tuple[int, bytes]:
    if len(data) < 4 or data[1] != OP_DATA:
        raise TftpError(4, "expected DATA packet")
    block = (data[2] << 8) | data[3]
    return block, data[4:]


def parse_ack(data: bytes) -> int:
    if len(data) != 4 or data[1] != OP_ACK:
        raise TftpError(4, "expected ACK packet")
    return (data[2] << 8) | data[3]


def parse_rrq(data: bytes) -> tuple[str, str, dict[str, str]]:
    if len(data) < 5 or data[1] != OP_RRQ:
        raise TftpError(4, "expected RRQ packet")
    fields = data[2:].split(b"\x00")
    if fields and fields[-1] == b"":
        fields.pop()
    if len(fields) < 2:
        raise TftpError(4, "malformed RRQ")
    filename = fields[0].decode("ascii", "replace")
    mode = fields[1].decode("ascii", "replace")
    options: dict[str, str] = {}
    i = 2
    while i + 1 < len(fields):
        options[fields[i].decode("ascii", "replace").lower()] = \
            fields[i + 1].decode("ascii", "replace")
        i += 2
    return filename, mode, options


def parse_oack(data: bytes) -> dict[str, str]:
    if len(data) < 3 or data[1] != OP_OACK:
        raise TftpError(4, "expected OACK packet")
    fields = data[2:].split(b"\x00")
    if fields and fields[-1] == b"":
        fields.pop()
    options: dict[str, str] = {}
    i = 0
    while i + 1 < len(fields):
        options[fields[i].decode("ascii", "replace").lower()] = \
            fields[i + 1].decode("ascii", "replace")
        i += 2
    return options


def build_oack(options: dict[bytes, str]) -> bytes:
    out = bytes((0, OP_OACK))
    for name, value in options.items():
        out += name + b"\x00" + str(value).encode("ascii") + b"\x00"
    return out


def is_data(data: bytes) -> bool:
    return len(data) >= 2 and data[1] == OP_DATA


def is_ack(data: bytes) -> bool:
    return len(data) == 4 and data[1] == OP_ACK


def is_oack(data: bytes) -> bool:
    return len(data) >= 2 and data[1] == OP_OACK


def is_error(data: bytes) -> bool:
    return len(data) >= 4 and data[1] == OP_ERROR


def data_payload_len(data: bytes) -> int:
    """DATA payload bytes, including the 4-byte TFTP header (题目口径)."""
    if not is_data(data):
        return 0
    return len(data)


def data_body_len(data: bytes) -> int:
    if not is_data(data):
        return 0
    return len(data) - 4


def full_blocks(file_size: int, block_size: int) -> int:
    """Number of full data blocks; an extra empty final block may follow."""
    return (file_size + block_size - 1) // block_size


def needs_empty_final(file_size: int, block_size: int) -> bool:
    return file_size > 0 and file_size % block_size == 0


def total_data_blocks(file_size: int, block_size: int) -> int:
    n = full_blocks(file_size, block_size)
    if needs_empty_final(file_size, block_size):
        n += 1
    return n


def data_budget_bytes(file_size: int, block_size: int) -> int:
    """Sum of DATA payload sizes (4-byte TFTP header counted) over a
    no-loss transfer. Every DATA datagram contributes its real on-wire
    length: full blocks carry block_size + 4 bytes, the short final block
    carries its remainder + 4, and an explicit empty final block (only when
    the file size is an exact multiple) carries just the 4-byte header.
    """
    n_full = full_blocks(file_size, block_size)
    if n_full == 0:
        return 4  # empty file: one empty DATA block
    remainder = file_size - (n_full - 1) * block_size
    total = (n_full - 1) * (block_size + 4) + (remainder + 4)
    if needs_empty_final(file_size, block_size):
        total += 4
    return total


def data_budget_packets(file_size: int, block_size: int) -> int:
    return total_data_blocks(file_size, block_size)


def total_packets(file_size: int, block_size: int, negotiated: bool) -> int:
    """Bidirectional UDP datagram count for a no-loss transfer.

    RRQ + (OACK + ACK0 when blksize was negotiated) + per block (DATA + ACK).
    """
    n = total_data_blocks(file_size, block_size)
    return 1 + (2 if negotiated else 0) + 2 * n
