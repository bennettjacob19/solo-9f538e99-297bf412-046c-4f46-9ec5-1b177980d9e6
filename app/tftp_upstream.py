"""Real TFTP upstream server (RFC 1350 + RFC 2348) for the drill.

Behaviour required by the scenario:

* the RRQ arrives at the well-known port; the whole transfer is then served
  from a brand-new ephemeral socket (the transfer TID / new source port),
  mimicking the classic NAT problem;
* the first reply (DATA 1 or OACK) may be detained until a control call
  releases it, so port-reuse races can be exercised;
* blksize 512 (default) and 256 (RFC 2348) are supported; other values fall
  back to the 512-byte default;
* retransmission on ACK timeout, duplicate ACKs tolerated;
* an option ``gsb-drop-ack1`` makes the server discard the first ACK 1 it
  receives (the gateway really sent it: the datagram is counted, then lost);
* an option ``gsb-dlid`` keys the upstream delivery ledger;
* the original file and the actually-used byte/packet counters are delivered
  to the ledger only after the final-block ACK has been received; failed or
  unfinished transfers never deliver a file.
"""
from __future__ import annotations

import socket
import threading
import time
from dataclasses import dataclass, field

from . import tftp_protocol as tp

RETRANSMIT_TIMEOUT = 0.6
MAX_RETRIES = 5


@dataclass
class TransferLedger:
    dlid: str
    filename: str
    client: str
    block_size: int
    negotiated: bool
    started_at: float
    # datagrams really observed on the wire (post-drop drops still count:
    # the counters increment before the drop decision)
    rx_packets: int = 0
    tx_packets: int = 0
    rx_ack_packets: int = 0
    tx_data_packets: int = 0
    rx_bytes: int = 0
    tx_bytes: int = 0
    data_payload_bytes: int = 0   # DATA datagrams, TFTP header included
    retransmits: int = 0
    dropped_ack1: int = 0
    finished_at: float | None = None
    delivered: bool = False
    file_hex: str | None = None
    events: list[str] = field(default_factory=list)

    def log(self, msg: str) -> None:
        self.events.append(f"{time.strftime('%H:%M:%S')} {msg}")
        if len(self.events) > 200:
            del self.events[: len(self.events) - 200]

    def to_dict(self) -> dict:
        return {
            "dlid": self.dlid,
            "filename": self.filename,
            "client": self.client,
            "block_size": self.block_size,
            "blksize_negotiated": self.negotiated,
            "rx_packets": self.rx_packets,
            "tx_packets": self.tx_packets,
            "total_packets": self.rx_packets + self.tx_packets,
            "rx_bytes": self.rx_bytes,
            "tx_bytes": self.tx_bytes,
            "total_bytes": self.rx_bytes + self.tx_bytes,
            "data_payload_bytes": self.data_payload_bytes,
            "retransmits": self.retransmits,
            "dropped_ack1": self.dropped_ack1,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "delivered": self.delivered,
            "events": self.events,
        }


class TftpServer:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.host = "127.0.0.1"
        self.port = 0
        self.files: dict[str, bytes] = {}
        self.sock: socket.socket | None = None
        self.thread: threading.Thread | None = None
        self.stop_event = threading.Event()
        self.ledgers: dict[str, TransferLedger] = {}
        self.tid_ports: dict[str, int] = {}      # dlid -> TID source port
        # In-flight transfers keyed by dlid: a retransmitted RRQ (the
        # gateway re-sends it on timeout) must reuse the same TID socket
        # instead of spawning a second transfer with a second source port.
        self.active: dict[str, dict] = {}
        # Gateway public port (the client's source port at the upstream) ->
        # dlid of the transfer currently owning it. A new RRQ from the same
        # port supersedes any lingering old transfer, whose TID socket is
        # closed so its retransmissions can never reach the new download.
        self.client_port_owner: dict[tuple[str, int], str] = {}
        self.detained: dict[str, threading.Event] = {}
        self.drop_ack1: set[str] = set()
        self._transfer_socks: list[socket.socket] = []

    # ------------------------------------------------------------- lifecycle
    def start(self, host: str, port: int,
              files: dict[str, bytes]) -> None:
        with self.lock:
            self.stop()
            self.host = host
            self.port = port
            self.files = dict(files)
            self.stop_event = threading.Event()
            self.ledgers.clear()
            self.tid_ports.clear()
            self.active.clear()
            self.client_port_owner.clear()
            self.detained.clear()
            self.drop_ack1.clear()
            self.sock = self._bind(port)
            self.thread = threading.Thread(
                target=self._well_known_loop, daemon=True)
            self.thread.start()

    def stop(self) -> None:
        with self.lock:
            self.stop_event.set()
            if self.sock is not None:
                try:
                    self.sock.close()
                except OSError:
                    pass
                self.sock = None
            for s in self._transfer_socks:
                try:
                    s.close()
                except OSError:
                    pass
            self._transfer_socks.clear()
            self.thread = None

    def status(self) -> dict:
        with self.lock:
            return {
                "host": self.host,
                "well_known_port": self.port,
                "files": [{"name": n, "size": len(b),
                           "sha256_8": _fingerprint(b)}
                          for n, b in sorted(self.files.items())],
                "transfers": [l.to_dict() for l in self.ledgers.values()],
                "tid_ports": [{"dlid": k, "reply_source_port": v}
                              for k, v in sorted(self.tid_ports.items())],
                "detained_tokens": sorted(self.detained.keys()),
            }

    def _bind(self, port: int) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, port))
        sock.settimeout(0.3)
        return sock

    # ------------------------------------------------------------ control API
    def add_detain_token(self, token: str) -> None:
        with self.lock:
            self.detained[token] = threading.Event()

    def release_detain(self, token: str) -> bool:
        with self.lock:
            ev = self.detained.get(token)
        if ev is None:
            return False
        ev.set()
        return True

    def request_drop_ack1(self, dlid: str) -> None:
        with self.lock:
            self.drop_ack1.add(dlid)

    def get_ledger(self, dlid: str) -> TransferLedger | None:
        with self.lock:
            return self.ledgers.get(dlid)

    def get_delivery(self, dlid: str) -> dict | None:
        """File + actual usage; available only after the final ACK."""
        with self.lock:
            ledger = self.ledgers.get(dlid)
            if ledger is None or not ledger.delivered:
                return None
            return {**ledger.to_dict(),
                    "filename": ledger.filename,
                    "file_hex": ledger.file_hex}

    # ------------------------------------------------------------ RRQ accept
    def _well_known_loop(self) -> None:
        while not self.stop_event.is_set():
            assert self.sock is not None
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle_rrq,
                             args=(data, addr), daemon=True).start()

    def _handle_rrq(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            filename, _mode, options = tp.parse_rrq(data)
        except tp.TftpError:
            return
        dlid = options.get(tp.DLID_OPT.decode(), "")
        with self.lock:
            # Retransmitted RRQ for an in-flight download: the existing TID
            # thread owns the transfer; its own timeout re-sends the first
            # reply, so this duplicate needs no new socket or ledger.
            if dlid and dlid in self.active:
                existing = self.active[dlid]
                existing["rrq_retries"] += 1
                # A retransmitted RRQ is a real datagram on the wire: count
                # it like every other received packet of the transfer.
                existing["ledger"].rx_packets += 1
                existing["ledger"].rx_bytes += len(data)
                existing["ledger"].log(
                    f"收到重复 RRQ (重传 {existing['rrq_retries']}), "
                    "复用既有 TID, 不新建传输")
                return
            # A brand-new RRQ from a gateway public port that still has a
            # lingering transfer (e.g. the previous download failed while
            # its server thread was retransmitting): supersede it. Closing
            # its TID socket stops every stale retransmission at the source.
            client_key = (addr[0], addr[1])
            old_dlid = self.client_port_owner.get(client_key)
            if old_dlid is not None and old_dlid in self.active:
                old = self.active.pop(old_dlid)
                old["ledger"].log(
                    f"同客户端端口新 RRQ({dlid})到达, 终止旧传输并关闭 TID")
                try:
                    old["tid"].close()
                except OSError:
                    pass
                if old["tid"] in self._transfer_socks:
                    self._transfer_socks.remove(old["tid"])
            content = self.files.get(filename)
            if content is None:
                err = tp.build_error(1, f"file not found: {filename}")
                self.sock_send(self.sock, err, addr, None)
                return
            # A fresh ephemeral socket = the transfer's new TID source port.
            tid = self._bind(0)
            self._transfer_socks.append(tid)
            req_blk = options.get(tp.BLKSIZE_OPT.decode())
            negotiated = req_blk in (str(b) for b in tp.DRILL_BLOCKS)
            block_size = int(req_blk) if negotiated else tp.DEFAULT_BLOCK
            ledger = TransferLedger(
                dlid=dlid or f"anon-{addr[1]}",
                filename=filename,
                client=f"{addr[0]}:{addr[1]}",
                block_size=block_size,
                negotiated=negotiated,
                started_at=time.time())
            self.ledgers[ledger.dlid] = ledger
            self.tid_ports[ledger.dlid] = tid.getsockname()[1]
            self.active[ledger.dlid] = {"tid": tid, "ledger": ledger,
                                        "rrq_retries": 0,
                                        "client_key": client_key}
            self.client_port_owner[client_key] = ledger.dlid
            # The RRQ itself is the first bidirectional datagram of the
            # transfer and must be counted on the upstream side too.
            ledger.rx_packets += 1
            ledger.rx_bytes += len(data)
            detain_token = options.get(tp.DETAIN_OPT.decode())
            if detain_token:
                ev = self.detained.setdefault(
                    detain_token, threading.Event())
            else:
                ev = None
        ledger.log(f"RRQ {filename} blksize={block_size} "
                   f"negotiated={negotiated} from {addr[0]}:{addr[1]}")
        try:
            self._serve_transfer(tid, addr, content, block_size,
                                 negotiated, ledger, ev)
        finally:
            try:
                tid.close()
            except OSError:
                pass
            with self.lock:
                if tid in self._transfer_socks:
                    self._transfer_socks.remove(tid)
                # Only clear the owner if a newer transfer has not already
                # taken over the same gateway public port.
                if self.client_port_owner.get(
                        (addr[0], addr[1])) == ledger.dlid:
                    self.client_port_owner.pop((addr[0], addr[1]), None)
                self.active.pop(ledger.dlid, None)

    def sock_send(self, sock: socket.socket, payload: bytes,
                  addr: tuple[str, int], ledger: TransferLedger | None,
                  is_data: bool = False) -> None:
        sock.sendto(payload, addr)
        if ledger is not None:
            ledger.tx_packets += 1
            ledger.tx_bytes += len(payload)
            if is_data:
                ledger.tx_data_packets += 1
                ledger.data_payload_bytes += len(payload)  # header included

    # ------------------------------------------------------------- transfer
    def _serve_transfer(self, tid: socket.socket,
                        client: tuple[str, int], content: bytes,
                        block_size: int, negotiated: bool,
                        ledger: TransferLedger,
                        detain_event: threading.Event | None) -> None:
        total_blocks = tp.total_data_blocks(len(content), block_size)
        expected_final_ack = total_blocks  # ACK block# of the final DATA
        acked = 0                       # highest contiguous ACK received
        retries = 0
        next_block = 1

        def send_first() -> None:
            if negotiated:
                oack = tp.build_oack(
                    {tp.BLKSIZE_OPT: str(block_size)})
                self.sock_send(tid, oack, client, ledger)
                ledger.log(f"发送 OACK blksize={block_size}")
            else:
                payload = content[0:block_size]
                self.sock_send(tid, tp.build_data(1, payload),
                               client, ledger, is_data=True)
                ledger.log("发送 DATA 1")

        def send_block(block: int) -> None:
            start = (block - 1) * block_size
            payload = content[start:start + block_size]
            self.sock_send(tid, tp.build_data(block, payload),
                           client, ledger, is_data=True)

        # First reply, possibly detained (still counts only once released).
        if detain_event is not None:
            ledger.log("首回应被暂扣, 等待放行")
            if detain_event.wait(timeout=10) is False:
                ledger.log("暂扣超时 10s, 放弃传输")
                return
        send_first()

        tid.settimeout(RETRANSMIT_TIMEOUT)
        while not self.stop_event.is_set():
            try:
                pkt, addr = tid.recvfrom(65535)
            except socket.timeout:
                if acked >= expected_final_ack:
                    return
                retries += 1
                ledger.retransmits += 1
                if retries > MAX_RETRIES:
                    ledger.log(f"重传 {retries - 1} 次后仍无 ACK, 传输失败")
                    return
                if negotiated and acked == 0:
                    oack = tp.build_oack(
                        {tp.BLKSIZE_OPT: str(block_size)})
                    self.sock_send(tid, oack, client, ledger)
                    ledger.log("超时重发 OACK")
                else:
                    send_block(acked + 1)
                    ledger.log(f"超时重发 DATA {acked + 1}")
                continue
            except OSError:
                return

            if addr != client:
                # Wrong TID: RFC 1350 says answer ERROR; the drill just
                # ignores foreign traffic on the transfer socket.
                continue
            ledger.rx_packets += 1
            ledger.rx_bytes += len(pkt)
            if not tp.is_ack(pkt):
                if tp.is_error(pkt):
                    ledger.log("收到客户端 ERROR, 终止传输")
                    return
                continue

            block = tp.parse_ack(pkt)
            ledger.rx_ack_packets += 1

            # Optional loss of the first ACK 1: the datagram did arrive
            # (it is counted above) but the server pretends it never did.
            if (block == 1 and ledger.dlid in self.drop_ack1
                    and ledger.dropped_ack1 == 0):
                ledger.dropped_ack1 += 1
                self.drop_ack1.discard(ledger.dlid)
                ledger.log("实收到 ACK 1 但按演练配置丢弃(对端需重传)")
                continue

            if block == expected_final_ack:
                acked = block
                ledger.log(f"收到末块 ACK {block}, 交付原文件与实发用量")
                ledger.delivered = True
                ledger.file_hex = content.hex()
                ledger.finished_at = time.time()
                return
            if block > acked:
                acked = block
                retries = 0
                next_block = acked + 1
                send_block(next_block)
                ledger.log(f"收到 ACK {block}, 发送 DATA {next_block}")
            else:
                # Duplicate ACK (e.g. retransmitted): re-send the next DATA
                # without advancing; content on the client is written once.
                send_block(acked + 1)
                ledger.log(f"重复 ACK {block}, 重发 DATA {acked + 1}")


def _fingerprint(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()[:8]


def make_sample(size: int) -> bytes:
    """Deterministic binary sample: all byte values cycle, with a header."""
    head = f"GSB-TFTP-SAMPLE-{size}-".encode("ascii")
    out = bytearray(head)
    i = 0
    while len(out) < size:
        out.append(i & 0xFF)
        i += 1
    return bytes(out[:size])
