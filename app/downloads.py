"""Gateway-side TFTP download manager.

Runs the client side of real TFTP transfers across the NAT engine's public
UDP port pool.  Responsibilities:

* preflight budget: a download starts only if at least one supported block
  size (512 default, 256 per RFC 2348) fits inside both the bidirectional
  UDP packet cap and the DATA payload byte cap; if neither fits, no packet
  is sent at all;
* real transfer: RRQ -> OACK/DATA -> ACK, with timeout retransmission;
  every retransmission and every loss is counted in the usage;
* loss injection: drop the first received DATA 1 or the first sent ACK 1
  (in both cases the datagram really happened and is counted);
* de-duplication: a repeated DATA block is ACKed again but written once;
* empty final block is required when the file size is a block multiple;
* port pool discipline: while all public ports are busy, further downloads
  queue without sending anything; once any download finishes (success or
  failure) its port is released and the queue starts automatically;
* hard guard: the real transfer may never exceed either cap.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Optional

from . import tftp_protocol as tp

RECV_TIMEOUT = 1.0
MAX_RETRIES = 12

# Download lifecycle states.
ST_QUEUED = "queued"
ST_RUNNING = "running"
ST_SUCCESS = "success"
ST_FAILED = "failed"
ST_SKIPPED = "skipped"          # preflight: no block size fits, nothing sent
TERMINAL = (ST_SUCCESS, ST_FAILED, ST_SKIPPED)


@dataclass
class Download:
    id: str
    filename: str
    upstream_host: str
    upstream_port: int
    internal_endpoint_id: str
    cap_packets: int
    cap_data_bytes: int
    prefer_block: int
    loss_mode: str               # none | drop-data1 | drop-ack1
    detain_token: Optional[str]
    created_at: float
    state: str = ST_QUEUED
    queued_reason: str = ""
    public_port: Optional[int] = None
    pinned_tid: Optional[int] = None
    block_size: Optional[int] = None
    negotiated: bool = False
    file_size: Optional[int] = None
    # usage counters: every datagram actually handled, losses included
    tx_packets: int = 0
    rx_packets: int = 0
    tx_bytes: int = 0
    rx_bytes: int = 0
    data_payload_bytes: int = 0   # DATA datagrams, TFTP header included
    retransmits: int = 0
    dropped: list[str] = field(default_factory=list)
    received_blocks: set[int] = field(default_factory=set)
    content: bytearray = field(default_factory=bytearray)
    started_at: Optional[float] = None
    finished_at: Optional[float] = None
    error: Optional[str] = None
    plan: dict = field(default_factory=dict)
    events: list[str] = field(default_factory=list)
    _reply: Optional[threading.Event] = None
    _pending: Optional[bytes] = None
    _acked0: bool = False
    _ack1_sent_count: int = 0
    _data1_seen: int = 0

    def log(self, msg: str) -> None:
        self.events.append(f"{time.strftime('%H:%M:%S')} {msg}")
        if len(self.events) > 300:
            del self.events[: len(self.events) - 300]

    def note_reply(self, data: bytes) -> None:
        self._pending = data
        if self._reply is not None:
            self._reply.set()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "filename": self.filename,
            "upstream": f"{self.upstream_host}:{self.upstream_port}",
            "internal_endpoint_id": self.internal_endpoint_id,
            "state": self.state,
            "queued_reason": self.queued_reason,
            "public_port": self.public_port,
            "pinned_tid": self.pinned_tid,
            "block_size": self.block_size,
            "blksize_negotiated": self.negotiated,
            "file_size": self.file_size,
            "cap_packets": self.cap_packets,
            "cap_data_bytes": self.cap_data_bytes,
            "tx_packets": self.tx_packets,
            "rx_packets": self.rx_packets,
            "total_packets": self.tx_packets + self.rx_packets,
            "tx_bytes": self.tx_bytes,
            "rx_bytes": self.rx_bytes,
            "data_payload_bytes": self.data_payload_bytes,
            "retransmits": self.retransmits,
            "dropped": self.dropped,
            "received_block_count": len(self.received_blocks),
            "started_at": self.started_at,
            "created_at": self.created_at,
            "finished_at": self.finished_at,
            "error": self.error,
            "plan": self.plan,
            "events": self.events,
        }


class DownloadManager:
    def __init__(self, engine) -> None:
        self.engine = engine
        self.lock = threading.RLock()
        self.downloads: dict[str, Download] = {}
        self.queue: list[Download] = []
        self._seq = 0
        self._stopping = False
        # One worker thread per download; a semaphore sized to the current
        # pool capacity makes surplus downloads block (queued, no packets)
        # until a slot is released. FIFO order is preserved by submission.
        self._slots: Optional[threading.Semaphore] = None
        self._slot_capacity = 0
        self._threads: list[threading.Thread] = []

    def _capacity_locked(self) -> int:
        """How many wide-range (pre-pin) download sessions fit at once."""
        pool = self.engine.pool
        cap = self.engine.max_per_port
        return max(1, len(pool) * cap)

    def _refresh_slots(self) -> threading.Semaphore:
        """(Re)build the admission semaphore after round (re)configuration."""
        capacity = self._capacity_locked()
        if self._slots is None or capacity != self._slot_capacity:
            self._slot_capacity = capacity
            self._slots = threading.Semaphore(capacity)
        return self._slots

    def shutdown(self) -> None:
        self._stopping = True

    def reset(self) -> None:
        with self.lock:
            for dl in self.downloads.values():
                if dl.state not in TERMINAL:
                    dl.state = ST_FAILED
                    dl.error = "round reset"
                    dl.finished_at = time.time()
                    if dl._reply is not None:
                        dl._reply.set()
            self.downloads.clear()
            self.queue.clear()
            self._seq = 0
            self._slots = None
            self._slot_capacity = 0
            self._threads.clear()

    def _next_id(self) -> str:
        self._seq += 1
        return f"dl-{self._seq}"

    # ------------------------------------------------------------- admission
    def preflight(self, file_size: int, cap_packets: int,
                  cap_data_bytes: int, prefer_block: int) -> dict:
        """Pick a block size whose no-loss projection fits both caps.

        Returns a plan dict; ``feasible=False`` means the caller must not
        send any packet.
        """
        order = [prefer_block] + [b for b in tp.DRILL_BLOCKS
                                  if b != prefer_block]
        candidates = []
        for blk in order:
            negotiated = blk != tp.DEFAULT_BLOCK
            pkts = tp.total_packets(file_size, blk, negotiated)
            data_bytes = tp.data_budget_bytes(file_size, blk)
            candidates.append({
                "block_size": blk,
                "negotiated": negotiated,
                "projected_packets": pkts,
                "projected_data_payload_bytes": data_bytes,
                "fits": pkts <= cap_packets and data_bytes <= cap_data_bytes,
            })
        fitting = [c for c in candidates if c["fits"]]
        chosen = fitting[0] if fitting else None
        return {
            "file_size": file_size,
            "cap_packets": cap_packets,
            "cap_data_payload_bytes": cap_data_bytes,
            "candidates": candidates,
            "feasible": chosen is not None,
            "chosen": chosen,
        }

    def submit(self, filename: str, upstream_host: str, upstream_port: int,
               internal_endpoint_id: str, cap_packets: int,
               cap_data_bytes: int, block_size: int, loss_mode: str,
               detain_token: Optional[str], file_size: int) -> Download:
        with self.lock:
            dl = Download(
                id=self._next_id(),
                filename=filename,
                upstream_host=upstream_host,
                upstream_port=upstream_port,
                internal_endpoint_id=internal_endpoint_id,
                cap_packets=cap_packets,
                cap_data_bytes=cap_data_bytes,
                prefer_block=block_size,
                loss_mode=loss_mode,
                detain_token=detain_token,
                created_at=time.time())
            dl._reply = threading.Event()
            plan = self.preflight(file_size, cap_packets, cap_data_bytes,
                                  block_size)
            dl.plan = plan
            dl.file_size = file_size
            self.downloads[dl.id] = dl
            if not plan["feasible"]:
                # Neither block size fits: do not send a single packet.
                dl.state = ST_SKIPPED
                dl.error = ("两种块长的无丢包预算都超限, 不发起下载: "
                            + "; ".join(f"blksize={c['block_size']} "
                                        f"pkts={c['projected_packets']}/"
                                        f"{cap_packets} data="
                                        f"{c['projected_data_payload_bytes']}/"
                                        f"{cap_data_bytes}"
                                        for c in plan["candidates"]))
                dl.finished_at = time.time()
                dl.log(dl.error)
                return dl
            chosen = plan["chosen"]
            dl.block_size = chosen["block_size"]
            dl.negotiated = chosen["negotiated"]
            dl.queued_reason = "等待公网端口池空闲"
            self.queue.append(dl)
            dl.log("下载入队, 等待公网端口")
            t = threading.Thread(target=self._worker, args=(dl,),
                                 name=f"tftp-{dl.id}", daemon=True)
            self._threads.append(t)
            t.start()
            return dl

    def get(self, dl_id: str) -> Optional[Download]:
        with self.lock:
            return self.downloads.get(dl_id)

    def list(self) -> list[dict]:
        with self.lock:
            return [d.to_dict() for d in self.downloads.values()]

    def queue_status(self) -> list[dict]:
        with self.lock:
            return [{"id": d.id, "filename": d.filename,
                     "state": d.state, "public_port": d.public_port}
                    for d in self.queue]

    # --------------------------------------------------------- worker thread
    def _worker(self, dl: Download) -> None:
        slots = self._refresh_slots()
        # Block here while the pool is saturated: no packet is sent and the
        # download stays in the queue. When any transfer finishes it releases
        # a slot, and the head waiter is admitted automatically (FIFO).
        while not self._stopping:
            slots.acquire()
            admitted = False
            try:
                if dl.state in TERMINAL:
                    return
                if self.engine.can_allocate_download(dl):
                    admitted = True
                    self._run_download(dl)
                    return
                # Race: another admitted session took the last compliant
                # port. Release the slot and retry shortly without sending.
                dl.queued_reason = "等待范围兼容的公网端口(重试中)"
            finally:
                slots.release()
            if admitted or self._stopping:
                return
            time.sleep(0.1)

    def _run_download(self, dl: Download) -> None:
        engine = self.engine
        # 1) acquire a public port via a real NAT session. The admission
        #    above guarantees this succeeds without moving any session.
        try:
            with engine.lock:
                sess = engine.create_download_session(dl)
                dl.public_port = sess.public_port
        except Exception as exc:  # pragma: no cover - defensive
            dl.state = ST_FAILED
            dl.error = f"端口分配失败: {exc}"
            dl.finished_at = time.time()
            with self.lock:
                if dl in self.queue:
                    self.queue.remove(dl)
            return

        with self.lock:
            if dl in self.queue:
                self.queue.remove(dl)
        dl.state = ST_RUNNING
        dl.started_at = time.time()
        dl.log(f"取得公网端口 {dl.public_port}, 开始真实 TFTP 传输")
        try:
            self._transfer(dl)
        except Exception as exc:
            dl.state = ST_FAILED
            dl.error = str(exc)
            dl.finished_at = time.time()
            dl.log(f"下载失败: {exc}")
        finally:
            # Always release the NAT session/public port and mark the TID
            # stale, on both success and failure, so queued downloads start.
            engine.finish_download(dl)

    # ------------------------------------------------------------- transfer
    def _guard(self, dl: Download) -> None:
        if dl.tx_packets + dl.rx_packets > dl.cap_packets:
            raise RuntimeError(
                f"实发双向 UDP 包数 {dl.tx_packets + dl.rx_packets} "
                f"超过限额 {dl.cap_packets}")
        if dl.data_payload_bytes > dl.cap_data_bytes:
            raise RuntimeError(
                f"实发 DATA 负载字节 {dl.data_payload_bytes} "
                f"超过限额 {dl.cap_data_bytes}")

    def _send(self, dl: Download, payload: bytes) -> None:
        # Hard guard before any datagram leaves the gateway.
        self._guard(dl)
        engine = self.engine
        engine.send_download(dl, payload)
        dl.tx_packets += 1
        dl.tx_bytes += len(payload)

    def _wait_reply(self, dl: Download) -> Optional[bytes]:
        assert dl._reply is not None
        dl._reply.clear()
        dl._pending = None
        if dl._reply.wait(timeout=RECV_TIMEOUT):
            return dl._pending
        return None

    def _transfer(self, dl: Download) -> None:
        engine = self.engine
        block_size = dl.block_size
        file_size = dl.file_size
        total_blocks = tp.total_data_blocks(file_size, block_size)
        final_block = total_blocks

        # RRQ (with RFC 2348 blksize option when 256 was chosen).
        options: dict[bytes, str] = {tp.DLID_OPT: dl.id}
        if dl.negotiated:
            options[tp.BLKSIZE_OPT] = str(block_size)
        if dl.detain_token:
            options[tp.DETAIN_OPT] = dl.detain_token
        if dl.loss_mode == "drop-ack1":
            # Tell the upstream to drop the first ACK 1 it receives.
            options[b"gsb-drop-ack1"] = "1"
        rrq = tp.build_rrq(dl.filename, options=options)
        self._send(dl, rrq)
        dl.log(f"发送 RRQ -> {dl.upstream_host}:{dl.upstream_port} "
               f"(公网端口 {dl.public_port})")

        next_expected = 0 if dl.negotiated else 1   # OACK(0) or DATA 1
        last_ack = 0                                 # highest ACK block sent
        retries = 0
        while not self._stopping:
            pkt = self._wait_reply(dl)
            if pkt is None:
                retries += 1
                dl.retransmits += 1
                if retries > MAX_RETRIES:
                    raise RuntimeError(
                        f"等待块 {next_expected} 超时, 重传 {retries - 1} 次后失败")
                if next_expected == 0:
                    # OACK never came: re-send the RRQ itself.
                    self._send(dl, rrq)
                    dl.log("OACK 超时, 重发 RRQ")
                else:
                    # DATA never came: re-send the RRQ while waiting for the
                    # first block, otherwise re-assert the last ACK so the
                    # server retransmits the missing DATA.
                    if last_ack == 0:
                        self._send(dl, rrq)
                        dl.log(f"等待 DATA {next_expected} 超时, 重发 RRQ")
                    else:
                        self._send(dl, tp.build_ack(last_ack))
                        dl.log(f"等待 DATA {next_expected} 超时, "
                               f"重发 ACK {last_ack}")
                continue
            retries = 0

            # Every received datagram counts (a dropped one still arrived).
            dl.rx_packets += 1
            dl.rx_bytes += len(pkt)

            if tp.is_error(pkt):
                raise RuntimeError(
                    f"上游 ERROR: "
                    f"{pkt[4:].rstrip(chr(0).encode()).decode(errors='replace')}")

            if next_expected == 0 and tp.is_oack(pkt):
                opts = tp.parse_oack(pkt)
                dl.log(f"收到 OACK: {opts}")
                self._send(dl, tp.build_ack(0))
                dl._acked0 = True
                last_ack = 0
                next_expected = 1
                continue

            if not tp.is_data(pkt):
                dl.log(f"收到非预期包类型, 忽略: {pkt[:2].hex()}")
                continue

            block, body = tp.parse_data(pkt)
            dl.data_payload_bytes += len(pkt)  # header included
            self._guard(dl)

            # Loss injection: the first DATA 1 really arrived (counted above)
            # but is discarded, so the server must retransmit it.
            if block == 1 and dl.loss_mode == "drop-data1" \
                    and dl._data1_seen == 0:
                dl._data1_seen += 1
                dl.dropped.append("DATA 1 (收到后丢弃, 等待上游重传)")
                dl.log("实收到 DATA 1 但按演练配置丢弃")
                continue
            if block == 1:
                dl._data1_seen += 1

            if block in dl.received_blocks:
                # Duplicate DATA (retransmission after a lost ACK): ACK it
                # again, but never write the body a second time.
                dl.log(f"重复 DATA {block}, 照回 ACK, 正文不重复写")
                self._send(dl, tp.build_ack(block))
                if block == 1:
                    dl._ack1_sent_count += 1
                continue
            if block != next_expected:
                raise RuntimeError(
                    f"收到意外块号 {block}, 期望 {next_expected}")

            # First sight of this block: write the body exactly once.
            dl.content.extend(body)
            dl.received_blocks.add(block)
            dl.log(f"接收 DATA {block} (负载 {len(body)} 字节, "
                   f"含 TFTP 头 {len(pkt)} 字节), 写入一次")
            # The block is now in hand; even if this ACK is lost, the next
            # new datagram we want is the following block.
            next_expected = block + 1

            ack = tp.build_ack(block)
            if block == 1 and dl.loss_mode == "drop-ack1" \
                    and dl._ack1_sent_count == 0:
                # This ACK is really transmitted (and counted) then lost.
                self._send(dl, ack)
                dl._ack1_sent_count += 1
                dl.dropped.append("ACK 1 (发出后丢弃, 收到重发 DATA 1 再补)")
                dl.log("ACK 1 已实发并计数, 按演练配置丢弃")
                # The server re-sends DATA 1; the duplicate branch answers
                # with a fresh ACK and the transfer then continues normally.
                continue
            self._send(dl, ack)
            if block == 1:
                dl._ack1_sent_count += 1
            last_ack = block

            if block == final_block:
                # Final block: must be short; empty when file size is an
                # exact multiple of the block size.
                if len(body) >= block_size:
                    raise RuntimeError("末块不是短块, 协议错误")
                if tp.needs_empty_final(file_size, block_size) \
                        and len(body) != 0:
                    raise RuntimeError("缺少空末块")
                dl.state = ST_SUCCESS
                dl.finished_at = time.time()
                dl.pinned_tid = engine.session_pinned_port(dl)
                dl.log(f"收到末块 DATA {block} (空末块={len(body) == 0}), "
                       f"下载成功")
                self._guard(dl)
                return
