#!/usr/bin/env python3
"""End-to-end drill for the real TFTP download subsystem.

Covers the scenario requirements:

  E. 样例与预算: 1500/1536 字节样例、无丢包预算速算、两种块长都超限则
     skipped 且不发任何 UDP 包、优先块长放不下时的可行性选择;
  F. 真实下载: 默认 512 块与 RFC 2348 协商 256 块、空末块、文件逐字节
     一致、网关与上游两侧实发用量(包数/ DATA 负载字节, 含 TFTP 头);
  G. 丢包: 实发后丢首个 DATA 1 / ACK 1, 重传与丢包照计, 重复 DATA 只
     写一次, 限额硬保护(实发绝不超限, 超限即失败);
  H. 端口池: 容量满时第三个下载排队且零发包, 任一下载结束释放端口后
     排队者自动开始并复用端口, 结束后端口解绑;
  I. 端口复用防串包: 旧下载 TID 上暂扣/残留的回包在端口复用后被陈旧
     TID 守卫拦截, 不进入新下载, 新下载文件仍逐字节正确;
  J. 上游交付: 仅收到末块 ACK 才交付原文件与用量, 失败下载取不到文件。

Run: python3 -I tests/drill_tftp.py   (server must be listening on BASE)
"""
from __future__ import annotations

import json
import socket
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000"
PASS = FAIL = 0


def call(method: str, path: str, body: dict | None = None,
         expect_error: int | None = None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        BASE + path, data=data, method=method,
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            payload = json.loads(resp.read())
            if expect_error is not None:
                boom(f"{method} {path} expected {expect_error}, got success")
            return payload
    except urllib.error.HTTPError as exc:
        if expect_error is None or exc.code != expect_error:
            boom(f"{method} {path} unexpected HTTP {exc.code}: "
                 f"{exc.read()!r}")
        return {"_status": exc.code, "_detail": exc.read().decode()}


def check(cond: bool, msg: str) -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {msg}")
    else:
        FAIL += 1
        print(f"  [FAIL] {msg}")


def boom(msg: str) -> None:
    raise AssertionError(msg)


def wait_state(dl_id: str, timeout: float = 20.0) -> dict:
    deadline = time.time() + timeout
    d = {}
    while time.time() < deadline:
        d = call("GET", f"/tftp/downloads/{dl_id}")
        if d["state"] in ("success", "failed", "skipped"):
            return d
        time.sleep(0.05)
    return d


def unique_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main() -> int:
    echo = [unique_port() for _ in range(3)]
    tftp_p = unique_port()
    ep_ports = [unique_port() for _ in range(6)]
    pool = [unique_port() for _ in range(2)]

    print("== 环境准备 ==")
    call("POST", "/upstream/start",
         {"host": "127.0.0.1", "echo_ports": echo, "tftp_port": tftp_p,
          "default_detain_ms": 30})
    eps = [call("POST", "/endpoints", {"host": "127.0.0.1", "port": p})
           for p in ep_ports]
    call("POST", "/round/setup",
         {"pool_ports": pool, "max_sessions_per_port": 1,
          "bind_host": "127.0.0.1"})

    samples = {s["filename"]: s for s in call("GET", "/tftp/samples")["samples"]}
    b1500 = samples["sample-1500.bin"]
    b1536 = samples["sample-1536.bin"]
    bud1500_512 = next(b for b in b1500["budgets"] if b["block_size"] == 512)
    bud1500_256 = next(b for b in b1500["budgets"] if b["block_size"] == 256)
    bud1536_512 = next(b for b in b1536["budgets"] if b["block_size"] == 512)
    bud1536_256 = next(b for b in b1536["budgets"] if b["block_size"] == 256)

    # ---------------------------------------------------------- E. budgets
    print("\n== E. 样例与预算预检 ==")
    check(b1500["size"] == 1500 and b1536["size"] == 1536,
          "/docs 提供 1500 与 1536 字节二进制样例")
    check(bud1500_512["no_loss_packets"] == 7
          and bud1500_512["no_loss_data_payload_bytes"] == 1512,
          "1500/512 无丢包预算: 7 包, DATA 负载 1512 字节(含 4 字节 TFTP 头)")
    check(bud1536_512["empty_final_block"] is True
          and bud1536_512["data_blocks"] == 4,
          "1536/512 文件长为块长整数倍 -> 须收空末块(共 4 个 DATA)")
    check(bud1536_256["negotiated"] is True
          and bud1536_256["no_loss_packets"] == 17,
          "1536/256 经 RFC 2348 协商: OACK+ACK0 计入, 共 17 包")

    # Both block sizes infeasible -> skipped, zero packets.
    skip = call("POST", "/tftp/downloads", {
        "filename": "sample-1536.bin",
        "internal_endpoint_id": eps[0]["id"],
        "cap_packets": 5, "cap_data_payload_bytes": 100,
        "block_size": 512, "loss_mode": "none"})
    check(skip["state"] == "skipped",
          "两种块长都超限 -> state=skipped, 不发起下载")
    check(skip["tx_packets"] == 0 and skip["rx_packets"] == 0,
          "skipped 下载实发 UDP 包数为 0")
    check(all(not c["fits"] for c in skip["plan"]["candidates"]),
          "预检计划列出两种块长均不满足限额")
    call("GET", f"/tftp/downloads/{skip['id']}/file", expect_error=409)

    # ------------------------------------------------------- F. real transfer
    print("\n== F. 真实 TFTP 下载(512 默认 / 256 协商 / 空末块) ==")
    d512 = call("POST", "/tftp/downloads", {
        "filename": "sample-1500.bin",
        "internal_endpoint_id": eps[1]["id"],
        "cap_packets": bud1500_512["no_loss_packets"],
        "cap_data_payload_bytes": bud1500_512["no_loss_data_payload_bytes"],
        "block_size": 512, "loss_mode": "none"})
    r512 = wait_state(d512["id"])
    check(r512["state"] == "success", "1500/512 无丢包下载成功")
    check(r512["total_packets"] == bud1500_512["no_loss_packets"]
          and r512["data_payload_bytes"]
          == bud1500_512["no_loss_data_payload_bytes"],
          "实发用量与无丢包预算一致(包数与 DATA 负载字节)")
    check(r512["pinned_tid"] is not None
          and r512["pinned_tid"] != tftp_p,
          "ACK 发往首个有效应答的源端口(TID), 非熟知端口")
    f512 = call("GET", f"/tftp/downloads/{d512['id']}/file")
    check(f512["bytes_match"] and f512["size"] == 1500,
          "网关重组文件与上游原文件逐字节一致(1500)")
    check(f512["upstream_usage"]["total_packets"]
          == f512["gateway_usage"]["total_packets"],
          "上游与网关双向包数对账一致")

    d256 = call("POST", "/tftp/downloads", {
        "filename": "sample-1536.bin",
        "internal_endpoint_id": eps[2]["id"],
        "cap_packets": bud1536_256["no_loss_packets"],
        "cap_data_payload_bytes": bud1536_256["no_loss_data_payload_bytes"],
        "block_size": 256, "loss_mode": "none"})
    r256 = wait_state(d256["id"])
    check(r256["state"] == "success" and r256["blksize_negotiated"] is True
          and r256["block_size"] == 256,
          "256 块经 RFC 2348 OACK 协商成功")
    check(r256["received_block_count"] == 7,
          "1536/256 收到 6 个满块 + 1 个空末块 = 7 块")
    f256 = call("GET", f"/tftp/downloads/{d256['id']}/file")
    check(f256["bytes_match"] and f256["size"] == 1536,
          "协商块长下文件逐字节一致(1536, 含空末块)")

    # ------------------------------------------------------------- G. losses
    print("\n== G. 丢首包与重传(照计, 不重复写, 硬保护) ==")
    # drop DATA 1: server retransmits DATA 1 -> +1 DATA +1 dup ACK counted.
    dd1 = call("POST", "/tftp/downloads", {
        "filename": "sample-1500.bin",
        "internal_endpoint_id": eps[3]["id"],
        "cap_packets": 20, "cap_data_payload_bytes": 4000,
        "block_size": 512, "loss_mode": "drop-data1"})
    rd1 = wait_state(dd1["id"])
    check(rd1["state"] == "success", "丢首个 DATA 1 后经重传成功")
    # The dropped DATA 1 still arrived and is counted; the server re-sends
    # it once, so the wire sees one extra DATA datagram (+516 payload bytes
    # including its header). The duplicate ACK is the same ACK 1 resent.
    check(rd1["total_packets"] == bud1500_512["no_loss_packets"] + 1
          and rd1["data_payload_bytes"]
          == bud1500_512["no_loss_data_payload_bytes"] + 516,
          "重发与丢包照计: 双向包数 +1, DATA 负载 +516(含头)")
    check(rd1["received_block_count"] == 3,
          "重复 DATA 1 正文只写一次(仍为 3 块)")
    check(any("DATA 1" in x for x in rd1["dropped"]),
          "状态记录首个 DATA 1 的丢弃事件")
    fd1 = call("GET", f"/tftp/downloads/{dd1['id']}/file")
    check(fd1["bytes_match"]
          and fd1["upstream_usage"]["retransmits"] >= 1,
          "丢 DATA 1 文件仍逐字节一致, 上游台账记录重传")
    check(fd1["upstream_usage"]["total_packets"]
          == fd1["gateway_usage"]["total_packets"]
          and fd1["upstream_usage"]["data_payload_bytes"]
          == fd1["gateway_usage"]["data_payload_bytes"],
          "丢 DATA 1 场景上游与网关用量对账一致")

    # drop ACK 1: gateway really sends ACK 1 (counted), it is lost, the
    # duplicate DATA 1 is re-ACKed and the body is written once.
    da1 = call("POST", "/tftp/downloads", {
        "filename": "sample-1500.bin",
        "internal_endpoint_id": eps[4]["id"],
        "cap_packets": 20, "cap_data_payload_bytes": 4000,
        "block_size": 512, "loss_mode": "drop-ack1"})
    ra1 = wait_state(da1["id"])
    check(ra1["state"] == "success", "丢首个 ACK 1 后经重传成功")
    check(ra1["total_packets"] == bud1500_512["no_loss_packets"] + 2,
          "ACK 1 实发后丢弃照计: 双向包数 +2")
    check(ra1["received_block_count"] == 3,
          "重复 DATA 1 照回 ACK 但正文只写一次")
    fa1 = call("GET", f"/tftp/downloads/{da1['id']}/file")
    check(fa1["bytes_match"]
          and fa1["upstream_usage"]["dropped_ack1"] == 1,
          "丢 ACK 1 文件正确, 上游确认实收到并丢弃了 ACK 1")

    # Hard guard: exact no-loss caps with a forced loss -> the gateway must
    # fail the download and never transmit beyond the packet cap. A DATA
    # datagram pushed by the upstream still arrives and is counted honestly,
    # but the gateway stops ACKing as soon as a cap is breached.
    dg = call("POST", "/tftp/downloads", {
        "filename": "sample-1500.bin",
        "internal_endpoint_id": eps[5]["id"],
        "cap_packets": bud1500_512["no_loss_packets"],
        "cap_data_payload_bytes": bud1500_512["no_loss_data_payload_bytes"],
        "block_size": 512, "loss_mode": "drop-data1"})
    rg = wait_state(dg["id"])
    check(rg["state"] == "failed", "限额不容纳重传时下载失败")
    check(rg["tx_packets"] <= rg["cap_packets"],
          "实发绝不超限: 网关主动发出的包数不超过包数限额")
    check(rg["tx_packets"] + rg["rx_packets"] <= rg["cap_packets"] + 1,
          "失败即刻停发, 仅有在途 DATA 到达, 不继续回应")
    call("GET", f"/tftp/downloads/{dg['id']}/file", expect_error=409)

    # ------------------------------------------------- H. queue and reuse
    print("\n== H. 端口池排队 / 自动接续 / 端口复用 ==")
    # Reuse the initial 2-port pool (cap 1): no round reset here, so the
    # download records and upstream ledger from E-G stay queryable for J.
    ta, tb = "qa", "qb"
    q1 = call("POST", "/tftp/downloads", {
        "filename": "sample-1500.bin",
        "internal_endpoint_id": eps[0]["id"],
        "cap_packets": 40, "cap_data_payload_bytes": 6000,
        "block_size": 512, "detain_token": ta})
    q2 = call("POST", "/tftp/downloads", {
        "filename": "sample-1500.bin",
        "internal_endpoint_id": eps[1]["id"],
        "cap_packets": 40, "cap_data_payload_bytes": 6000,
        "block_size": 512, "detain_token": tb})
    time.sleep(0.5)
    q3 = call("POST", "/tftp/downloads", {
        "filename": "sample-1500.bin",
        "internal_endpoint_id": eps[2]["id"],
        "cap_packets": 40, "cap_data_payload_bytes": 6000,
        "block_size": 512})
    time.sleep(0.4)
    s1 = call("GET", f"/tftp/downloads/{q1['id']}")
    s2 = call("GET", f"/tftp/downloads/{q2['id']}")
    s3 = call("GET", f"/tftp/downloads/{q3['id']}")
    check(s1["state"] == "running" and s2["state"] == "running"
          and s3["state"] == "queued",
          "两个下载占满端口池时第三个排队, 不发包")
    check(s3["tx_packets"] == 0 and s3["rx_packets"] == 0,
          "排队下载实发包数为 0")
    check([q["id"] for q in call("GET", "/tftp/downloads/queue")]
          == [q3["id"]], "队列按 FIFO 记录排队下载")
    call("POST", "/upstream/tftp/detain/qa/release")
    call("POST", "/upstream/tftp/detain/qb/release")
    rq1 = wait_state(q1["id"])
    rq2 = wait_state(q2["id"])
    rq3 = wait_state(q3["id"])
    check(rq1["state"] == "success" and rq2["state"] == "success"
          and rq3["state"] == "success",
          "端口释放后排队者自动开始, 三笔均成功")
    used = {rq1["public_port"], rq2["public_port"], rq3["public_port"]}
    check(len(used) == 2 and used <= set(pool),
          "3 笔下载复用 2 个公网端口, 未超出端口池")
    fq = [call("GET", f"/tftp/downloads/{d['id']}/file")
          for d in (q1, q2, q3)]
    check(all(x["bytes_match"] for x in fq),
          "排队/复用场景下三笔文件全部逐字节正确")
    time.sleep(0.3)
    check(all(p["sessions"] == 0 and not p["bound"]
              for p in call("GET", "/ports")),
          "全部结束后公网端口释放并解绑(空闲不绑定)")

    # ----------------------------------- J. upstream delivery ledger (before
    # the section-I round reset, which clears gateway-side download records)
    print("\n== J. 上游末块 ACK 交付纪律 ==")
    ledger = {t["dlid"]: t for t in
              call("GET", "/upstream/tftp/ledger")["transfers"]}
    check(ledger[d512["id"]]["delivered"] is True
          and ledger[d256["id"]]["delivered"] is True,
          "成功下载: 上游收到末块 ACK 后才标记交付")
    check(ledger[dg["id"]]["delivered"] is False,
          "失败下载上游不交付文件(末块 ACK 未收到)")
    check(ledger[d512["id"]]["data_payload_bytes"]
          == r512["data_payload_bytes"]
          and ledger[d512["id"]]["total_packets"]
          == r512["total_packets"],
          "上游实发用量(包数/DATA 负载)与网关对账一致")

    # ------------------------------------------- I. stale TID cross-talk guard
    print("\n== I. 端口复用防串包(陈旧 TID 守卫) ==")
    call("POST", "/round/setup",
         {"pool_ports": pool[:1], "max_sessions_per_port": 1,
          "bind_host": "127.0.0.1"})
    t1, t2 = "ia", "ib"
    i1 = call("POST", "/tftp/downloads", {
        "filename": "sample-1500.bin",
        "internal_endpoint_id": eps[3]["id"],
        "cap_packets": 40, "cap_data_payload_bytes": 6000,
        "block_size": 512, "detain_token": t1})
    call("POST", "/upstream/tftp/detain/ia/release")
    ri1 = wait_state(i1["id"])
    check(ri1["state"] == "success", "旧下载先成功完成")
    old_tid, pub = ri1["pinned_tid"], ri1["public_port"]

    i2 = call("POST", "/tftp/downloads", {
        "filename": "sample-1536.bin",
        "internal_endpoint_id": eps[4]["id"],
        "cap_packets": 40, "cap_data_payload_bytes": 6000,
        "block_size": 512, "detain_token": t2})
    for _ in range(40):
        si2 = call("GET", f"/tftp/downloads/{i2['id']}")
        if si2["state"] == "running":
            break
        time.sleep(0.1)
    check(si2["public_port"] == pub, "新下载复用旧下载的公网端口")
    time.sleep(0.3)

    fake = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    bound = False
    try:
        fake.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        fake.bind(("127.0.0.1", old_tid))
        bound = True
    except OSError:
        pass
    if bound:
        fake.sendto(b"\x00\x03\x00\x01stale-data",
                    ("127.0.0.1", pub))
    fake.close()
    time.sleep(0.4)
    si2 = call("GET", f"/tftp/downloads/{i2['id']}")
    check(si2["received_block_count"] == 0,
          "旧 TID 残留回包不写入新下载(不串包)")
    if bound:
        blocked = [x for x in call("GET", "/dispatch")
                   if x.get("blocked_reason")
                   == "stale-tid-from-finished-download"]
        check(bool(blocked)
              and blocked[-1]["src"].endswith(str(old_tid)),
              "分发日志记录陈旧 TID 拦截")
    call("POST", "/upstream/tftp/detain/ib/release")
    ri2 = wait_state(i2["id"])
    check(ri2["state"] == "success" and ri2["received_block_count"] == 4,
          "拦截陈旧包后新下载仍正常完成(含空末块)")
    fi2 = call("GET", f"/tftp/downloads/{i2['id']}/file")
    check(fi2["bytes_match"] and fi2["size"] == 1536,
          "新下载文件逐字节正确, 未被旧回包污染")

    print(f"\n==== 结果: {PASS} passed, {FAIL} failed ====")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
