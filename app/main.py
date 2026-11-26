"""FastAPI entry point for the local NAT drill."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException

from .downloads import DownloadManager
from .engine import NoCompliantPort, NatEngine
from .schemas import (DownloadReq, EndpointReq, SessionReq, SetupReq,
                      TransmitReq, UpstreamStartReq)
from .upstream import UpstreamSim

engine = NatEngine()
upstream = UpstreamSim()
downloads = DownloadManager(engine)
engine.download_manager = downloads


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield
    downloads.shutdown()
    upstream.stop()
    engine.shutdown()


app = FastAPI(
    title="园区网关 UDP / TFTP 本地 NAT 演练",
    description=(
        "真实 UDP 收发的本地 NAT 演练。公网端口池 + 每端口会话上限; "
        "普通会话只认原上游端点, TFTP 首包后只认实收源端口; "
        "同端口会话回包范围不重叠; 不移动旧会话; 空闲公网端口不绑定。"
        "另含真实 RFC 1350 / RFC 2348 TFTP 下载: 双向包数与 DATA 负载"
        "双限额、丢首包重传、端口池排队与端口复用防串包、末块 ACK 交付。"
        "交互式文档见 /docs。"
    ),
    version="2.0.0",
    lifespan=lifespan,
)


# --------------------------------------------------------------------- round
@app.post("/round/setup", tags=["1. 演练设置"])
def setup_round(req: SetupReq):
    """设置公网端口池与每端口会话上限(会重置本轮会话与绑定)。"""
    engine.configure(req.pool_ports, req.max_sessions_per_port, req.bind_host)
    return {"ok": True,
            "pool_ports": req.pool_ports,
            "max_sessions_per_port": req.max_sessions_per_port,
            "bind_host": req.bind_host}


@app.post("/round/reset", tags=["1. 演练设置"])
def reset_round():
    """重置一轮: 清会话、释放全部公网 UDP 绑定、清分发记录。"""
    engine.reset_round()
    return {"ok": True}


@app.get("/round/status", tags=["1. 演练设置"])
def round_status():
    return {
        "pool_ports": engine.pool,
        "max_sessions_per_port": engine.max_per_port,
        "bind_host": engine.bind_host,
        "ports": engine.port_status(),
    }


# ------------------------------------------------------------------ upstream
@app.post("/upstream/start", tags=["2. 样例上游"])
def start_upstream(req: UpstreamStartReq):
    """在同一上游 IP 启动三个回显端口和一个 TFTP 样例。"""
    try:
        upstream.start(req.host, req.echo_ports, req.tftp_port,
                       req.default_detain_ms)
    except OSError as exc:
        raise HTTPException(500, f"upstream bind failed: {exc}")
    return upstream.status()


@app.post("/upstream/stop", tags=["2. 样例上游"])
def stop_upstream():
    upstream.stop()
    return {"ok": True}


@app.get("/upstream/status", tags=["2. 样例上游"])
def upstream_status():
    """可查 TFTP 实际换用的回包源端口(TID)。"""
    return upstream.status()


# ----------------------------------------------------------------- endpoints
@app.post("/endpoints", tags=["3. 模拟内网端点"])
def add_endpoint(req: EndpointReq):
    """创建模拟内网端点(真实 UDP 套接字, 接收分发后的正文)。"""
    try:
        ep = engine.add_endpoint(req.host, req.port)
    except OSError as exc:
        raise HTTPException(500, f"endpoint bind failed: {exc}")
    return {"id": ep.id, "host": ep.host, "port": ep.port}


@app.get("/endpoints", tags=["3. 模拟内网端点"])
def list_endpoints():
    with engine.lock:
        return [
            {"id": ep.id, "host": ep.host, "port": ep.port,
             "bound": True,
             "messages": list(ep.messages),
             "events": ep.events}
            for ep in engine.endpoints.values()
        ]


@app.get("/endpoints/{endpoint_id}/messages", tags=["3. 模拟内网端点"])
def endpoint_messages(endpoint_id: str):
    with engine.lock:
        ep = engine.endpoints.get(endpoint_id)
        if ep is None:
            raise HTTPException(404, "unknown endpoint id")
        return {"id": ep.id, "messages": list(ep.messages)}


@app.delete("/endpoints/{endpoint_id}", tags=["3. 模拟内网端点"])
def delete_endpoint(endpoint_id: str):
    try:
        engine.remove_endpoint(endpoint_id)
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    return {"ok": True}


# ------------------------------------------------------------------ sessions
@app.post("/sessions", tags=["4. 会话"], status_code=201)
def create_session(req: SessionReq):
    """受理新会话。无需移动旧会话且存在合规端口才受理, 否则 409, 原分配不变。"""
    before = engine.port_status()
    try:
        sess = engine.create_session(
            req.kind, req.internal_endpoint_id,
            req.upstream_host, req.upstream_port)
    except NoCompliantPort as exc:
        after = engine.port_status()
        assert before == after  # 拒绝时原分配照旧
        raise HTTPException(409, str(exc))
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    return sess.to_dict()


@app.get("/sessions", tags=["4. 会话"])
def list_sessions():
    return engine.list_sessions()


@app.get("/sessions/{session_id}", tags=["4. 会话"])
def get_session(session_id: str):
    try:
        return engine.get_session(session_id).to_dict()
    except ValueError as exc:
        raise HTTPException(404, str(exc))


@app.delete("/sessions/{session_id}", tags=["4. 会话"])
def delete_session(session_id: str):
    try:
        engine.delete_session(session_id)
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    return {"ok": True}


# ----------------------------------------------------------------- transmit
@app.post("/sessions/{session_id}/transmit", tags=["5. 正文试传"])
def transmit(session_id: str, req: TransmitReq):
    """真实 UDP 发送。可查实际发包端口; 回包由引擎按三元组分发。"""
    if req.body_hex is not None:
        payload = bytes.fromhex(req.body_hex)
    else:
        payload = req.body.encode("utf-8")
    try:
        return engine.transmit(session_id, payload)
    except ValueError as exc:
        raise HTTPException(404, str(exc))


# ------------------------------------------------------------------ queries
@app.get("/ports", tags=["6. 查询"])
def port_occupancy():
    """各公网端口占用情况与是否已实际绑定(空闲端口不绑定)。"""
    return engine.port_status()


@app.get("/dispatch", tags=["6. 查询"])
def dispatch_results():
    """分发结果: 来源地址、源端口、本地收包端口、匹配会话、是否交付。"""
    return engine.dispatch_results()


# ============================================================ TFTP downloads
@app.get("/tftp/samples", tags=["7. TFTP 下载"])
def tftp_samples():
    """列出 /docs 可选的二进制样例(1500 / 1536 字节)及无丢包预算速算。"""
    from . import tftp_protocol as tp
    out = []
    for name, blob in sorted(upstream.samples.items()):
        per_block = []
        for blk in tp.DRILL_BLOCKS:
            negotiated = blk != tp.DEFAULT_BLOCK
            per_block.append({
                "block_size": blk,
                "negotiated": negotiated,
                "no_loss_packets": tp.total_packets(
                    len(blob), blk, negotiated),
                "no_loss_data_payload_bytes": tp.data_budget_bytes(
                    len(blob), blk),
                "data_blocks": tp.total_data_blocks(len(blob), blk),
                "empty_final_block": tp.needs_empty_final(len(blob), blk),
            })
        out.append({"filename": name, "size": len(blob),
                    "sha256_8": __import__("hashlib").sha256(blob)
                   .hexdigest()[:8],
                    "budgets": per_block})
    return {"samples": out}


@app.post("/tftp/downloads", tags=["7. TFTP 下载"], status_code=202)
def create_download(req: DownloadReq):
    """发起一笔真实 TFTP 下载。

    * 先做无丢包预算预检: 两种块长都超过任一项限额则返回 200 且
      ``state=skipped``, 不会发出任何 UDP 包;
    * 端口池满时进入 ``queued``, 不发包, 等其他下载结束自动开始;
    * 其余情况返回 running/queued 状态, 凭 ``id`` 用 GET 查询进展。
    """
    if req.internal_endpoint_id not in engine.endpoints:
        raise HTTPException(404,
                            f"unknown internal endpoint id: "
                            f"{req.internal_endpoint_id}")
    blob = upstream.samples.get(req.filename)
    if blob is None:  # pragma: no cover - schema already restricts
        raise HTTPException(404, f"unknown sample: {req.filename}")
    if req.detain_token:
        upstream.tftp_server.add_detain_token(req.detain_token)
    if req.loss_mode == "drop-ack1":
        # The dlid is unknown until submit; arm via a placeholder and bind
        # it after creation below (submit returns with an id).
        pass
    dl = downloads.submit(
        filename=req.filename,
        upstream_host=upstream.host,
        upstream_port=upstream.tftp_port,
        internal_endpoint_id=req.internal_endpoint_id,
        cap_packets=req.cap_packets,
        cap_data_bytes=req.cap_data_payload_bytes,
        block_size=req.block_size,
        loss_mode=req.loss_mode,
        detain_token=req.detain_token,
        file_size=len(blob))
    if req.loss_mode == "drop-ack1":
        upstream.tftp_server.request_drop_ack1(dl.id)
    return dl.to_dict()


@app.get("/tftp/downloads", tags=["7. TFTP 下载"])
def list_downloads():
    """全部下载(含排队中)。"""
    return downloads.list()


@app.get("/tftp/downloads/queue", tags=["7. TFTP 下载"])
def download_queue():
    """当前排队队列。"""
    return downloads.queue_status()


@app.get("/tftp/downloads/{download_id}", tags=["7. TFTP 下载"])
def get_download(download_id: str):
    """凭编号查下载状态与网关侧实发用量。"""
    dl = downloads.get(download_id)
    if dl is None:
        raise HTTPException(404, f"unknown download id: {download_id}")
    return dl.to_dict()


@app.get("/tftp/downloads/{download_id}/file", tags=["7. TFTP 下载"])
def get_download_file(download_id: str):
    """取上游交付的原文件与实发用量。

    上游只有收到末块 ACK 才交付; 下载失败/未完成返回 409 且不给文件。
    """
    dl = downloads.get(download_id)
    if dl is None:
        raise HTTPException(404, f"unknown download id: {download_id}")
    delivery = upstream.tftp_server.get_delivery(download_id)
    if delivery is None:
        raise HTTPException(
            409,
            f"上游尚未交付(下载状态={dl.state}): 末块 ACK 未收到, "
            "失败或未完成的下载不给文件")
    # Cross-check: gateway-reassembled bytes must equal the delivered file.
    gateway_hex = bytes(dl.content).hex()
    return {
        "download_id": download_id,
        "filename": delivery["filename"],
        "file_hex": delivery["file_hex"],
        "size": len(bytes.fromhex(delivery["file_hex"])),
        "gateway_reassembled_hex": gateway_hex,
        "bytes_match": gateway_hex == delivery["file_hex"],
        "upstream_usage": {
            "total_packets": delivery["total_packets"],
            "tx_packets": delivery["tx_packets"],
            "rx_packets": delivery["rx_packets"],
            "data_payload_bytes": delivery["data_payload_bytes"],
            "retransmits": delivery["retransmits"],
            "dropped_ack1": delivery["dropped_ack1"],
        },
        "gateway_usage": {
            "total_packets": dl.tx_packets + dl.rx_packets,
            "tx_packets": dl.tx_packets,
            "rx_packets": dl.rx_packets,
            "data_payload_bytes": dl.data_payload_bytes,
            "retransmits": dl.retransmits,
            "dropped": dl.dropped,
        },
    }


@app.post("/upstream/tftp/detain/{token}/release", tags=["7. TFTP 下载"])
def release_detained(token: str):
    """放行被暂扣的 TFTP 首回应。"""
    ok = upstream.tftp_server.release_detain(token)
    if not ok:
        raise HTTPException(404, f"unknown detain token: {token}")
    return {"ok": True, "token": token, "released": True}


@app.get("/upstream/tftp/ledger", tags=["7. TFTP 下载"])
def tftp_ledger():
    """上游 TFTP 传输台账: 仅末块 ACK 后的条目 delivered=true。"""
    return upstream.tftp_server.status()
