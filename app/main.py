"""FastAPI 装配：设备首次登记双栈竞速演练 + 跨族 TLS 会话恢复演练。

- POST /register                     双栈首次登记竞速演练
- POST /docs/rehearsal/cross-family-tls-resumption
                                     跨族 TLS 1.2 会话恢复演练（换钥容量评估）
- GET  /                             跳转到 /docs
- GET  /healthz                      样例端与跨族演练监听状态

同一进程内：
- 样例云端（SampleCloud）在真实 IPv4/IPv6 套接字上提供 TLS 登记服务；
- 设备端逻辑（client.run_device_registration）按规则竞速并只发一次登记；
- 跨族演练（resumption.run_cross_family_rehearsal）每轮自建临时监听，
  不占用样例云端端口，也不阻塞 /register。
"""
from __future__ import annotations

import os
import ssl
import tempfile
import threading
import time
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field

from . import certs, client, resumption
from .sample_server import SampleCloud

SERVER_NAME = certs.SERVER_NAME
SAMPLE_PORT = int(os.getenv("SAMPLE_PORT", "9443"))
V6_TARGET = os.getenv("V6_TARGET", "::1")
V4_TARGET = os.getenv("V4_TARGET", "127.0.0.1")
BIND_V6 = os.getenv("BIND_V6", "::")
BIND_V4 = os.getenv("BIND_V4", "0.0.0.0")

_state: dict = {}
_run_lock = threading.Lock()  # 演练串行执行，避免当次配置互相覆盖


@asynccontextmanager
async def lifespan(app: FastAPI):
    tmp = tempfile.mkdtemp(prefix="rehearsal-certs-")
    paths = certs.generate_all(tmp)

    cloud = SampleCloud(SAMPLE_PORT, paths["good_cert"], paths["good_key"],
                        paths["bad_cert"], paths["bad_key"])
    cloud.start(BIND_V6, BIND_V4)

    # 设备端 TLS 上下文：信任演练 CA，强制证书与主机名校验
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=paths["ca_pem"])
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True

    _state["cloud"] = cloud
    _state["client_ctx"] = ctx
    _state["certs"] = paths
    yield
    cloud.close()


app = FastAPI(
    title="设备登记演练：双栈竞速 / 跨族 TLS 会话恢复",
    description=(
        "设备先拨 IPv6；250ms 内未通过 TLS 身份校验则并行拨 IPv4，"
        "IPv6 提前失败则立即拨 IPv4；自首次拨号起至多等 2s，"
        "只用首条通过校验的连接发一次登记 POST；"
        "回执前断线或发送后 2s 无完整回执则结果未知且不重发。"
        "另有跨族 TLS 1.2 会话恢复演练：首连一族取得票据后，"
        "仅让另一族换钥，再持同一张旧票据分别重连两族，"
        "逐族报告会话恢复 / 完整握手 / 连接失败，供值班员判断"
        "是否需要为完整握手预留容量。"
    ),
    version="1.1.0",
    lifespan=lifespan,
)


class RegisterRequest(BaseModel):
    device_id: str = Field("dev-0001", description="设备编号")
    ipv6_handshake_delay_ms: int = Field(
        0, ge=0, le=20000, description="IPv6 样例端 TLS 握手延时（毫秒）")
    ipv4_handshake_delay_ms: int = Field(
        0, ge=0, le=20000, description="IPv4 样例端 TLS 握手延时（毫秒）")
    ipv6_cert_mismatch: bool = Field(
        False, description="IPv6 样例端使用名称不符的证书")
    ipv4_cert_mismatch: bool = Field(
        False, description="IPv4 样例端使用名称不符的证书")
    ipv6_disconnect_after_receipt: bool = Field(
        False, description="IPv6 样例端收齐登记后断开（不发回执）")
    ipv4_disconnect_after_receipt: bool = Field(
        False, description="IPv4 样例端收齐登记后断开（不发回执）")


@app.get("/", include_in_schema=False)
def index():
    return RedirectResponse("/docs")


@app.get("/healthz", summary="样例端与跨族演练监听状态")
def healthz():
    cloud: SampleCloud = _state["cloud"]
    return {
        "ok": True,
        "listeners": cloud.listeners,
        "targets": {
            "ipv6": [V6_TARGET, SAMPLE_PORT],
            "ipv4": [V4_TARGET, SAMPLE_PORT],
        },
        "cross_family_rehearsal": {
            "path": "/docs/rehearsal/cross-family-tls-resumption",
            "tls_version": resumption.TLS_VERSION_LABEL,
            "bind_addresses": {"ipv6": BIND_V6, "ipv4": BIND_V4},
            "targets": {"ipv6": V6_TARGET, "ipv4": V4_TARGET},
            "concurrency": "每轮使用独立临时端口与会话状态，可并行",
        },
    }


class CrossFamilyResumeRequest(BaseModel):
    device_id: str = Field("dev-0001", description="设备编号")
    first_family: Literal["ipv4", "ipv6"] = Field(
        "ipv6",
        description="首连地址族（原族）。另一族在取得票据后单独换钥。")
    first_family_issue_ticket: bool = Field(
        True,
        description=("首连族的样例端是否下发票据。设为 false 可演练"
                     "“未取得票据，无法判断”的报告路径。"))
    rotate_other_family: bool = Field(
        True,
        description=("是否让另一族换钥。设为 false 为对照轮：两族密钥都不变，"
                     "只观察未换钥时的跨族表现。"))
    fail_first_family_resume: bool = Field(
        False,
        description=("自检用：重连前也替换原族票据密钥，使基线恢复失败，"
                     "用于验证“原族恢复失败 → 无法判断”的报告路径。"))
    handshake_timeout_ms: int = Field(
        5000, ge=200, le=30000,
        description="单次 TCP 连接 + TLS 握手的超时（毫秒）")


@app.post(
    "/docs/rehearsal/cross-family-tls-resumption",
    summary="跨族 TLS 1.2 会话恢复演练（换钥容量评估）",
)
def cross_family_tls_resumption(req: CrossFamilyResumeRequest):
    """首连一族取得会话票据 → 仅另一族换钥 → 同一张旧票据重连两族。"""
    paths = _state["certs"]
    # 每轮新建客户端 TLS 上下文，避免共享会话缓存；两轮演练可同时执行。
    client_ctx = resumption.make_client_context(paths["ca_pem"])
    try:
        return resumption.run_cross_family_rehearsal(
            device_id=req.device_id,
            first_family=req.first_family,
            client_ctx=client_ctx,
            server_name=SERVER_NAME,
            certfile=paths["good_cert"],
            keyfile=paths["good_key"],
            targets={"ipv6": (V6_TARGET, None), "ipv4": (V4_TARGET, None)},
            bind_addresses={"ipv6": BIND_V6, "ipv4": BIND_V4},
            timeout_s=req.handshake_timeout_ms / 1000,
            first_family_issue_ticket=req.first_family_issue_ticket,
            rotate_other_family=req.rotate_other_family,
            fail_first_family_resume=req.fail_first_family_resume,
        )
    except resumption.GatewayBindError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/register", summary="执行一次设备首次登记演练")
def register(req: RegisterRequest):
    if not _run_lock.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="已有演练在进行，请稍后重试")
    try:
        cloud: SampleCloud = _state["cloud"]
        cloud.set_scenario({
            "ipv6": {
                "handshake_delay_ms": req.ipv6_handshake_delay_ms,
                "cert_mismatch": req.ipv6_cert_mismatch,
                "disconnect_after_receipt": req.ipv6_disconnect_after_receipt,
            },
            "ipv4": {
                "handshake_delay_ms": req.ipv4_handshake_delay_ms,
                "cert_mismatch": req.ipv4_cert_mismatch,
                "disconnect_after_receipt": req.ipv4_disconnect_after_receipt,
            },
        })
        report = client.run_device_registration(
            req.device_id,
            _state["client_ctx"],
            SERVER_NAME,
            {"ipv6": (V6_TARGET, SAMPLE_PORT),
             "ipv4": (V4_TARGET, SAMPLE_PORT)},
        )
        time.sleep(0.05)  # 等样例端连接线程把当次计数落账
        by_family = cloud.received_by_family(report["run_id"])
        report["server_received_total"] = sum(by_family.values())
        report["server_received_by_family"] = by_family
        return report
    finally:
        _run_lock.release()
