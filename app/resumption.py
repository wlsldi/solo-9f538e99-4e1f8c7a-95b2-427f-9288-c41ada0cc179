"""跨族 TLS 1.2 会话恢复演练（核心逻辑，仅依赖标准库）。

演练目标：值班员在「一侧网关换钥」后，确认设备持旧会话票据跨族重连时
是否会发生完整握手，从而决定是否为完整握手预留容量。

固定流程：

1. 在同一次演练内启动 IPv4 / IPv6 两个真实套接字监听，二者先共用同一个
   服务器 ``SSLContext``（同一会话票据密钥），证书与监听在整个演练期间不变；
2. 设备端经真实套接字向 ``first_family`` 做 TLS 1.2 首次连接，强制校验证书
   链与主机名，并保存服务端下发的会话票据；
3. 取得票据后，仅把 ``other_family`` 的 ``SSLContext`` 换成新实例（新票据
   密钥 = 停用旧密钥），监听套接字与证书保持原样；
4. 设备端持**同一张旧票据**依次重连 ``first_family`` 与 ``other_family``，
   逐族记录实际结果：会话恢复 / 完整握手 / 连接失败；
5. 若未取得票据，或原族（未换钥族）的基线恢复失败，则无法把另一族的结果
   归因于单侧换钥，报告会说明为何不能判断跨族恢复能力。

还提供三个自检开关（不改变主流程）：``rotate_other_family=False`` 为
「两族都不换钥」的对照轮；``first_family_issue_ticket=False`` 演练「未取得
票据」的判定路径；``fail_first_family_resume=True`` 让原族也换钥，演练
「原族恢复失败」的判定路径。

每次演练自行分配临时端口、独立证书上下文和独立客户端会话对象，不使用
全局锁，因此多轮演练可并行，各自使用自己的会话状态。探测只完成 TLS 握手
便关闭连接，不发送任何应用层数据。
"""
from __future__ import annotations

import hashlib
import socket
import ssl
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

TLS_VERSION_LABEL = "TLSv1.2"
SERVER_HANDSHAKE_TIMEOUT_S = 5.0
SERVER_EVENT_WAIT_S = 0.75

FAMILIES = ("ipv6", "ipv4")
FAMILY_CONST = {"ipv6": socket.AF_INET6, "ipv4": socket.AF_INET}


def _close(sock) -> None:
    if sock is None:
        return
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except Exception:
        pass
    try:
        sock.close()
    except Exception:
        pass


def make_server_context(certfile: str, keyfile: str,
                        issue_ticket: bool = True) -> ssl.SSLContext:
    """新建服务器 TLS 上下文：只允许 TLS 1.2。

    ``issue_ticket=False`` 时停用会话票据（``OP_NO_TICKET``），用于演练
    “首次握手未取得票据”的情形；此上下文的每次握手都会是完整握手。
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile, keyfile)
    if not issue_ticket:
        ctx.options |= ssl.OP_NO_TICKET
    return ctx


def make_client_context(ca_pem: str) -> ssl.SSLContext:
    """新建设备端 TLS 1.2 上下文，强制证书链与主机名校验。"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.load_verify_locations(cadata=ca_pem)
    return ctx


def certificate_sha256(certfile: str) -> str:
    pem = Path(certfile).read_text()
    der = ssl.PEM_cert_to_DER_cert(pem)
    return hashlib.sha256(der).hexdigest()


class GatewayBindError(RuntimeError):
    """某一地址族的样例端监听无法建立。"""


class FamilyGateway:
    """一个地址族上的样例端监听；换钥只替换 ``SSLContext``，不动监听。"""

    def __init__(self, family: str, bind_addr: str, tls_context: ssl.SSLContext,
                 epoch: int, clock_origin: float):
        self.family = family
        self.bind_addr = bind_addr
        self._ctx = tls_context
        self._epoch = epoch
        self._clock_origin = clock_origin
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._events: list[dict] = []
        self._sock: socket.socket | None = None
        self.port: Optional[int] = None
        self.rotations = 0

    # ---- 生命周期 ----------------------------------------------------

    def start(self) -> None:
        sock = socket.socket(FAMILY_CONST[self.family], socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if self.family == "ipv6":
            # 与 IPv4 监听分开（两族各自独立套接字）
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        try:
            sock.bind((self.bind_addr, 0))
            sock.listen(16)
        except Exception as exc:
            _close(sock)
            raise GatewayBindError(
                f"{self.family} 监听 [{self.bind_addr}]:0 失败"
                f"（{type(exc).__name__}: {exc}）") from exc
        self._sock = sock
        self.port = sock.getsockname()[1]
        threading.Thread(target=self._accept_loop, daemon=True,
                         name=f"xfamily-accept-{self.family}").start()

    def close(self) -> None:
        with self._lock:
            sock, self._sock = self._sock, None
        if sock is not None:
            _close(sock)
        with self._cond:
            self._cond.notify_all()

    # ---- 换钥 / 事件 -------------------------------------------------

    def rotate(self, new_ctx: ssl.SSLContext, epoch: int) -> None:
        """只替换本族上下文（新票据密钥），监听与证书保持不变。"""
        with self._lock:
            self._ctx = new_ctx
            self._epoch = epoch
            self.rotations += 1

    @property
    def epoch(self) -> int:
        with self._lock:
            return self._epoch

    def listener_fileno(self) -> Optional[int]:
        with self._lock:
            if self._sock is None:
                return None
            try:
                return self._sock.fileno()
            except OSError:
                return None

    def event_count(self) -> int:
        with self._lock:
            return len(self._events)

    def wait_event_since(self, index: int,
                         timeout: float) -> Optional[dict]:
        """等待第 ``index`` 个（从 0 起）握手事件；超时返回 None。"""
        deadline = time.monotonic() + timeout
        with self._cond:
            while len(self._events) <= index:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._cond.wait(remaining)
            return dict(self._events[index])

    def _record(self, event: dict) -> None:
        with self._cond:
            self._events.append(event)
            self._cond.notify_all()

    # ---- 监听与单次握手 ----------------------------------------------

    def _accept_loop(self) -> None:
        while True:
            sock = self._sock
            if sock is None:
                return
            try:
                conn, _peer = sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle_connection, args=(conn,),
                             daemon=True,
                             name=f"xfamily-conn-{self.family}").start()

    def _handle_connection(self, conn: socket.socket) -> None:
        with self._lock:
            ctx, epoch = self._ctx, self._epoch
        tls = None
        conn.settimeout(SERVER_HANDSHAKE_TIMEOUT_S)
        event = {
            "key_epoch": epoch,
            "session_reused": False,
            "tls_version": None,
            "error": None,
            "at_ms": round((time.monotonic() - self._clock_origin) * 1000, 1),
        }
        try:
            tls = ctx.wrap_socket(conn, server_side=True)
            event["session_reused"] = bool(tls.session_reused)
            event["tls_version"] = tls.version()
        except Exception as exc:
            event["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            event["at_ms"] = round(
                (time.monotonic() - self._clock_origin) * 1000, 1)
            self._record(event)
            _close(tls)
            _close(conn)


@dataclass
class ProbeOutcome:
    result: str                       # resumed | full_handshake | connect_failed
    stage: Optional[str]
    detail: str
    session_reused: Optional[bool] = None
    tls_version: Optional[str] = None
    duration_ms: Optional[float] = None
    session: Optional[ssl.SSLSession] = None


def probe_tls(family: str, addr: str, port: int, client_ctx: ssl.SSLContext,
              server_name: str, session: Optional[ssl.SSLSession],
              timeout_s: float) -> ProbeOutcome:
    """经真实套接字做一次 TLS 1.2 握手（可携带旧会话票据）。

    只做握手，不发送应用层数据。结果分为会话恢复、完整握手、连接失败。
    """
    started = time.monotonic()
    raw = None
    tls = None
    try:
        raw = socket.socket(FAMILY_CONST[family], socket.SOCK_STREAM)
        raw.settimeout(timeout_s)
        raw.connect((addr, port))
    except Exception as exc:
        _close(raw)
        return ProbeOutcome(
            "connect_failed", "tcp_connect",
            f"TCP 连接 {addr}:{port} 失败（{type(exc).__name__}: {exc}）",
            duration_ms=round((time.monotonic() - started) * 1000, 1))

    try:
        remaining = timeout_s - (time.monotonic() - started)
        if remaining <= 0:
            raise TimeoutError("TCP 连接后 TLS 握手超时")
        tls = client_ctx.wrap_socket(
            raw, server_hostname=server_name, session=session,
            do_handshake_on_connect=False)
        tls.settimeout(max(0.05, remaining))
        tls.do_handshake()
    except Exception as exc:
        detail = (f"TLS 1.2 握手或证书/主机名校验失败"
                  f"（{type(exc).__name__}: {exc}）")
        _close(tls)
        _close(raw)
        return ProbeOutcome(
            "connect_failed", "tls_handshake", detail,
            duration_ms=round((time.monotonic() - started) * 1000, 1))

    reused = bool(tls.session_reused)
    version = tls.version()
    returned_session = tls.session
    duration_ms = round((time.monotonic() - started) * 1000, 1)
    _close(tls)
    return ProbeOutcome(
        "resumed" if reused else "full_handshake", None,
        "会话恢复（session_reused=true）" if reused
        else "完整握手（session_reused=false）",
        session_reused=reused,
        tls_version=version,
        duration_ms=duration_ms,
        session=returned_session,
    )


def _ticket_info(session: Optional[ssl.SSLSession]) -> dict:
    if session is None:
        return {"obtained": False, "has_ticket": False, "id_hex": None,
                "lifetime_hint_s": None, "timeout_s": None,
                "reuse_note": "首次握手未返回会话对象。"}
    try:
        has_ticket = bool(session.has_ticket)
    except Exception:
        has_ticket = False
    try:
        session_id = bytes(session.id).hex() if session.id else None
    except Exception:
        session_id = None
    try:
        lifetime_hint = session.ticket_lifetime_hint
    except Exception:
        lifetime_hint = None
    if has_ticket:
        reuse_note = ("重连时将同一 SSLSession 对象传给 Python ssl；该对象持有"
                      "服务端下发的会话票据，重连不再引用首次连接的套接字。")
    else:
        reuse_note = ("服务端未下发票据，仅有会话 ID，而演练监听无共享会话缓存，"
                      "无法用于恢复。")
    return {
        "obtained": has_ticket,
        "has_ticket": has_ticket,
        "id_hex": session_id,
        "lifetime_hint_s": lifetime_hint,
        "timeout_s": getattr(session, "timeout", None),
        "reuse_note": reuse_note,
    }


def _probe_report(family: str, role: str, outcome: ProbeOutcome,
                  server_event: Optional[dict],
                  session_offered: Optional[ssl.SSLSession] = None) -> dict:
    offered_id = None
    if session_offered is not None:
        try:
            offered_id = (bytes(session_offered.id).hex()
                          if session_offered.id else None)
        except Exception:
            offered_id = None
    return {
        "family": family,
        "role": role,
        "result": outcome.result,
        "stage": outcome.stage,
        "session_reused": outcome.session_reused,
        "session_id_offered": offered_id,
        "tls_version": outcome.tls_version,
        "duration_ms": outcome.duration_ms,
        "detail": outcome.detail,
        "server_observed": server_event,
    }


def _not_attempted(family: str, role: str, reason: str) -> dict:
    return {
        "family": family,
        "role": role,
        "result": "not_attempted",
        "stage": None,
        "session_reused": None,
        "session_id_offered": None,
        "tls_version": None,
        "duration_ms": None,
        "detail": reason,
        "server_observed": None,
    }


def _result_label(result: str) -> str:
    return {
        "resumed": "会话恢复",
        "full_handshake": "完整握手",
        "connect_failed": "连接失败",
        "not_attempted": "未尝试",
    }.get(result, result)


def build_verdict(first_family: str, other_family: str, ticket_obtained: bool,
                  ticket_reason: str, first_result: str, first_detail: str,
                  other_result: str, other_detail: str,
                  rotation_requested: bool, rotation_applied: bool) -> dict:
    """根据逐族结果给出结论；无法判断时明确说明原因（纯函数，便于测试）。"""
    basis = [
        f"首连地址族（原族）：{first_family}；换钥地址族（另一族）：{other_family}",
        f"旧票据取得：{'是' if ticket_obtained else '否'}",
        f"原族重连：{_result_label(first_result)}",
        f"另一族重连：{_result_label(other_result)}",
        f"另一族换钥：{'已请求并应用' if rotation_applied else ('已请求但未应用' if rotation_requested else '未请求（对照轮）')}",
    ]
    observed_cross = None
    if other_result == "resumed":
        observed_cross = True
    elif other_result == "full_handshake":
        observed_cross = False

    def cannot(reason: str, conclusion: str) -> dict:
        return {
            "can_determine_cross_family_resumption": False,
            "cross_family_resumed": observed_cross,
            "reserve_full_handshake_capacity": None,
            "conclusion": conclusion,
            "reason": reason,
            "basis": basis,
        }

    if not ticket_obtained:
        return cannot(
            ticket_reason or "首次握手未取得可复用的会话票据。",
            "未取得会话票据，无法持旧票据重连两族，因此不能判断跨族会话恢复能力。",
        )

    if first_result == "not_attempted":
        return cannot(
            "原族未能使用旧票据发起重连。",
            "原族基线未执行，无法判断跨族会话恢复能力。",
        )

    if first_result != "resumed":
        return cannot(
            f"原族（{first_family}）持同一张旧票据重连的结果是"
            f"{_result_label(first_result)}（详情：{first_detail}）。"
            "基线恢复未成立，无法把另一族的结果归因于单侧换钥，"
            "因此不能判断跨族恢复能力。",
            "原族基线恢复失败，跨族恢复能力无法判定。",
        )

    basis.append(f"原族（{first_family}）持旧票据恢复成功，基线成立。")

    if not rotation_requested:
        return cannot(
            f"本次未请求换钥（对照轮），另一族（{other_family}）持旧票据结果为"
            f"{_result_label(other_result)}。未形成“单侧换钥”条件，不能据此"
            "判断换钥后是否需要为完整握手预留容量。",
            "未执行换钥，仅得到未换钥时的跨族表现；换钥后的容量需求无法判定。",
        )

    if not rotation_applied:
        return cannot(
            f"未能对另一族（{other_family}）应用换钥，未形成“单侧换钥”条件，"
            "本次另一族的结果不能用于判断换钥后的跨族恢复能力。",
            "单侧换钥未生效，无法判断换钥后的跨族恢复能力。",
        )

    if other_result == "resumed":
        basis.append(f"另一族（{other_family}）换钥后同一张旧票据仍恢复。")
        return {
            "can_determine_cross_family_resumption": True,
            "cross_family_resumed": True,
            "reserve_full_handshake_capacity": False,
            "conclusion": (
                f"原族恢复成功；另一族（{other_family}）单独换钥后，同一张"
                "旧票据仍完成会话恢复。本次演练中跨族恢复未因换钥失效，"
                "通常无需为该族额外预留完整握手容量。"),
            "reason": None,
            "basis": basis,
        }

    if other_result == "full_handshake":
        basis.append(
            f"另一族（{other_family}）换钥后同一张旧票据被拒，发生完整握手。")
        return {
            "can_determine_cross_family_resumption": True,
            "cross_family_resumed": False,
            "reserve_full_handshake_capacity": True,
            "conclusion": (
                f"原族恢复成功；另一族（{other_family}）单独换钥后，同一张"
                "旧票据在该族被拒并实际发生完整握手。一侧网关换钥后，"
                "跨族重连应预留完整握手容量。"),
            "reason": None,
            "basis": basis,
        }

    if other_result == "connect_failed":
        return cannot(
            f"另一族（{other_family}）换钥后重连失败（{other_detail}），"
            "未观察到会话恢复或完整握手，无法判断换钥后的跨族恢复能力。",
            "另一族连接失败，跨族恢复能力无法判定。",
        )

    return cannot(
        f"另一族（{other_family}）结果不可用（{_result_label(other_result)}）。",
        "缺少另一族的有效握手结果，无法判断跨族恢复能力。",
    )


def _probe_with_server_observation(gw: Optional[FamilyGateway], family: str,
                                   target: tuple[str, Optional[int]],
                                   role: str, client_ctx: ssl.SSLContext,
                                   server_name: str,
                                   session: Optional[ssl.SSLSession],
                                   timeout_s: float,
                                   bind_errors: dict,
                                   ) -> tuple[dict, ProbeOutcome]:
    if gw is None:
        outcome = ProbeOutcome(
            "connect_failed", "local_listener",
            f"{family} 样例端监听不可用："
            f"{bind_errors.get(family, '未知原因')}")
        return _probe_report(family, role, outcome, None), outcome

    index = gw.event_count()
    outcome = probe_tls(family, target[0], int(target[1]), client_ctx,
                        server_name, session, timeout_s)
    server_event = gw.wait_event_since(index, SERVER_EVENT_WAIT_S)
    report = _probe_report(family, role, outcome, server_event, session)
    return report, outcome


def run_cross_family_rehearsal(
        *,
        device_id: str,
        first_family: str,
        client_ctx: ssl.SSLContext,
        server_name: str,
        certfile: str,
        keyfile: str,
        targets: dict,
        bind_addresses: dict,
        timeout_s: float = 5.0,
        first_family_issue_ticket: bool = True,
        rotate_other_family: bool = True,
        fail_first_family_resume: bool = False,
) -> dict:
    """执行一轮跨族 TLS 会话恢复演练并返回可序列化报告。

    ``targets`` 形如 ``{'ipv6': ('::1', None), 'ipv4': ('127.0.0.1', None)}``，
    端口由本次演练的临时监听填充；``bind_addresses`` 为两族监听绑定地址。
    ``first_family_issue_ticket=False`` 时首连族的样例端不下发会话票据，用于
    演练“未取得票据”的判定路径；``rotate_other_family=False`` 为对照轮，
    两族密钥都不变，用于核对“未换钥时跨族本可恢复”的基线；
    ``fail_first_family_resume=True`` 在重连前也替换原族的票据密钥，用于演练
    “原族恢复失败”的判定路径。所有状态均为本次调用私有，可与其他轮次并行。
    """
    run_id = uuid.uuid4().hex[:12]
    t0 = time.monotonic()
    other_family = "ipv4" if first_family == "ipv6" else "ipv6"
    warnings: list[str] = []
    gateway: dict[str, FamilyGateway] = {}
    bind_errors: dict[str, str] = {}
    probes: list[dict] = []

    # 两族起初共用同一服务器上下文（同一会话票据密钥）；首连族可单独配置
    # 是否下发票据，因而需要为该族准备独立上下文。
    shared_ctx = make_server_context(certfile, keyfile)
    initial_ctx = {
        "ipv6": shared_ctx,
        "ipv4": shared_ctx,
    }
    if not first_family_issue_ticket:
        initial_ctx[first_family] = make_server_context(
            certfile, keyfile, issue_ticket=False)
    try:
        for fam in FAMILIES:
            gw = FamilyGateway(fam, bind_addresses[fam], initial_ctx[fam], 0, t0)
            try:
                gw.start()
            except Exception as exc:
                bind_errors[fam] = str(exc)
                warnings.append(f"{fam} 样例端未能监听：{exc}")
            else:
                gateway[fam] = gw

        first_target = (targets[first_family][0],
                        gateway[first_family].port if first_family in gateway else None)
        initial_report, initial_outcome = _probe_with_server_observation(
            gateway.get(first_family), first_family, first_target, "initial",
            client_ctx, server_name, None, timeout_s, bind_errors)
        ticket = _ticket_info(initial_outcome.session)
        ticket_obtained = bool(ticket["obtained"])

        if ticket_obtained:
            ticket_reason = ""
        elif initial_outcome.result == "connect_failed":
            ticket_reason = (
                f"首次连接（{first_family}）失败：{initial_outcome.detail}；"
                "未取得会话票据。")
        else:
            ticket_reason = (
                f"首次 TLS 1.2 握手（{first_family}）成功，但服务端未下发可用"
                "会话票据（session.has_ticket=false），无法用旧票据重连。")

        # 换钥：仅在取得票据后，只替换另一族的服务器上下文（新票据密钥）；
        # 证书文件与监听套接字保持不变。
        listener_fds_before = {
            fam: gw.listener_fileno() for fam, gw in gateway.items()}
        cert_sha256 = certificate_sha256(certfile)
        initial_cert_sha256 = cert_sha256
        rotation_applied = False
        rotation_detail = "未取得会话票据，未执行换钥。"
        if ticket_obtained and not rotate_other_family:
            rotation_detail = "对照轮：未请求换钥，两族均保持原会话票据密钥。"
        elif ticket_obtained:
            if other_family not in gateway:
                rotation_detail = (
                    f"另一族（{other_family}）监听不可用，无法执行换钥："
                    f"{bind_errors.get(other_family, '未知原因')}")
            else:
                try:
                    new_ctx = make_server_context(certfile, keyfile)
                    gateway[other_family].rotate(new_ctx, 1)
                    rotation_applied = True
                    rotation_detail = (
                        f"已仅替换另一族（{other_family}）的服务器会话票据密钥；"
                        "证书与监听套接字未变，原族密钥保持旧值。")
                except Exception as exc:
                    rotation_detail = (
                        f"另一族（{other_family}）换钥失败"
                        f"（{type(exc).__name__}: {exc}）")
                    warnings.append(rotation_detail)
        if ticket_obtained and fail_first_family_resume and first_family in gateway:
            # 自检路径：原族也换钥，使基线恢复不成立，验证“无法判断”的说明
            gateway[first_family].rotate(
                make_server_context(certfile, keyfile), 1)
            warnings.append(
                "自检路径：原族也替换了会话票据密钥，基线恢复将不成立，"
                "仅用于验证“无法判断跨族恢复能力”的判定。")
        other_epoch = gateway[other_family].epoch if other_family in gateway else 0
        first_epoch = gateway[first_family].epoch if first_family in gateway else 0
        listener_fds_after = {
            fam: gw.listener_fileno() for fam, gw in gateway.items()}
        listener_preserved = listener_fds_before == listener_fds_after
        if not listener_preserved:
            warnings.append("换钥期间监听套接字发生变化，请检查演练实现。")

        if ticket_obtained:
            old_session = initial_outcome.session
            for fam, role in ((first_family, "first_family"),
                              (other_family, "other_family")):
                gw = gateway.get(fam)
                target = (targets[fam][0], gw.port if gw is not None else None)
                report, _outcome = _probe_with_server_observation(
                    gw, fam, target, role, client_ctx, server_name,
                    old_session, timeout_s, bind_errors)
                probes.append(report)
                if report["server_observed"] is None and gw is not None:
                    warnings.append(
                        f"{fam} 样例端未记录到对应握手事件（设备端结果："
                        f"{report['result']}）。")
                elif (report["server_observed"] is not None
                      and report["result"] in ("resumed", "full_handshake")
                      and bool(report["server_observed"].get("session_reused"))
                      != (report["result"] == "resumed")):
                    warnings.append(
                        f"{fam} 设备端与样例端对会话恢复的判断不一致"
                        f"（设备端 {report['result']}，样例端 session_reused="
                        f"{report['server_observed'].get('session_reused')}）。")
        else:
            probes = [
                _not_attempted(first_family, "first_family", ticket_reason),
                _not_attempted(other_family, "other_family", ticket_reason),
            ]

        by_family = {p["family"]: p for p in probes}
        first_result = by_family[first_family]["result"]
        other_result = by_family[other_family]["result"]
        first_detail = by_family[first_family]["detail"]
        other_detail = by_family[other_family]["detail"]
        rotation_requested = bool(ticket_obtained and rotate_other_family)
        verdict = build_verdict(
            first_family, other_family, ticket_obtained, ticket_reason,
            first_result, first_detail, other_result, other_detail,
            rotation_requested, rotation_applied)
        if ticket_obtained and not rotate_other_family:
            warnings.append(
                "对照轮：未换钥。另一族的结果只说明未换钥时的跨族表现，"
                "不能用于决定是否为完整握手预留容量。")

        ports = {fam: gateway[fam].port if fam in gateway else None
                 for fam in FAMILIES}
        target_text = {
            fam: (f"{targets[fam][0]}:{ports[fam]}"
                  if ports[fam] is not None else f"{targets[fam][0]}:<no-listener>")
            for fam in FAMILIES
        }

        rotation = {
            "requested": rotation_requested,
            "applied": rotation_applied,
            "rotated_family": other_family if rotation_applied else None,
            "tickets_disabled_on_first_family": not first_family_issue_ticket,
            "first_family_key_epoch": first_epoch,
            "other_family_key_epoch": other_epoch,
            "certificate_preserved": cert_sha256 == initial_cert_sha256,
            "certificate_sha256": cert_sha256,
            "certificate_sha256_initial": initial_cert_sha256,
            "listener_preserved": listener_preserved,
            "ports": ports,
            "detail": rotation_detail,
        }
        if rotation["certificate_preserved"] is False:
            warnings.append("换钥期间服务器证书发生变化，请检查演练实现。")

        return {
            "run_id": run_id,
            "device_id": device_id,
            "first_family": first_family,
            "other_family": other_family,
            "tls_version": TLS_VERSION_LABEL,
            "probe_policy": {
                "tls_version": TLS_VERSION_LABEL,
                "certificate_chain": "required（信任演练 CA）",
                "hostname_check": server_name,
                "application_data_sent": False,
                "note": "探测只完成 TLS 握手便关闭连接；不影响 /register。",
            },
            "targets": target_text,
            "initial": {**initial_report, "ticket": ticket},
            "probes": probes,
            "rotation": rotation,
            "verdict": verdict,
            "warnings": warnings,
            "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
        }
    finally:
        for gw in gateway.values():
            gw.close()
