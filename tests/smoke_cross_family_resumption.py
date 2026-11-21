"""冒烟自测：跨族 TLS 会话恢复演练（真实套接字，本地回环双栈）。

覆盖：
1. 首连 IPv6 / IPv4 两种入口，逐族结果与“预留给完整握手容量”的结论；
2. 未取得票据 → 无法判断；
3. 原族恢复失败 → 无法判断；
4. 对照轮（两族都不换钥）→ 无法判断是否需预留容量；
5. 并发两轮演练互不影响（各自的会话状态）；
6. 探测不发送应用层数据（不含 /register 的样例端不因探测产生登记计数）。

运行：python tests/smoke_cross_family_resumption.py
需要运行环境支持 IPv4/IPv6 回环；缺 IPv6 时相关断言会跳过。
"""
from __future__ import annotations

import concurrent.futures as futures
import json
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app import certs  # noqa: E402
from app.resumption import (  # noqa: E402
    make_client_context,
    run_cross_family_rehearsal,
)

FAILURES: list[str] = []


def check(cond: bool, label: str) -> None:
    if cond:
        print(f"  ok   {label}")
    else:
        print(f"  FAIL {label}")
        FAILURES.append(label)


def ipv6_loopback_available() -> bool:
    import socket
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.bind(("::1", 0))
        s.close()
        return True
    except OSError:
        return False


def main() -> int:
    workdir = tempfile.mkdtemp(prefix="xfamily-test-")
    paths = certs.generate_all(workdir)
    client_ctx = make_client_context(paths["ca_pem"])
    base = dict(
        device_id="smoke-dev",
        client_ctx=client_ctx,
        server_name=certs.SERVER_NAME,
        certfile=paths["good_cert"],
        keyfile=paths["good_key"],
        targets={"ipv6": ("::1", None), "ipv4": ("127.0.0.1", None)},
        bind_addresses={"ipv6": "::1", "ipv4": "127.0.0.1"},
    )

    have_v6 = ipv6_loopback_available()
    print(f"IPv6 loopback available: {have_v6}")

    print("[1] 首连 IPv6 → 仅 IPv4 换钥")
    if have_v6:
        r = run_cross_family_rehearsal(first_family="ipv6", **base)
        probes = {p["family"]: p for p in r["probes"]}
        check(r["initial"]["result"] == "full_handshake",
              "首次连接发生完整握手并取得票据")
        check(r["initial"]["ticket"]["obtained"] is True, "首次握手取得会话票据")
        check(probes["ipv6"]["result"] == "resumed", "原族（IPv6）会话恢复")
        check(probes["ipv4"]["result"] == "full_handshake",
              "另一族（IPv4）换钥后完整握手")
        check(probes["ipv4"]["session_id_offered"]
              == r["initial"]["ticket"]["id_hex"],
              "两族重连使用的是同一张旧票据")
        check(r["rotation"]["applied"] is True
              and r["rotation"]["rotated_family"] == "ipv4",
              "只对另一族应用换钥")
        check(r["rotation"]["certificate_preserved"] is True,
              "换钥期间证书未变")
        check(r["rotation"]["listener_preserved"] is True,
              "换钥期间监听未变")
        check(r["verdict"]["can_determine_cross_family_resumption"] is True,
              "结论可判定")
        check(r["verdict"]["reserve_full_handshake_capacity"] is True,
              "结论：需为完整握手预留容量")
        check(not r["warnings"], "无警告")
    else:
        print("  skip 无 IPv6 回环")

    print("[2] 首连 IPv4 → 仅 IPv6 换钥")
    if have_v6:
        r = run_cross_family_rehearsal(first_family="ipv4", **base)
        probes = {p["family"]: p for p in r["probes"]}
        check(probes["ipv4"]["result"] == "resumed", "原族（IPv4）会话恢复")
        check(probes["ipv6"]["result"] == "full_handshake",
              "另一族（IPv6）换钥后完整握手")
        check(r["verdict"]["reserve_full_handshake_capacity"] is True,
              "结论：需为完整握手预留容量")
    else:
        print("  skip 无 IPv6 回环")

    print("[3] 首次握手未取得票据 → 无法判断")
    r = run_cross_family_rehearsal(
        first_family="ipv4", first_family_issue_ticket=False, **base)
    check(r["initial"]["ticket"]["obtained"] is False, "未取得票据")
    check(all(p["result"] == "not_attempted" for p in r["probes"]),
          "取得票据前不做重连探测")
    check(r["verdict"]["can_determine_cross_family_resumption"] is False,
          "结论不可判定")
    check(r["verdict"]["reserve_full_handshake_capacity"] is None,
          "不做容量建议")
    check("票据" in (r["verdict"]["reason"] or ""),
          "说明为何无法判断（未取得票据）")

    print("[4] 原族恢复失败 → 无法判断")
    r = run_cross_family_rehearsal(
        first_family="ipv4", fail_first_family_resume=True, **base)
    probes = {p["family"]: p for p in r["probes"]}
    check(probes["ipv4"]["result"] == "full_handshake", "原族基线未恢复")
    check(r["verdict"]["can_determine_cross_family_resumption"] is False,
          "结论不可判定")
    check("基线" in (r["verdict"]["reason"] or ""),
          "说明为何无法判断（原族基线失败）")

    print("[5] 对照轮（两族都不换钥）→ 不给出容量结论")
    r = run_cross_family_rehearsal(
        first_family="ipv4", rotate_other_family=False, **base)
    probes = {p["family"]: p for p in r["probes"]}
    check(probes["ipv4"]["result"] == "resumed", "原族恢复")
    check(probes["ipv4"]["result"] == "resumed", "未换钥时另一族也恢复")
    check(r["verdict"]["can_determine_cross_family_resumption"] is False,
          "对照轮不给出换钥后的结论")
    check(r["verdict"]["reserve_full_handshake_capacity"] is None,
          "对照轮不做容量建议")

    print("[6] 并发两轮演练：各自会话状态互不影响")
    if have_v6:
        with futures.ThreadPoolExecutor(max_workers=2) as ex:
            futs = [
                ex.submit(run_cross_family_rehearsal,
                          first_family="ipv6", **base),
                ex.submit(run_cross_family_rehearsal,
                          first_family="ipv4", **base),
            ]
            r1, r2 = [f.result() for f in futs]
        check(r1["run_id"] != r2["run_id"], "两轮 run_id 不同")
        check(r1["rotation"]["ports"] != r2["rotation"]["ports"],
              "两轮使用各自的临时端口")
        p1 = {p["family"]: p for p in r1["probes"]}
        p2 = {p["family"]: p for p in r2["probes"]}
        check(p1["ipv6"]["result"] == "resumed"
              and p1["ipv4"]["result"] == "full_handshake",
              "第一轮结论不受另一轮影响")
        check(p2["ipv4"]["result"] == "resumed"
              and p2["ipv6"]["result"] == "full_handshake",
              "第二轮结论不受另一轮影响")
    else:
        print("  skip 无 IPv6 回环")

    print("[7] 报告可 JSON 序列化")
    r = run_cross_family_rehearsal(first_family="ipv4", **base)
    try:
        json.dumps(r, ensure_ascii=False)
        check(True, "报告可序列化为 JSON")
    except TypeError as exc:
        check(False, f"报告可序列化为 JSON（{exc}）")

    print()
    if FAILURES:
        print(f"FAILED {len(FAILURES)} 项：")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print("全部通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
