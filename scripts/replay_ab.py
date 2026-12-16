#!/usr/bin/env python3
# theme=net status=active date=2026-12-11
"""replay_ab.py —— 读 capture_requests.py 的 JSONL，把每条请求分别打给 A/B 两侧并对比。

A = 参考代理（默认 http://127.0.0.1:20122，sing-box/Mihomo）
B = 我们的代理（默认 http://127.0.0.1:18080，zen-plus-rs headless 实例）

分类：
  IDENTICAL   状态码 + content-length + 解压后 body sha256 全同
  DIFF_STATUS 状态码不同
  DIFF_BODY   状态相同，但长度或正文哈希不同
  ERROR_A / ERROR_B / ERROR_BOTH   一侧/两侧超时、连接重置、TLS 或读体异常

口径注记（2026-12-11）：204 / 304 / 1xx 按 RFC 9110 **不允许**带 `content-length`，
两侧是否带该头取决于实现栈（例如 hyper 1.13.1 在 204 上强制不写，见 `proto/h1/role.rs:955-966,969`），
因此这些状态码**不参与 content-length 比对**（`CL_MEANINGLESS`），否则装置会持续制造假阳性
（事故：曾据此判定"我们缺 content-length: 0"并去改码，实测 sing-box 侧同样不带该头）。
另：A/B 差异率不能直接当问题数——A 自比（同一侧打两次）就有大量非 IDENTICAL，
引用差异率前先跑一遍 A-vs-A 基线。

任何非 IDENTICAL 记录都会打印两侧响应头关键差异：
  content-encoding / transfer-encoding / content-length / server

用法：
  python replay_ab.py --capture E:\\ab-harness\\out\\requests.jsonl
  python replay_ab.py --capture ... --only-diff --concurrency 4 --json E:\\ab-harness\\out\\replay.json
  python replay_ab.py --capture ... --a http://127.0.0.1:20122 --b http://127.0.0.1:18080

默认串行；--concurrency > 1 时按记录并发，但每条记录内部仍 A/B 串行，且**交替先后**
（偶数条 A→B，奇数条 B→A）以抵消先后顺序带来的负载偏差。
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import statistics
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests

try:  # B 侧默认跳过证书校验（MITM 自签 CA），抑制每条请求一条的 InsecureRequestWarning 刷屏
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except Exception:  # noqa: BLE001 - 抑制失败不影响回放
    pass

if sys.stdout.encoding is None or sys.stdout.encoding.lower() != "utf-8":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace", line_buffering=True)

MAX_BODY = 32 * 1024 * 1024
BODY_CHUNK = 64 * 1024
HEADER_KEYS = ("content-encoding", "transfer-encoding", "content-length", "server")

# 这些状态码下 content-length 不是可比较口径（RFC 9110：1xx/204/304 不得带 CL；实现栈差异不构成缺陷）
CL_MEANINGLESS = (204, 304)


def cl_meaningless(status: int) -> bool:
    return status in CL_MEANINGLESS or 100 <= status < 200


CLASSES = ("IDENTICAL", "DIFF_STATUS", "DIFF_BODY", "ERROR_A", "ERROR_B", "ERROR_BOTH")


def log(msg: str = "") -> None:
    print(msg, flush=True)


def percentile(values, pct: float):
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * (pct / 100.0)
    low = int(pos)
    high = min(low + 1, len(ordered) - 1)
    if low == high:
        return ordered[low]
    return ordered[low] + (ordered[high] - ordered[low]) * (pos - low)


def fmt_ms(value) -> str:
    if value is None:
        return "-"
    return "%.0f" % value


def header_value(resp, key: str) -> str:
    try:
        return resp.headers.get(key, "")
    except Exception:  # noqa: BLE001 - 头读取异常按空值
        return ""


def probe(session, url: str, req_headers: dict, proxy: str, verify: bool, timeout: float) -> dict:
    """打一侧，返回 {ok,error,status,cl,sha,bytes,ctype,elapsed_ms,headers}。"""
    headers = dict(req_headers or {})
    started = time.perf_counter()
    try:
        resp = session.get(url, headers=headers, proxies={"http": proxy, "https": proxy},
                           verify=verify, timeout=(min(15.0, timeout), timeout),
                           stream=True, allow_redirects=True)
    except Exception as exc:  # noqa: BLE001 - 任意网络错误都算该侧失败
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, str(exc)[:200]),
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 1),
                "headers": {key: "" for key in HEADER_KEYS}}
    try:
        digest = hashlib.sha256()
        total = 0
        truncated = False
        for chunk in resp.iter_content(BODY_CHUNK):
            if not chunk:
                continue
            if total >= MAX_BODY:
                truncated = True
                break
            take = chunk[: MAX_BODY - total]
            digest.update(take)
            total += len(take)
            if len(take) < len(chunk):
                truncated = True
                break
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 1)
        cl_raw = (resp.headers.get("content-length") or "").strip()
        return {
            "ok": True,
            "status": resp.status_code,
            "cl": int(cl_raw) if cl_raw.isdigit() else -1,
            "sha": digest.hexdigest(),
            "bytes": total,
            "truncated": truncated,
            "ctype": resp.headers.get("content-type", ""),
            "elapsed_ms": elapsed_ms,
            "headers": {key: header_value(resp, key) for key in HEADER_KEYS},
        }
    except Exception as exc:  # noqa: BLE001 - 读体失败=该侧失败
        return {"ok": False, "error": "body:%s: %s" % (type(exc).__name__, str(exc)[:200]),
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 1),
                "headers": {key: header_value(resp, key) for key in HEADER_KEYS}}
    finally:
        try:
            resp.close()
        except Exception:  # noqa: BLE001 - 关闭失败无信息
            pass


def classify(a: dict, b: dict) -> str:
    if not a["ok"] and not b["ok"]:
        return "ERROR_BOTH"
    if not a["ok"]:
        return "ERROR_A"
    if not b["ok"]:
        return "ERROR_B"
    if a["status"] != b["status"]:
        return "DIFF_STATUS"
    # 204/304/1xx：CL 不许带，只比正文（都应为空）；否则会把"一侧实现栈合规地不写 CL"误判成 DIFF_BODY
    if cl_meaningless(a["status"]):
        return "IDENTICAL" if a["sha"] == b["sha"] else "DIFF_BODY"
    if a["cl"] != b["cl"] or a["sha"] != b["sha"]:
        return "DIFF_BODY"
    return "IDENTICAL"


def header_diffs(a: dict, b: dict) -> dict:
    diffs = {}
    for key in HEADER_KEYS:
        if key in ("content-length", "transfer-encoding") and cl_meaningless(a.get("status", 0) or 0):
            continue
        av = a.get("headers", {}).get(key, "")
        bv = b.get("headers", {}).get(key, "")
        if av != bv:
            diffs[key] = {"a": av, "b": bv}
    return diffs


def replay_one(idx: int, rec: dict, args) -> dict:
    url = rec.get("url", "")
    headers = rec.get("req_headers") or {}
    session = requests.Session()
    session.trust_env = False  # 只用显式 --a/--b，忽略系统代理环境变量
    verify_a = not args.insecure_a
    verify_b = args.verify_b
    if idx % 2 == 0:
        a = probe(session, url, headers, args.a, verify_a, args.timeout)
        b = probe(session, url, headers, args.b, verify_b, args.timeout)
    else:
        b = probe(session, url, headers, args.b, verify_b, args.timeout)
        a = probe(session, url, headers, args.a, verify_a, args.timeout)
    klass = classify(a, b)
    return {
        "idx": idx,
        "url": url,
        "host": rec.get("host") or (urlsplit(url).hostname or ""),
        "class": klass,
        "a": a,
        "b": b,
        "header_diffs": header_diffs(a, b),
    }


def print_record(result: dict, only_diff: bool) -> None:
    klass = result["class"]
    if only_diff and klass == "IDENTICAL":
        return
    a, b = result["a"], result["b"]
    log("%-4d %-11s %s" % (result["idx"], klass, result["url"][:120]))
    if klass == "IDENTICAL":
        return
    status_a = a.get("status", "ERR") if a["ok"] else "ERR"
    status_b = b.get("status", "ERR") if b["ok"] else "ERR"
    log("     status           A=%-6s B=%-6s" % (status_a, status_b))
    for key in HEADER_KEYS:
        av = a.get("headers", {}).get(key, "")
        bv = b.get("headers", {}).get(key, "")
        mark = "  <<" if av != bv else ""
        log("     %-16s A=%-24s B=%-24s%s" % (key, str(av)[:24], str(bv)[:24], mark))
    if not a["ok"]:
        log("     ERROR_A          %s" % a.get("error", ""))
    if not b["ok"]:
        log("     ERROR_B          %s" % b.get("error", ""))
    if a["ok"] and b["ok"]:
        same_sha = "same" if a["sha"] == b["sha"] else "DIFF"
        log("     body_sha256      A=%s… B=%s… (%s)  bytes A=%s B=%s" % (
            a["sha"][:12], b["sha"][:12], same_sha, a.get("bytes"), b.get("bytes")))
    log("     elapsed_ms       A=%s B=%s" % (fmt_ms(a.get("elapsed_ms")), fmt_ms(b.get("elapsed_ms"))))


def summarize(results: list, args) -> tuple:
    counts = {key: 0 for key in CLASSES}
    per_host = {}
    for result in results:
        counts[result["class"]] += 1
        host = result["host"] or "(unknown)"
        bucket = per_host.setdefault(host, {
            "n": 0, "classes": {key: 0 for key in CLASSES}, "a_ok_ms": [], "b_ok_ms": [],
        })
        bucket["n"] += 1
        bucket["classes"][result["class"]] += 1
        if result["a"]["ok"]:
            bucket["a_ok_ms"].append(result["a"]["elapsed_ms"])
        if result["b"]["ok"]:
            bucket["b_ok_ms"].append(result["b"]["elapsed_ms"])
    overall = {
        "n": len(results),
        "counts": counts,
        "fail": len(results) - counts["IDENTICAL"],
        "fail_rate": (len(results) - counts["IDENTICAL"]) / len(results) * 100.0 if results else 0.0,
        "a_all_ms": [r["a"]["elapsed_ms"] for r in results if r["a"]["ok"]],
        "b_all_ms": [r["b"]["elapsed_ms"] for r in results if r["b"]["ok"]],
    }
    return counts, per_host, overall


def print_summary(results: list, per_host: dict, overall: dict, args) -> None:
    counts = overall["counts"]
    log("")
    log("=" * 108)
    log("A/B 回放汇总  A=%s  B=%s  N=%d  并发=%d" % (args.a, args.b, overall["n"], args.concurrency))
    log("分类：%s" % "  ".join("%s=%d" % (key, counts[key]) for key in CLASSES))
    log("失败（非 IDENTICAL）：%d / %d = %.1f%%" % (overall["fail"], overall["n"], overall["fail_rate"]))
    a_p50 = percentile(overall["a_all_ms"], 50)
    a_p95 = percentile(overall["a_all_ms"], 95)
    b_p50 = percentile(overall["b_all_ms"], 50)
    b_p95 = percentile(overall["b_all_ms"], 95)
    log("耗时（全体成功样本）：A p50=%sms p95=%sms n=%d | B p50=%sms p95=%sms n=%d" % (
        fmt_ms(a_p50), fmt_ms(a_p95), len(overall["a_all_ms"]),
        fmt_ms(b_p50), fmt_ms(b_p95), len(overall["b_all_ms"])))
    log("")
    header = "%-24s %4s %5s %5s %5s %5s %5s %5s %7s %7s %7s %7s %7s" % (
        "host", "n", "ident", "st", "body", "errA", "errB", "errAB", "fail%", "A_p50", "A_p95", "B_p50", "B_p95")
    log(header)
    log("-" * len(header))
    for host in sorted(per_host):
        bucket = per_host[host]
        cls = bucket["classes"]
        n = bucket["n"]
        fail = n - cls["IDENTICAL"]
        log("%-24s %4d %5d %5d %5d %5d %5d %5d %6.1f%% %7s %7s %7s %7s" % (
            host[:24], n, cls["IDENTICAL"], cls["DIFF_STATUS"], cls["DIFF_BODY"],
            cls["ERROR_A"], cls["ERROR_B"], cls["ERROR_BOTH"], fail / n * 100.0 if n else 0.0,
            fmt_ms(percentile(bucket["a_ok_ms"], 50)), fmt_ms(percentile(bucket["a_ok_ms"], 95)),
            fmt_ms(percentile(bucket["b_ok_ms"], 50)), fmt_ms(percentile(bucket["b_ok_ms"], 95))))
    log("=" * 108)


def load_capture(path: str, hosts_filter: list) -> list:
    records = []
    with open(path, encoding="utf-8") as fp:
        for line in fp:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            host = (rec.get("host") or "").lower()
            if hosts_filter and not any(host == suffix or host.endswith("." + suffix) for suffix in hosts_filter):
                continue
            records.append(rec)
    return records


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="A/B 代理回放对比（读 capture_requests.py 的 JSONL）")
    parser.add_argument("--capture", required=True, help="capture_requests.py 产出的 JSONL")
    parser.add_argument("--a", default="http://127.0.0.1:20122", help="参考代理 A")
    parser.add_argument("--b", default="http://127.0.0.1:18080", help="我们的代理 B")
    parser.add_argument("--concurrency", type=int, default=1, help="记录级并发（默认 1=串行；每条内部 A/B 串行）")
    parser.add_argument("--timeout", type=float, default=30.0, help="单请求超时秒（默认 30）")
    parser.add_argument("--only-diff", action="store_true", help="只打印非 IDENTICAL 记录")
    parser.add_argument("--json", default="", help="把完整结果写成 JSON")
    parser.add_argument("--hosts", default="", help="host 过滤（逗号分隔后缀，如 youtube.com,baidu.com）")
    parser.add_argument("--limit", type=int, default=0, help="只回放前 N 条（0=全部）")
    parser.add_argument("--insecure-a", action="store_true", help="A 侧跳过证书校验（默认校验）")
    parser.add_argument("--verify-b", action="store_true",
                        help="B 侧校验证书（默认跳过：B 是 MITM 代理，用自签 CA）")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.concurrency < 1:
        args.concurrency = 1
    hosts_filter = [token.strip().lower() for token in args.hosts.split(",") if token.strip()]
    capture_path = os.path.abspath(args.capture)
    if not os.path.isfile(capture_path):
        log("[replay] 找不到 capture 文件：%s" % capture_path)
        return 2
    records = load_capture(capture_path, hosts_filter)
    if args.limit > 0:
        records = records[: args.limit]
    if not records:
        log("[replay] capture 里没有可回放记录（hosts=%s）" % (args.hosts or "*"))
        return 2
    log("[replay] capture=%s records=%d A=%s B=%s concurrency=%d timeout=%.1fs" % (
        capture_path, len(records), args.a, args.b, args.concurrency, args.timeout))
    if args.concurrency > 1:
        log("[replay] 注意：记录级并发 %d；每条记录内部仍 A/B 串行、交替先后" % args.concurrency)

    started = time.perf_counter()
    results = [None] * len(records)
    errors = []
    if args.concurrency == 1:
        for idx, rec in enumerate(records):
            try:
                results[idx] = replay_one(idx, rec, args)
            except Exception:  # noqa: BLE001 - 单条崩溃不中断整批
                errors.append(traceback.format_exc())
                results[idx] = {"idx": idx, "url": rec.get("url", ""),
                                "host": rec.get("host", ""), "class": "ERROR_REPLAY",
                                "a": {"ok": False, "error": "replay_exception", "headers": {}},
                                "b": {"ok": False, "error": "replay_exception", "headers": {}},
                                "header_diffs": {}}
    else:
        with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
            futures = {pool.submit(replay_one, idx, rec, args): idx for idx, rec in enumerate(records)}
            for future in futures:
                idx = futures[future]
                try:
                    results[idx] = future.result()
                except Exception:  # noqa: BLE001 - 单条崩溃不中断整批
                    errors.append(traceback.format_exc())
                    results[idx] = {"idx": idx, "url": records[idx].get("url", ""),
                                    "host": records[idx].get("host", ""), "class": "ERROR_REPLAY",
                                    "a": {"ok": False, "error": "replay_exception", "headers": {}},
                                    "b": {"ok": False, "error": "replay_exception", "headers": {}},
                                    "header_diffs": {}}
    elapsed = time.perf_counter() - started

    for result in results:
        print_record(result, args.only_diff)
    counts, per_host, overall = summarize(results, args)
    print_summary(results, per_host, overall, args)
    log("[replay] 总耗时 %.1fs（含网络等待），单条平均 %.0fms" % (elapsed, elapsed / max(1, len(results)) * 1000.0))
    if errors:
        log("[replay] 内部异常 %d 条（见日志尾部）" % len(errors))

    if args.json:
        payload = {
            "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
            "capture": capture_path,
            "capture_mtime": datetime.fromtimestamp(os.path.getmtime(capture_path)).astimezone().isoformat(timespec="seconds"),
            "a": args.a,
            "b": args.b,
            "concurrency": args.concurrency,
            "timeout_s": args.timeout,
            "counts": counts,
            "overall": {
                "n": overall["n"],
                "fail": overall["fail"],
                "fail_rate": round(overall["fail_rate"], 3),
                "a_p50_ms": percentile(overall["a_all_ms"], 50),
                "a_p95_ms": percentile(overall["a_all_ms"], 95),
                "b_p50_ms": percentile(overall["b_all_ms"], 50),
                "b_p95_ms": percentile(overall["b_all_ms"], 95),
                "a_samples": len(overall["a_all_ms"]),
                "b_samples": len(overall["b_all_ms"]),
            },
            "per_host": {
                host: {
                    "n": bucket["n"],
                    "classes": bucket["classes"],
                    "fail_rate": round((bucket["n"] - bucket["classes"]["IDENTICAL"]) / bucket["n"] * 100.0, 3),
                    "a_p50_ms": percentile(bucket["a_ok_ms"], 50),
                    "a_p95_ms": percentile(bucket["a_ok_ms"], 95),
                    "b_p50_ms": percentile(bucket["b_ok_ms"], 50),
                    "b_p95_ms": percentile(bucket["b_ok_ms"], 95),
                }
                for host, bucket in per_host.items()
            },
            "elapsed_s": round(elapsed, 1),
            "results": results,
        }
        out_path = os.path.abspath(args.json)
        os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as fp:
            json.dump(payload, fp, ensure_ascii=False, indent=2)
        log("[replay] JSON=%s" % out_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
