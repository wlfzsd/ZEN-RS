#!/usr/bin/env python3
# theme=soak-test status=active date=2026-12-09
r"""soak_test.py — Zen Plus (Rust) 长时压测 + 内存/CPU/句柄深度采样（打真进程）

一条命令跑完：
    python scripts\soak_test.py -Minutes 10
    python scripts\soak_test.py -Minutes 20 -Out E:\zen-smoke\soak-manual

它做什么：
  1. 在 127.0.0.1 起本地源站（200 / 302 / 404 / 256KB 大文件 / 150ms 慢响应 /
     chunked / WebSocket 101 六类路由）与一个原始 TCP echo 服务（供 CONNECT 隧道用）。
  2. 用固定端口起代理：`zen-plus-rs.exe --headless --port <port>`，
     配置目录/数据目录用 ZEN_PLUS_CONFIG_DIR / ZEN_PLUS_DATA_DIR 指到本次运行目录，
     代理 stdout/stderr 落到 `<run>\proxy.log`。
  3. 循环若干轮，每轮固定 10 个场景：GET200 / 302 / 404 / 大文件 / 慢响应 /
     chunked / 规则拦截(204) / $document 拦截(403) / CONNECT 纯隧道 / WebSocket 升级。
  4. 每 2 秒采样一次进程（独立线程，不阻塞流量）：
     WorkingSet64、PrivateMemorySize64、HandleCount、Threads.Count、CPU 累计、
     child_count、proxy.log 字节数，写 samples.csv。
  5. 结束后做统计与判读，写 summary.json / summary.txt，打印 SOAK=PASS|FAIL。

判据（写在这里，脚本按它判；全部满足才 PASS）：
  J1 无崩溃        采样期内 alive 全为 1，且结束时按「自己的 PID」能正常收掉（非自我崩溃退出）
  J2 句柄增长 < 5%/千请求
                   ((末句柄-基句柄)/基句柄)*100 / (窗口请求数/1000) < 5
  J3 内存增长 < 5MB/千请求
                   (末私有字节-基私有字节)/1MiB / (窗口请求数/1000) < 5
  J4 无未处理异常日志
                   proxy.log 中 'panicked at' / 'stack overflow' / 'RUST_BACKTRACE' 计数为 0
  J5 协议可用性   计入判据的请求成功率 >= 95%（WebSocket 升级只作探针，不计入成功率）
                   —— 压测里若代理大面积 5xx/超时，J1-J4 的“无泄漏”没有意义

基线口径：
  代理就绪、流量开始后 warmup 秒（默认 60s；短跑自动缩到总时长/6）的第一条采样 = 基线；
  窗口请求数 = 末条采样 requests_total - 基线 requests_total（排除启动期请求，避免把
  启动开销算成泄漏）。

等价映射（.NET 计数器 ← psutil；与 Get-Process 对齐见 docs/SOAK_REPORT.md §2）：
  WorkingSet64        ← memory_info().rss
  PrivateMemorySize64 ← memory_info().private (= PROCESS_MEMORY_COUNTERS.PagefileUsage)
  HandleCount         ← num_handles()
  Threads.Count       ← num_threads()
  CPU 累计            ← cpu_times().user + cpu_times().system

进程安全（硬规则）：
  - 只对 subprocess.Popen 返回的 PID 及其递归子进程调用 terminate/kill；
  - 不做任何按进程名匹配的批量操作；
  - 结束前记录 pid 与 create_time，结束后用 psutil.pid_exists 复核已消失
    （外部再用 `Get-Process -Id <pid>` 二次复核，见报告）。

退出码：0 = SOAK=PASS；1 = SOAK=FAIL；2 = 环境/参数问题（未进入压测）。
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import psutil
except Exception as exc:  # pragma: no cover - 环境缺依赖时直接判 FAIL
    print("SOAK=FAIL reason=psutil-missing detail=%r" % (exc,))
    raise SystemExit(2)

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # pragma: no cover
    pass

MB = 1024.0 * 1024.0
BIG_BODY = 256 * 1024          # 大文件路由的字节数
SLOW_DELAY = 0.15              # 慢响应路由的源站延迟
REQ_TIMEOUT = 15.0             # 单请求读超时（本地环回，正常 <50ms）
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
GAUGE_NAMES = [
    "sample", "ts_utc", "phase", "elapsed_s", "pid", "alive", "requests_total",
    "working_set_bytes", "private_bytes", "handle_count", "thread_count",
    "cpu_total_s", "cpu_pct_delta", "log_bytes", "child_count",
]

STATS = {"requests": 0, "ok": 0, "fail": 0, "by": {}, "lat": []}
PHASE = {"name": "init"}
T0 = time.perf_counter()


# ------------------------------------------------------------------ 统计记账
def rec(name, ok, detail="", gated=True):
    """记一条请求结果；gated=False 的场景只做观察，不计入 J5 成功率。"""
    STATS["requests"] += 1
    STATS["ok" if ok else "fail"] += 1
    b = STATS["by"].setdefault(name, {"n": 0, "ok": 0, "fail": 0,
                                      "gated": bool(gated), "fails": []})
    b["n"] += 1
    b["ok" if ok else "fail"] += 1
    if not ok and len(b["fails"]) < 5:
        b["fails"].append(str(detail)[:300])
    return ok


# ------------------------------------------------------------------ 本地源站
class OriginHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "SoakOrigin/1.0"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        raw = body if isinstance(body, (bytes, bytearray)) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/page.html":
            self._send(200, "<html><body>page</body></html>")
        elif p == "/redir":
            self._send(302, "<a href='/page.html'>moved</a>",
                       extra=[("Location", "/page.html?track=1")])
        elif p == "/missing":
            self._send(404, "<html><body>not found</body></html>")
        elif p == "/big":
            # 每个响应都是全新 bytes，避免源站侧复用同一块缓冲影响观察
            self._send(200, b"x" * BIG_BODY, "text/plain")
        elif p == "/slow":
            time.sleep(SLOW_DELAY)
            self._send(200, "slow-ok", "text/plain")
        elif p == "/chunked":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (b"hello ", b"chunked ", b"world"):
                self.wfile.write(("%x\r\n" % len(part)).encode() + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        elif p == "/ws":
            key = self.headers.get("Sec-WebSocket-Key", "")
            expect = base64.b64encode(
                hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
            self.wfile.write(
                b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                b"Sec-WebSocket-Accept: " + expect.encode() + b"\r\n\r\n")
            self.wfile.flush()
            self.close_connection = True
        else:
            self._send(200, "<html><body>ok</body></html>")

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", "41")
        self.end_headers()


def start_origin(port):
    srv = ThreadingHTTPServer(("127.0.0.1", port), OriginHandler)
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


# ------------------------------------------------------------------ TCP echo
def _echo_conn(c):
    try:
        while True:
            d = c.recv(4096)
            if not d:
                break
            c.sendall(d)
    except OSError:
        pass
    finally:
        try:
            c.close()
        except OSError:
            pass


def start_echo(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=_echo_conn, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


# ------------------------------------------------------------------ HTTP 工具
def _first_line(buf):
    return buf.split(b"\r\n", 1)[0].decode("latin-1") if buf else ""


def status_of(buf):
    parts = _first_line(buf).split(" ")
    return int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None


def headers_of(buf):
    head = buf.split(b"\r\n\r\n", 1)[0]
    out = {}
    for line in head.split(b"\r\n")[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            out.setdefault(k.strip().lower().decode("latin-1"), []).append(
                v.strip().decode("latin-1"))
    return out


def body_of(buf):
    return buf.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in buf else b""


def decode_chunked(body):
    out = b""
    rest = body
    try:
        while rest:
            line, _, rest = rest.partition(b"\r\n")
            size = int(line.strip().split(b";")[0], 16)
            if size == 0:
                break
            out += rest[:size]
            rest = rest[size:]
            if rest.startswith(b"\r\n"):
                rest = rest[2:]
    except (ValueError, IndexError):
        return b"<chunk-decode-failed>"
    return out


def http_req(port, payload, timeout=REQ_TIMEOUT):
    """发一个完整请求（Connection: close），读到 EOF；返回解析结果。"""
    t0 = time.perf_counter()
    out = {"raw": b"", "err": None, "timed_out": False, "elapsed": 0.0}
    s = None
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(payload)
        buf = bytearray()
        while True:
            d = s.recv(65536)
            if not d:
                break
            buf += d
        out["raw"] = bytes(buf)
    except socket.timeout:
        out["timed_out"] = True
        out["err"] = "read-timeout"
    except OSError as e:
        out["err"] = "oserror:%r" % (e,)
    finally:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass
    out["elapsed"] = time.perf_counter() - t0
    out["status"] = status_of(out["raw"])
    out["headers"] = headers_of(out["raw"])
    STATS["lat"].append(out["elapsed"])
    return out


def abs_get(origin_port, path, extra=""):
    host = "127.0.0.1:%d" % origin_port
    return ("GET http://%s%s HTTP/1.1\r\nHost: %s\r\n"
            "User-Agent: zen-soak/1.0\r\nAccept: */*\r\n%s"
            "Connection: close\r\n\r\n" % (host, path, host, extra)).encode()


NAV_EXTRA = ("Sec-Fetch-Dest: document\r\nSec-Fetch-Mode: navigate\r\n"
             "Sec-Fetch-User: ?1\r\n")


def host_get(url_host, path, extra=""):
    return ("GET http://%s%s HTTP/1.1\r\nHost: %s\r\n"
            "User-Agent: zen-soak/1.0\r\n%sConnection: close\r\n\r\n"
            % (url_host, path, url_host, extra)).encode()


# ------------------------------------------------------------------ 隧道 / WS
def connect_tunnel(proxy_port, echo_port, timeout=REQ_TIMEOUT):
    t0 = time.perf_counter()
    s = None
    res = {"status": None, "echo": b"", "err": None, "elapsed": 0.0}
    try:
        s = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n"
                   % (echo_port, echo_port)).encode())
        head = b""
        while b"\r\n\r\n" not in head:
            d = s.recv(4096)
            if not d:
                break
            head += d
        res["status"] = status_of(head)
        if res["status"] == 200:
            payload = b"PING-SOAK-7\r\n"
            s.sendall(payload)
            got = b""
            while len(got) < len(payload):
                d = s.recv(4096)
                if not d:
                    break
                got += d
            res["echo"] = got
    except socket.timeout:
        res["err"] = "timeout"
    except OSError as e:
        res["err"] = "oserror:%r" % (e,)
    finally:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass
    res["elapsed"] = time.perf_counter() - t0
    STATS["lat"].append(res["elapsed"])
    return res


def ws_upgrade(proxy_port, origin_port, timeout=REQ_TIMEOUT):
    key = base64.b64encode(os.urandom(16)).decode()
    req = ("GET http://127.0.0.1:%d/ws HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
           "Upgrade: websocket\r\nConnection: Upgrade\r\n"
           "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n"
           % (origin_port, origin_port, key)).encode()
    out = http_req(proxy_port, req, timeout=timeout)
    out["ws_key"] = key
    return out


# ------------------------------------------------------------------ 一轮流量
def round_once(proxy_port, origin_port, echo_port):
    # 1) GET 200
    r = http_req(proxy_port, abs_get(origin_port, "/page.html"))
    rec("get200", r["status"] == 200 and b"<body>page</body>" in r["raw"],
        "status=%s err=%s len=%d" % (r["status"], r["err"], len(r["raw"])))

    # 2) 302 重定向（不跟随）
    r = http_req(proxy_port, abs_get(origin_port, "/redir"))
    loc = (r["headers"].get("location") or [""])[0]
    rec("redirect302", r["status"] == 302 and "page.html" in loc,
        "status=%s location=%r err=%s" % (r["status"], loc, r["err"]))

    # 3) 404 透传
    r = http_req(proxy_port, abs_get(origin_port, "/missing"))
    rec("missing404", r["status"] == 404,
        "status=%s err=%s" % (r["status"], r["err"]))

    # 4) 256KB 大文件完整性
    r = http_req(proxy_port, abs_get(origin_port, "/big"))
    body = body_of(r["raw"])
    rec("big256k", r["status"] == 200 and len(body) == BIG_BODY,
        "status=%s body=%d/%d err=%s" % (r["status"], len(body), BIG_BODY, r["err"]))

    # 5) 慢响应（源站 sleep 150ms）
    r = http_req(proxy_port, abs_get(origin_port, "/slow"))
    rec("slow200", r["status"] == 200 and b"slow-ok" in r["raw"],
        "status=%s err=%s" % (r["status"], r["err"]))

    # 6) chunked 透传（解帧后比内容）
    r = http_req(proxy_port, abs_get(origin_port, "/chunked"))
    decoded = decode_chunked(body_of(r["raw"]))
    rec("chunked", r["status"] == 200 and b"hello chunked world" in decoded,
        "status=%s decoded=%r err=%s" % (r["status"], decoded[:60], r["err"]))

    # 7) 规则拦截：子资源 204
    r = http_req(proxy_port, host_get("ads.example.com", "/ad.js"))
    rec("blocked204", r["status"] == 204,
        "status=%s err=%s" % (r["status"], r["err"]))

    # 8) $document 规则拦导航：403 + html
    r = http_req(proxy_port, host_get("navblock.example.com", "/", NAV_EXTRA))
    ctype = (r["headers"].get("content-type") or [""])[0].lower()
    rec("blocked_nav403", r["status"] == 403 and "html" in ctype,
        "status=%s ctype=%r err=%s" % (r["status"], ctype, r["err"]))

    # 9) CONNECT 纯隧道 + 双向回显
    res = connect_tunnel(proxy_port, echo_port)
    rec("connect_echo", res["status"] == 200 and res["echo"] == b"PING-SOAK-7\r\n",
        "status=%s echo=%r err=%s" % (res["status"], res["echo"][:40], res["err"]))

    # 10) WebSocket 升级尝试（探针，不计入 J5）
    r = ws_upgrade(proxy_port, origin_port)
    rec("ws_upgrade_probe", r["status"] == 101,
        "status=%s err=%s" % (r["status"], r["err"]), gated=False)


# ------------------------------------------------------------------ 采样
def collect_metrics(proc, prev):
    m = dict(prev)
    m["alive"] = 0
    try:
        if proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE:
            with proc.oneshot():
                mi = proc.memory_info()
                m["working_set_bytes"] = int(mi.rss)
                m["private_bytes"] = int(getattr(mi, "private", mi.vms))
                m["handle_count"] = int(proc.num_handles())
                m["thread_count"] = int(proc.num_threads())
                ct = proc.cpu_times()
                m["cpu_total_s"] = float(ct.user + ct.system)
            m["alive"] = 1
    except psutil.Error:
        m["alive"] = 0
    try:
        m["child_count"] = len(proc.children(recursive=False))
    except psutil.Error:
        m["child_count"] = 0
    return m


def sampler_loop(proc, pid, args, rows, stop_ev, writer, logfh, log_path):
    prev = {"working_set_bytes": 0, "private_bytes": 0, "handle_count": 0,
            "thread_count": 0, "cpu_total_s": 0.0, "child_count": 0}
    prev_cpu = None
    prev_t = None
    idx = 1
    next_t = time.perf_counter()
    while not stop_ev.is_set():
        now = time.perf_counter()
        m = collect_metrics(proc, prev)
        if prev_cpu is None:
            m["cpu_pct_delta"] = 0.0
        else:
            dt = max(1e-6, now - prev_t)
            m["cpu_pct_delta"] = round((m["cpu_total_s"] - prev_cpu) / dt * 100.0, 2)
        prev_cpu, prev_t = m["cpu_total_s"], now
        prev.update(m)
        try:
            log_bytes = os.path.getsize(log_path)
        except OSError:
            log_bytes = 0
        row = {
            "sample": idx,
            "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()),
            "phase": PHASE["name"],
            "elapsed_s": round(now - T0, 3),
            "pid": pid,
            "alive": m["alive"],
            "requests_total": STATS["requests"],
            "working_set_bytes": m["working_set_bytes"],
            "private_bytes": m["private_bytes"],
            "handle_count": m["handle_count"],
            "thread_count": m["thread_count"],
            "cpu_total_s": round(m["cpu_total_s"], 3),
            "cpu_pct_delta": m["cpu_pct_delta"],
            "log_bytes": log_bytes,
            "child_count": m["child_count"],
        }
        rows.append(row)
        writer.writerow(row)
        logfh.flush()
        idx += 1
        next_t += args.sample_interval
        wait = next_t - time.perf_counter()
        if wait < 0:
            next_t = time.perf_counter()
        elif stop_ev.wait(wait):
            break


# ------------------------------------------------------------------ 分析
def _mean(vals):
    return sum(vals) / len(vals) if vals else None


def _third(rows, key):
    n = len(rows)
    if n < 6:
        return None
    k = n // 3
    first = _mean([r[key] for r in rows[:k]])
    last = _mean([r[key] for r in rows[-k:]])
    ratio = (last / first) if first else None
    return {"first_third_mean": first, "last_third_mean": last,
            "ratio_last_over_first": ratio, "k_samples": k}


def read_log(path, max_bytes=20 * 1024 * 1024):
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
            data = f.read()
        return data.decode("utf-8", "replace"), True
    except OSError:
        return "", False


def analyze(rows, args, log_path, crash, soak_end):
    soak_rows = [r for r in rows if r["phase"] == "soak"] or rows
    tail_rows = [r for r in rows if r["phase"] == "tail"]
    alive_all = bool(rows) and all(int(r["alive"]) == 1 for r in rows)
    soak_elapsed = soak_rows[-1]["elapsed_s"] if soak_rows else 0.0
    if soak_elapsed >= 30:
        eff_warmup = min(args.warmup, max(5.0, soak_elapsed / 6.0))
    else:
        eff_warmup = max(0.0, soak_elapsed * 0.10)
    base = next((r for r in soak_rows if r["elapsed_s"] >= eff_warmup), soak_rows[0])
    end = soak_rows[-1]
    idle = tail_rows[-1] if tail_rows else None

    win_req = int(end["requests_total"]) - int(base["requests_total"])
    per_k = (win_req / 1000.0) if win_req > 0 else None

    h_delta = int(end["handle_count"]) - int(base["handle_count"])
    h_pct = (100.0 * h_delta / int(base["handle_count"])
             if int(base["handle_count"]) > 0 else None)
    h_per_1000 = (h_pct / per_k) if (h_pct is not None and per_k) else None

    m_delta_mb = (int(end["private_bytes"]) - int(base["private_bytes"])) / MB
    m_per_1000 = (m_delta_mb / per_k) if per_k else None
    ws_delta_mb = (int(end["working_set_bytes"]) - int(base["working_set_bytes"])) / MB
    ws_per_1000 = (ws_delta_mb / per_k) if per_k else None
    t_delta = int(end["thread_count"]) - int(base["thread_count"])

    lat = sorted(STATS["lat"]) or [0.0]

    def pct(p):
        if not STATS["lat"]:
            return None
        i = min(len(lat) - 1, int(round((len(lat) - 1) * p)))
        return round(lat[i] * 1000.0, 2)

    gated_n = sum(v["n"] for v in STATS["by"].values() if v["gated"])
    gated_ok = sum(v["ok"] for v in STATS["by"].values() if v["gated"])
    rate = (gated_ok / gated_n) if gated_n else 0.0

    text, log_ok = read_log(log_path)
    panics = text.count("panicked at")
    stack_overflow = text.count("stack overflow")
    rust_bt = text.count("RUST_BACKTRACE")
    log_errors = sum(1 for ln in text.splitlines()
                     if (" ERROR" in ln or "error:" in ln.lower()))

    checks = []

    def add(name, ok, detail):
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    add("J1_no_crash", alive_all and crash is None,
        "alive_all=%s crash=%s exit_code=%s"
        % (alive_all, crash, soak_end.get("exit_code")))
    add("J2_handle_per_1000", h_per_1000 is not None and h_per_1000 < 5.0,
        "handle_per_1000=%s delta=%d base=%d win_req=%d (limit 5%%)"
        % ("%.4f%%" % h_per_1000 if h_per_1000 is not None else "n/a",
           h_delta, int(base["handle_count"]), win_req))
    add("J3_mem_per_1000_mb", m_per_1000 is not None and m_per_1000 < 5.0,
        "private_per_1000=%s delta=%.3fMB base=%.3fMB win_req=%d (limit 5MB)"
        % ("%.4fMB" % m_per_1000 if m_per_1000 is not None else "n/a",
           m_delta_mb, int(base["private_bytes"]) / MB, win_req))
    add("J4_log_no_panic", panics == 0 and stack_overflow == 0 and rust_bt == 0,
        "panicked_at=%d stack_overflow=%d RUST_BACKTRACE=%d"
        % (panics, stack_overflow, rust_bt))
    add("J5_success_rate", rate >= 0.95,
        "gated_ok=%d gated_n=%d rate=%.4f (limit 0.95)" % (gated_ok, gated_n, rate))

    verdict = all(c["ok"] for c in checks)
    summary = {
        "meta": {
            "script": os.path.abspath(__file__),
            "run_dir": os.path.abspath(args.out),
            "binary": args.binary,
            "binary_sha256_prefix": args.binary_sha256[:16],
            "binary_mtime": args.binary_mtime,
            "pid": args.pid,
            "minutes": args.minutes,
            "sample_interval_s": args.sample_interval,
            "round_period_s": args.round_period,
            "warmup_s": args.warmup,
            "effective_warmup_s": round(eff_warmup, 2),
            "tail_s": args.tail,
            "ports": {"proxy": args.port, "origin": args.origin_port,
                      "echo": args.echo_port},
            "start_utc": args.started_utc,
            "end_utc": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()),
            "soak_elapsed_s": soak_elapsed,
            "total_requests": STATS["requests"],
            "window_requests": win_req,
        },
        "verdict": {
            "soak": "PASS" if verdict else "FAIL",
            "checks": checks,
            "crash": crash,
            "pid_gone": soak_end.get("pid_gone"),
        },
        "base": base,
        "end": end,
        "idle": idle,
        "growth": {
            "handle_delta": h_delta,
            "handle_pct_of_base": h_pct,
            "handle_pct_per_1000": h_per_1000,
            "private_delta_mb": m_delta_mb,
            "private_mb_per_1000": m_per_1000,
            "working_set_delta_mb": ws_delta_mb,
            "working_set_mb_per_1000": ws_per_1000,
            "thread_delta": t_delta,
            "cpu_total_delta_s": round(float(end["cpu_total_s"])
                                       - float(base["cpu_total_s"]), 3),
            "log_bytes_delta": int(end["log_bytes"]) - int(base["log_bytes"]),
        },
        "thirds": {
            "private_bytes": _third(soak_rows, "private_bytes"),
            "working_set_bytes": _third(soak_rows, "working_set_bytes"),
            "handle_count": _third(soak_rows, "handle_count"),
            "thread_count": _third(soak_rows, "thread_count"),
            "requests_total": _third(soak_rows, "requests_total"),
        },
        "latency_ms": {
            "p50": pct(0.50), "p95": pct(0.95), "p99": pct(0.99),
            "max": round(lat[-1] * 1000.0, 2), "n": len(STATS["lat"]),
        },
        "scenarios": STATS["by"],
        "log": {
            "path": os.path.abspath(log_path),
            "readable": log_ok,
            "size_bytes": os.path.getsize(log_path) if os.path.exists(log_path) else 0,
            "panics": panics,
            "stack_overflow": stack_overflow,
            "rust_backtrace": rust_bt,
            "error_lines": log_errors,
        },
        "csv": os.path.abspath(os.path.join(args.out, "samples.csv")),
        "samples": len(rows),
    }
    return summary


# ------------------------------------------------------------------ 进程收尾
def terminate_own(pid):
    """只按本脚本记录的 PID 收进程（含其递归子进程），不做任何按名字匹配。"""
    info = {"pid": pid, "children": [], "terminated": False,
            "killed": False, "verified_gone": False}
    try:
        proc = psutil.Process(pid)
    except psutil.Error as e:
        info["error"] = "psutil-open-failed:%r" % (e,)
        info["verified_gone"] = not psutil.pid_exists(pid)
        return info
    try:
        kids = proc.children(recursive=True)
        for k in kids:
            try:
                info["children"].append({"pid": k.pid, "name": k.name(),
                                         "cmdline": " ".join(k.cmdline())[:300]})
            except psutil.Error:
                info["children"].append({"pid": k.pid, "name": "?",
                                         "cmdline": "?"})
    except psutil.Error:
        kids = []
    try:
        if proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE:
            proc.terminate()
            try:
                proc.wait(10)
            except psutil.TimeoutExpired:
                proc.kill()
                proc.wait(5)
                info["killed"] = True
    except psutil.NoSuchProcess:
        pass
    for k in kids:
        try:
            if k.is_running():
                k.kill()
                k.wait(3)
        except psutil.Error:
            pass
    info["terminated"] = True
    try:
        info["children_gone"] = (all(not psutil.pid_exists(c["pid"])
                                     for c in info["children"])
                                 if info["children"] else True)
    except Exception:  # pragma: no cover
        info["children_gone"] = None
    try:
        info["verified_gone"] = not psutil.pid_exists(pid)
    except Exception:  # pragma: no cover
        info["verified_gone"] = False
    return info


# ------------------------------------------------------------------ 主流程
def parse_args(argv=None):
    ap = argparse.ArgumentParser(
        description="Zen Plus (Rust) 长时压测 + 内存/CPU/句柄采样",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    ap.add_argument("-Minutes", "--minutes", dest="minutes", type=float,
                    default=20.0, metavar="MIN", help="压测时长（分钟），默认 20")
    ap.add_argument("--warmup", type=float, default=60.0,
                    help="基线预热秒数（短跑自动缩到 总时长/6）")
    ap.add_argument("--tail", type=float, default=10.0,
                    help="流量停止后继续静默采样的秒数（看内存是否回落）")
    ap.add_argument("--round-period", type=float, default=0.5,
                    help="每轮目标周期秒（控制 QPS）")
    ap.add_argument("--sample-interval", type=float, default=2.0,
                    help="采样间隔秒")
    ap.add_argument("--port", type=int, default=17951, help="代理端口（固定）")
    ap.add_argument("--origin-port", type=int, default=17952, help="源站端口（固定）")
    ap.add_argument("--echo-port", type=int, default=17953, help="echo 端口（固定）")
    ap.add_argument(
        "--binary",
        default=str(Path(__file__).resolve().parent.parent / "target" / "release" / "zen-plus-rs.exe"),
    )
    ap.add_argument("--out-root",
                    default=os.environ.get("ZEN_SOAK_ROOT", r"E:\zen-smoke"))
    ap.add_argument("-Out", "--out", dest="out", default=None,
                    help="本次运行目录（默认 <out-root>\\soak-<时间戳>）")
    ap.add_argument("--allow-busy-ports", action="store_true",
                    help="调试用：跳过端口占用预检（绑定失败仍会退出）")
    return ap.parse_args(argv)


def port_is_free(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def main(argv=None):
    args = parse_args(argv)

    # ---- 预检：二进制 / 目录 / 端口
    if not os.path.isfile(args.binary):
        print("SOAK=FAIL reason=binary-missing path=%s" % args.binary)
        return 2
    if not args.out:
        ts = time.strftime("%Y%m%d-%H%M%S")
        args.out = os.path.join(args.out_root, "soak-%s" % ts)
    os.makedirs(args.out, exist_ok=True)
    args.started_utc = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime())
    st = os.stat(args.binary)
    args.binary_mtime = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))
    h = hashlib.sha256()
    with open(args.binary, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    args.binary_sha256 = h.hexdigest()

    if not args.allow_busy_ports:
        busy = [(n, p) for n, p in
                (("proxy", args.port), ("origin", args.origin_port),
                 ("echo", args.echo_port)) if not port_is_free(p)]
        if busy:
            print("SOAK=FAIL reason=ports-busy detail=%s" % busy)
            return 2

    cfg_dir = os.path.join(args.out, "cfg")
    data_dir = os.path.join(args.out, "data")
    os.makedirs(cfg_dir, exist_ok=True)
    os.makedirs(data_dir, exist_ok=True)
    cfg = {
        "filter": {
            "filterLists": [],
            # 与 docs/BUGS.md 的语义一致：普通规则不拦导航，$document 才拦
            "myRules": ["||ads.example.com^", "||navblock.example.com^$document"],
            "rules": [],
        },
        "proxy": {"port": args.port, "pacPort": 0, "upstream": {"enabled": False}},
        "certmanager": {"caInstalled": False},
        "updatePolicy": "disabled",
    }
    with open(os.path.join(cfg_dir, "config.json"), "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)

    log_path = os.path.join(args.out, "proxy.log")
    csv_path = os.path.join(args.out, "samples.csv")
    rows = []

    origin = echo = None
    logf = None
    proc = None
    crash = None
    pid = None
    pcreate = None
    soak_end = {}
    sampler = None
    stop_ev = threading.Event()

    print("RUN_DIR=%s" % os.path.abspath(args.out))
    print("BINARY=%s sha256=%s mtime=%s"
          % (args.binary, args.binary_sha256[:16], args.binary_mtime))
    print("PORTS proxy=%d origin=%d echo=%d"
          % (args.port, args.origin_port, args.echo_port))

    csv_fh = open(csv_path, "w", encoding="utf-8", newline="")
    writer = csv.DictWriter(csv_fh, fieldnames=GAUGE_NAMES, lineterminator="\n")
    writer.writeheader()
    csv_fh.flush()

    try:
        origin = start_origin(args.origin_port)
        echo = start_echo(args.echo_port)
        time.sleep(0.2)

        env = dict(os.environ)
        env["ZEN_PLUS_CONFIG_DIR"] = cfg_dir
        env["ZEN_PLUS_DATA_DIR"] = data_dir
        logf = open(log_path, "wb")
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        t_spawn = time.perf_counter()
        proc = subprocess.Popen(
            [args.binary, "--headless", "--port", str(args.port)],
            stdout=logf, stderr=subprocess.STDOUT, env=env,
            creationflags=creationflags)
        pid = proc.pid
        args.pid = pid
        pcreate = psutil.Process(pid).create_time()
        print("PROXY_PID=%d spawn=%.3fs" % (pid, time.perf_counter() - t_spawn))

        ready = False
        deadline = time.perf_counter() + 25.0
        while time.perf_counter() < deadline:
            if proc.poll() is not None:
                break
            try:
                s = socket.create_connection(("127.0.0.1", args.port), timeout=0.3)
                s.close()
                ready = True
                break
            except OSError:
                time.sleep(0.1)
        if not ready:
            tail_txt, _ = read_log(log_path)
            print("SOAK=FAIL reason=proxy-not-ready")
            print(tail_txt[-3000:])
            return 2
        print("READY=1 startup=%.2fs" % (time.perf_counter() - t_spawn))

        global T0
        T0 = time.perf_counter()
        pproc = psutil.Process(pid)
        sampler = threading.Thread(
            target=sampler_loop,
            args=(pproc, pid, args, rows, stop_ev, writer, csv_fh, log_path),
            name="sampler", daemon=True)
        sampler.start()

        # ---- 流量阶段
        PHASE["name"] = "soak"
        total_s = args.minutes * 60.0
        rounds = 0
        next_round = time.perf_counter()
        while True:
            now = time.perf_counter()
            if now - T0 >= total_s:
                break
            if proc.poll() is not None:
                crash = "process-exited-during-soak code=%s" % proc.returncode
                break
            try:
                round_once(args.port, args.origin_port, args.echo_port)
            except Exception as e:  # 单轮异常不该终止压测
                rec("round_exception", False, repr(e), gated=False)
            rounds += 1
            next_round += args.round_period
            wait = next_round - time.perf_counter()
            if wait > 0:
                time.sleep(wait)
            else:
                next_round = time.perf_counter()
            if rounds % 60 == 0:
                print("PROGRESS rounds=%d elapsed=%.0fs req=%d ok=%d fail=%d"
                      % (rounds, time.perf_counter() - T0,
                         STATS["requests"], STATS["ok"], STATS["fail"]))

        soak_elapsed = time.perf_counter() - T0
        if crash is None and proc.poll() is not None:
            crash = "process-exited-at-soak-end code=%s" % proc.returncode

        # ---- 静默尾段：看内存是否回落（区分“分配未释放”与“分配器缓存”）
        if args.tail > 0 and crash is None:
            PHASE["name"] = "tail"
            t_tail = time.perf_counter()
            while time.perf_counter() - t_tail < args.tail:
                time.sleep(0.2)
        PHASE["name"] = "done"
        print("TRAFFIC_DONE rounds=%d soak_elapsed=%.1fs req=%d"
              % (rounds, soak_elapsed, STATS["requests"]))

    finally:
        stop_ev.set()
        if sampler is not None:
            sampler.join(timeout=10)
        csv_fh.close()
        if proc is not None:
            try:
                soak_end["exit_code"] = proc.poll()
                soak_end["dead_on_its_own"] = proc.poll() is not None
            except Exception:  # pragma: no cover
                soak_end["exit_code"] = None
                soak_end["dead_on_its_own"] = False
            try:
                info = terminate_own(pid)
            except Exception as e:  # 收尾异常也必须继续产出报告
                info = {"pid": pid, "children": [], "terminated": False,
                        "killed": False, "verified_gone": False,
                        "error": repr(e)}
            soak_end.update(info)
            soak_end["pid_dead_on_its_own"] = soak_end.get("dead_on_its_own")
            soak_end["pid_gone"] = info["verified_gone"]
            print("PID=%d PID_GONE=%s CHILDREN=%s EXIT_CODE=%s"
                  % (pid, info["verified_gone"], info["children"],
                     soak_end.get("exit_code")))
            # 再复核一次 create_time，避免 PID 复用造成误判
            try:
                if psutil.pid_exists(pid):
                    same = (pcreate is not None
                            and abs(psutil.Process(pid).create_time() - pcreate) < 0.01)
                    soak_end["pid_gone"] = not same
                    print("PID_REUSE_CHECK pid_exists=1 same_create_time=%s" % same)
            except psutil.Error:
                soak_end["pid_gone"] = True
        if logf is not None:
            try:
                logf.close()
            except OSError:
                pass
        if origin is not None:
            try:
                origin.shutdown()
                origin.server_close()
            except Exception:
                pass
        if echo is not None:
            try:
                echo.close()
            except OSError:
                pass

    # ---- 分析 + 落盘
    if not rows:
        print("SOAK=FAIL reason=no-samples")
        return 1
    summary = analyze(rows, args, log_path, crash, soak_end)
    summary["process"] = soak_end
    with open(os.path.join(args.out, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    write_summary_txt(summary, args)
    print_summary(summary)
    return 0 if summary["verdict"]["soak"] == "PASS" else 1


def write_summary_txt(s, args):
    g = s["growth"]
    b, e = s["base"], s["end"]
    t = s["thirds"]

    def opt(val, fmt="%.4f"):
        return (fmt % val) if val is not None else "n/a"

    lines = [
        "# SOAK summary (key=value)",
        "run_dir=%s" % s["meta"]["run_dir"],
        "binary=%s" % s["meta"]["binary"],
        "binary_sha256=%s" % args.binary_sha256,
        "pid=%s" % s["meta"]["pid"],
        "pid_gone=%s" % s["verdict"]["pid_gone"],
        "start_utc=%s" % s["meta"]["start_utc"],
        "end_utc=%s" % s["meta"]["end_utc"],
        "soak_elapsed_s=%s" % round(s["meta"]["soak_elapsed_s"], 2),
        "total_requests=%s" % s["meta"]["total_requests"],
        "window_requests=%s" % s["meta"]["window_requests"],
        "effective_warmup_s=%s" % s["meta"]["effective_warmup_s"],
        "base_elapsed_s=%s" % b["elapsed_s"],
        "end_elapsed_s=%s" % e["elapsed_s"],
        "base_private_bytes=%s" % b["private_bytes"],
        "end_private_bytes=%s" % e["private_bytes"],
        "idle_private_bytes=%s"
        % (s["idle"]["private_bytes"] if s["idle"] else "n/a"),
        "base_working_set_bytes=%s" % b["working_set_bytes"],
        "end_working_set_bytes=%s" % e["working_set_bytes"],
        "idle_working_set_bytes=%s"
        % (s["idle"]["working_set_bytes"] if s["idle"] else "n/a"),
        "base_handle_count=%s" % b["handle_count"],
        "end_handle_count=%s" % e["handle_count"],
        "base_thread_count=%s" % b["thread_count"],
        "end_thread_count=%s" % e["thread_count"],
        "idle_handle_count=%s"
        % (s["idle"]["handle_count"] if s["idle"] else "n/a"),
        "handle_delta=%s" % g["handle_delta"],
        "handle_pct_of_base=%s" % opt(g["handle_pct_of_base"]),
        "handle_pct_per_1000=%s" % opt(g["handle_pct_per_1000"]),
        "private_delta_mb=%.3f" % g["private_delta_mb"],
        "private_mb_per_1000=%s" % opt(g["private_mb_per_1000"]),
        "working_set_delta_mb=%.3f" % g["working_set_delta_mb"],
        "working_set_mb_per_1000=%s" % opt(g["working_set_mb_per_1000"]),
        "thread_delta=%s" % g["thread_delta"],
        "cpu_total_delta_s=%.2f" % g["cpu_total_delta_s"],
        "log_bytes_delta=%s" % g["log_bytes_delta"],
        "third_private_ratio=%s"
        % opt(t["private_bytes"]["ratio_last_over_first"], "%.4f")
        if t["private_bytes"] and t["private_bytes"]["ratio_last_over_first"] else
        "third_private_ratio=n/a",
        "third_handle_ratio=%s"
        % opt(t["handle_count"]["ratio_last_over_first"], "%.4f")
        if t["handle_count"] and t["handle_count"]["ratio_last_over_first"] else
        "third_handle_ratio=n/a",
        "third_thread_ratio=%s"
        % opt(t["thread_count"]["ratio_last_over_first"], "%.4f")
        if t["thread_count"] and t["thread_count"]["ratio_last_over_first"] else
        "third_thread_ratio=n/a",
        "lat_p50_ms=%s" % s["latency_ms"]["p50"],
        "lat_p95_ms=%s" % s["latency_ms"]["p95"],
        "lat_p99_ms=%s" % s["latency_ms"]["p99"],
        "lat_max_ms=%s" % s["latency_ms"]["max"],
        "lat_n=%s" % s["latency_ms"]["n"],
        "log_size_bytes=%s" % s["log"]["size_bytes"],
        "log_panics=%s" % s["log"]["panics"],
        "log_error_lines=%s" % s["log"]["error_lines"],
        "samples=%s" % s["samples"],
        "csv=%s" % s["csv"],
    ]
    for c in s["verdict"]["checks"]:
        lines.append("check_%s=%s" % (c["name"], "PASS" if c["ok"] else "FAIL"))
    lines.append("SOAK=%s" % s["verdict"]["soak"])
    with open(os.path.join(s["meta"]["run_dir"], "summary.txt"), "w",
              encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
        f.flush()
        os.fsync(f.fileno())


def print_summary(s):
    b, e, i = s["base"], s["end"], s["idle"]
    g = s["growth"]
    t = s["thirds"]

    def show(rows, tag):
        print("%-5s elapsed=%7.1fs ws=%8.2fMB private=%8.2fMB handles=%4d "
              "threads=%3d req=%d cpu=%.2fs"
              % (tag, float(rows["elapsed_s"]),
                 int(rows["working_set_bytes"]) / MB,
                 int(rows["private_bytes"]) / MB,
                 int(rows["handle_count"]), int(rows["thread_count"]),
                 int(rows["requests_total"]), float(rows["cpu_total_s"])))

    def opt(val, fmt="%.3f"):
        return (fmt % val) if val is not None else "n/a"

    print("\n==== SOAK SUMMARY ====")
    print("run_dir=%s" % s["meta"]["run_dir"])
    print("request: total=%d window=%d (excludes first %.1fs warmup)"
          % (s["meta"]["total_requests"], s["meta"]["window_requests"],
             s["meta"]["effective_warmup_s"]))
    show(b, "BASE")
    show(e, "END")
    if i:
        show(i, "IDLE")
    print("growth per 1000 req: handles=%s%% private=%sMB working_set=%sMB"
          % (opt(g["handle_pct_per_1000"]), opt(g["private_mb_per_1000"]),
             opt(g["working_set_mb_per_1000"])))
    print("delta: private=%.2fMB working_set=%.2fMB handles=%d threads=%d cpu=%.1fs"
          % (g["private_delta_mb"], g["working_set_delta_mb"], g["handle_delta"],
             g["thread_delta"], g["cpu_total_delta_s"]))
    for key in ("private_bytes", "handle_count", "thread_count"):
        v = t[key]
        if v:
            div = MB if key.endswith("_bytes") else 1.0
            print("thirds %-18s first=%.2f last=%.2f ratio=%.4f"
                  % (key, v["first_third_mean"] / div,
                     v["last_third_mean"] / div,
                     v["ratio_last_over_first"] or 0))
    print("latency p50/p95/p99/max = %.1f/%.1f/%.1f/%.1f ms (n=%d)"
          % (s["latency_ms"]["p50"] or 0, s["latency_ms"]["p95"] or 0,
             s["latency_ms"]["p99"] or 0, s["latency_ms"]["max"],
             s["latency_ms"]["n"]))
    print("scenarios:")
    for name, v in s["scenarios"].items():
        print("  %-18s n=%-6d ok=%-6d fail=%-4d gated=%s"
              % (name, v["n"], v["ok"], v["fail"], v["gated"]))
        for f in v["fails"]:
            print("      first-fail: %s" % f)
    print("log: size=%d panics=%d stack_overflow=%d errors=%d"
          % (s["log"]["size_bytes"], s["log"]["panics"],
             s["log"]["stack_overflow"], s["log"]["error_lines"]))
    print("checks:")
    for c in s["verdict"]["checks"]:
        print("  %-22s %s  %s"
              % (c["name"], "PASS" if c["ok"] else "FAIL", c["detail"]))
    print("csv=%s" % s["csv"])
    print("summary=%s" % os.path.join(s["meta"]["run_dir"], "summary.json"))
    print("SOAK=%s" % s["verdict"]["soak"])


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("SOAK=FAIL reason=interrupted-by-user")
        raise SystemExit(130)
    except Exception:
        import traceback
        traceback.print_exc()
        print("SOAK=FAIL reason=collector-crashed")
        raise SystemExit(1)
