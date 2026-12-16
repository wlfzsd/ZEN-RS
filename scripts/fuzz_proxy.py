# theme=rust-port status=active date=2026-12-09
"""
fuzz_proxy.py — 代理协议层「野蛮输入」端到端验证（打真进程，不是单元测试）。

目的：用户要求「深度验证源码是否有 bug、并且验证这些 bug 是不是真的」。
静态读代码只能给出「疑似」；本脚本把真实字节流打给真实进程，让结论变成
「可复现」或「被证伪」。

覆盖：
  1. 畸形请求行/头（垃圾行、只 LF、超长头、超长 URL、重复 Content-Length、
     NUL 字节、HTTP/1.0 无 Host）
  2. 分帧与流水线（chunked 响应、两连发、HEAD 无体、300KB 大响应）
  3. CONNECT 隧道（正常、非 443、被拦域名、端口越界、空目标）
  4. 拦截语义（拦子资源 204 / 拦导航 403＋拦截页 / $image 只拦图片）
  5. 慢速滴入（验证读超时生效、不挂死）
  6. 稳定性（每步后进程存活、日志无 panic、可正常终止）

用法：
python fuzz_proxy.py --binary target\\release\\zen-plus-rs.exe --out zen-fuzz\\run1
退出码：0 全过 / 1 有 FAIL
"""

import argparse
import io
import json
import os
import socket
import subprocess
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace', line_buffering=True)
RESULTS = []
START = time.time()


OUT_DIR = None


def rec(name, expect, got, ok, note="", raw_bytes=None):
    RESULTS.append({
        "case": name, "expect": expect, "got": got, "pass": bool(ok), "note": note,
        "t": round(time.time() - START, 3),
    })
    flag = "PASS" if ok else "FAIL"
    print(f"[{flag}] {name}\n        期望: {expect}\n        实际: {got}" + (f"\n        备注: {note}" if note else ""))
    if not ok and raw_bytes is not None and OUT_DIR:
        safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in name)
        path = os.path.join(OUT_DIR, f"fail-{safe}.bin")
        try:
            with open(path, "wb") as f:
                f.write(raw_bytes)
            shown = raw_bytes[:400].decode("latin-1").replace("\r\n", "\\r\\n")
            print(f"        原始响应对照: {path}\n        {shown}")
        except OSError as e:
            print(f"        写原始响应失败: {e}")
    return ok


# ---------------------------------------------------------------- 本地源站
class OriginHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        raw_body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw_body)))
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw_body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/page.html":
            self._send(200, "<html><head><title>t</title></head><body>page</body></html>")
        elif p == "/ad.js":
            self._send(200, "var ad=1;", "application/javascript")
        elif p == "/redir":
            self._send(302, "redirect", extra=[("Location", "/page.html?track=1")])
        elif p == "/chunked":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (b"hello ", b"chunked ", b"world"):
                self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        elif p == "/big":
            self._send(200, "x" * 300000, "text/plain")
        else:
            self._send(200, "<html><body>ok</body></html>")

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "5")
        self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        self._send(200, "posted:%d" % len(body), "text/plain")


def start_origin(port):
    srv = ThreadingHTTPServer(("127.0.0.1", port), OriginHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def start_echo(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(16)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=_echo, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def _echo(c):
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


# ---------------------------------------------------------------- 原始套接字工具
def raw(port, payload, read_timeout=5.0, read_all=False):
    """发原始字节，返回 (收到的全部字节, 是否读超时, 耗时秒)。"""
    t0 = time.time()
    s = socket.create_connection(("127.0.0.1", port), timeout=read_timeout)
    s.settimeout(read_timeout)
    try:
        s.sendall(payload)
        buf = b""
        timed_out = False
        while True:
            try:
                d = s.recv(65536)
            except socket.timeout:
                timed_out = True
                break
            except OSError:
                break
            if not d:
                break
            buf += d
            if not read_all and b"\r\n\r\n" in buf:
                head, _, body = buf.partition(b"\r\n\r\n")
                cl = 0
                for line in head.split(b"\r\n")[1:]:
                    if line.lower().startswith(b"content-length:"):
                        try:
                            cl = int(line.split(b":", 1)[1].strip())
                        except ValueError:
                            cl = 0
                if len(body) >= cl:
                    break
        return buf, timed_out, round(time.time() - t0, 3)
    finally:
        try:
            s.close()
        except OSError:
            pass


def first_line(buf):
    return buf.split(b"\r\n", 1)[0].decode("latin-1") if buf else "(空)"


def status_of(buf):
    parts = first_line(buf).split(" ")
    if len(parts) >= 2 and parts[1].isdigit():
        return int(parts[1])
    return None


def headers_of(buf):
    head = buf.split(b"\r\n\r\n", 1)[0]
    out = {}
    for line in head.split(b"\r\n")[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            out.setdefault(k.strip().lower().decode("latin-1"), []).append(v.strip().decode("latin-1"))
    return out


# ---------------------------------------------------------------- 主流程
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--port", type=int, default=17901)
    ap.add_argument("--origin-port", type=int, default=17902)
    ap.add_argument("--echo-port", type=int, default=17903)
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    global OUT_DIR
    OUT_DIR = args.out
    cfg_dir = os.path.join(args.out, "cfg")
    data_dir = os.path.join(args.out, "data")
    os.makedirs(cfg_dir, exist_ok=True)
    os.makedirs(data_dir, exist_ok=True)

    # 配置字段以 zen-core/src/config.rs 为准：filter.filterLists / filter.myRules /
    # proxy.port / proxy.pacPort。写错字段会被 serde 静默忽略——第一版把自定义规则写成
    # "customRules"，结果规则根本没装载，拦截用例全变成 502（对照 2026-12-09 实测）。
    cfg = {
        "filter": {
            "filterLists": [],
            "myRules": [
                "||ads.example.com^",
                "||tracker.example.com^$image",
                "||nav.example.com^",
                "||navblock.example.com^$document",
                "/ad-banner.gif",
            ],
            "rules": [],
        },
        "proxy": {"port": args.port, "pacPort": 0, "upstream": {"enabled": False}},
        "certmanager": {"caInstalled": False},
        "updatePolicy": "disabled",
    }
    with open(os.path.join(cfg_dir, "config.json"), "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)

    start_origin(args.origin_port)
    start_echo(args.echo_port)
    time.sleep(0.3)

    env = dict(os.environ)
    env["ZEN_PLUS_CONFIG_DIR"] = cfg_dir
    env["ZEN_PLUS_DATA_DIR"] = data_dir
    log_path = os.path.join(args.out, "proxy.log")
    logf = open(log_path, "wb")
    proc = subprocess.Popen([args.binary, "--headless", "--port", str(args.port)],
                            stdout=logf, stderr=subprocess.STDOUT, env=env)
    print(f"proxy pid={proc.pid} log={log_path}")

    def alive():
        return proc.poll() is None

    ready = False
    for _ in range(200):
        if proc.poll() is not None:
            break
        try:
            s = socket.create_connection(("127.0.0.1", args.port), timeout=0.3)
            s.close()
            ready = True
            break
        except OSError:
            time.sleep(0.1)
    rec("P00 代理端口就绪", f"127.0.0.1:{args.port} 可连接", f"ready={ready} alive={alive()}", ready)
    if not ready:
        try:
            with open(log_path, "rb") as f:
                print(f.read().decode("utf-8", "replace")[-3000:])
        except OSError:
            pass
        proc.kill()
        return 1

    P, O, E = args.port, args.origin_port, args.echo_port

    # ---- 1. 畸形请求行/头 ----
    buf, to, _ = raw(P, b"GARBAGE\r\n\r\n")
    st = status_of(buf)
    rec("E01 垃圾请求行", "4xx（不崩、不挂）", f"{first_line(buf)} timed_out={to}",
        st is not None and 400 <= st < 500 and alive(), raw_bytes=buf)

    buf, to, _ = raw(P, b"GET / HTTP/1.1\r\n\r\n")
    st = status_of(buf)
    rec("E02 origin-form 无 Host", "400", f"{first_line(buf)} timed_out={to}", st == 400 and alive(), raw_bytes=buf)

    buf, to, _ = raw(P, b"GET http://127.0.0.1:%d/page.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n" % O)
    rec("E03 正常绝对 URI", "200", f"{first_line(buf)}", status_of(buf) == 200)

    buf, to, _ = raw(P, b"GET http://127.0.0.1:%d/page.html HTTP/1.1\nHost: x\n\n" % O)
    st = status_of(buf)
    rec("E04 仅 LF 换行", "200 或 400（不得崩）", f"{first_line(buf)} alive={alive()}", st in (200, 400) and alive(), raw_bytes=buf)

    long_hdr = b"X-Big: " + b"a" * 32768 + b"\r\n"
    buf, to, _ = raw(P, (b"GET http://127.0.0.1:%d/page.html HTTP/1.1\r\nHost: x\r\n" % O) + long_hdr + b"\r\n")
    st = status_of(buf)
    rec("E05 32KB 超长头", "4xx（或 200，不得崩/挂）", f"{first_line(buf)} timed_out={to} alive={alive()}",
        (st is not None and st < 500) and alive(), raw_bytes=buf)

    buf, to, _ = raw(P, b"GET http://127.0.0.1:%d/%s HTTP/1.1\r\nHost: x\r\n\r\n" % (O, b"a" * 16384))
    st = status_of(buf)
    rec("E06 16KB 超长 URL", "4xx 或 200（不得 5xx/崩）", f"{first_line(buf)} timed_out={to} alive={alive()}",
        (st is not None and st < 500) and alive(), raw_bytes=buf)

    buf, to, _ = raw(P, b"GET http://127.0.0.1:%d/a\x00b HTTP/1.1\r\nHost: x\r\n\r\n" % O)
    st = status_of(buf)
    rec("E07 路径含 NUL", "400/404（不得崩）", f"{first_line(buf)} alive={alive()}",
        st is not None and st < 500 and alive())

    payload = (b"POST http://127.0.0.1:%d/post HTTP/1.1\r\nHost: x\r\n" % O) + \
              b"Content-Length: 3\r\nContent-Length: 6\r\n\r\nabcdef"
    buf, to, _ = raw(P, payload)
    st = status_of(buf)
    rec("E08 重复 Content-Length", "400（拒绝走私）", f"{first_line(buf)} alive={alive()}",
        st == 400 and alive(), note="返回 200 则存在请求走私风险")

    payload = (b"GET http://127.0.0.1:%d/page.html HTTP/1.1\r\nHost: x\r\n" % O) + \
              b"X-Inject: a\r\nContent-Length: 0\r\n\r\n"
    buf, to, _ = raw(P, payload, read_all=True)
    n_resp = buf.count(b"HTTP/1.1 ")
    rec("E09 单请求单响应", "响应数=1", f"count={n_resp} first={first_line(buf)}", n_resp == 1)

    payload = (b"GET http://127.0.0.1:%d/page.html HTTP/1.1\r\nHost: x\r\n\r\n" % O) + \
              (b"GET http://127.0.0.1:%d/page.html HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n" % O)
    buf, to, _ = raw(P, payload, read_all=True)
    n_resp = buf.count(b"HTTP/1.1 ")
    rec("E10 流水线两请求", "2 个响应", f"count={n_resp}", n_resp == 2)

    buf, to, _ = raw(P, b"GET http://127.0.0.1:%d/page.html HTTP/1.0\r\n\r\n" % O)
    rec("E11 HTTP/1.0 绝对 URI", "200", f"{first_line(buf)}", status_of(buf) == 200)

    buf, to, _ = raw(P, b"GET http://127.0.0.1:%d/chunked HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n" % O,
                     read_all=True)
    # 透传是按原样转发的（chunked 帧保留），所以断言要把 chunk 帧拼起来再比内容，
    # 不能直接搜连写字符串——第一版就错在这里（响应其实是对的）。
    body_raw = buf.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in buf else b""
    decoded = b""
    rest = body_raw
    while rest:
        line, _, rest = rest.partition(b"\r\n")
        try:
            size = int(line.strip().split(b";")[0], 16)
        except ValueError:
            decoded = b"<chunk-size-parse-failed>"
            break
        if size == 0:
            break
        decoded += rest[:size]
        rest = rest[size:]
        if rest.startswith(b"\r\n"):
            rest = rest[2:]
    ok = b"hello chunked world" in decoded
    rec("E12 chunked 响应透传", "解帧后正文含 'hello chunked world'", f"len={len(buf)} decoded={decoded!r}", ok, raw_bytes=buf)

    buf, to, _ = raw(P, b"HEAD http://127.0.0.1:%d/page.html HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n" % O,
                     read_all=True)
    body = buf.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in buf else b""
    st = status_of(buf)
    rec("E13 HEAD 无响应体", "200 且 body=0 字节", f"status={st} body_len={len(body)}", st == 200 and len(body) == 0, raw_bytes=buf)

    buf, to, _ = raw(P, b"GET http://127.0.0.1:%d/big HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n" % O,
                     read_all=True, read_timeout=20)
    cl = headers_of(buf).get("content-length", ["0"])[0]
    rec("E14 300KB 响应完整", "Content-Length=300000 且实收>=300000", f"cl={cl} got={len(buf)}",
        cl == "300000" and len(buf) >= 300000, raw_bytes=buf)

    # ---- 2. 拦截语义 ----
    buf, to, _ = raw(P, b"GET http://ads.example.com/ad.js HTTP/1.1\r\nHost: ads.example.com\r\n\r\n")
    rec("E15 拦截子资源", "204", f"{first_line(buf)}", status_of(buf) == 204, raw_bytes=buf)

    # 语义以 Go 为准（docs/BUGS.md BUG-13）：普通规则**不拦**用户导航，只有带 $document
    # 的规则才拦；所以这里分两档测。
    nav_hdrs = (b"Sec-Fetch-Dest: document\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-User: ?1\r\n")
    buf, to, _ = raw(P, (b"GET http://nav.example.com/ HTTP/1.1\r\nHost: nav.example.com\r\n" + nav_hdrs + b"\r\n"))
    st = status_of(buf)
    rec("E16a 普通规则不拦用户导航（Go 语义）", "不是 403 拦截页（本例为 502 透传失败）",
        f"{first_line(buf)}", st != 403, raw_bytes=buf)

    buf, to, _ = raw(P, (b"GET http://navblock.example.com/ HTTP/1.1\r\nHost: navblock.example.com\r\n" + nav_hdrs + b"\r\n"))
    st = status_of(buf)
    ct = headers_of(buf).get("content-type", [""])[0]
    rec("E16b $document 规则拦用户导航", "403 且 Content-Type 含 html", f"{first_line(buf)} ct={ct}",
        st == 403 and "html" in ct.lower(), raw_bytes=buf)

    buf, to, _ = raw(P, b"GET http://tracker.example.com/x.png HTTP/1.1\r\nHost: tracker.example.com\r\n\r\n")
    rec("E17 $image 拦图片", "204", f"{first_line(buf)}", status_of(buf) == 204, raw_bytes=buf)

    buf, to, _ = raw(P, b"GET http://tracker.example.com/x.js HTTP/1.1\r\nHost: tracker.example.com\r\n\r\n")
    rec("E18 $image 不拦脚本", "非 204", f"{first_line(buf)}", status_of(buf) != 204, raw_bytes=buf)

    # ---- 3. CONNECT / 隧道 ----
    buf, to, _ = raw(P, b"CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % (E, E))
    rec("E19 CONNECT 非 443 端口直通", "200 Connection Established", f"{first_line(buf)}", status_of(buf) == 200)

    buf, to, _ = raw(P, b"CONNECT ads.example.com:443 HTTP/1.1\r\nHost: ads.example.com:443\r\n\r\n")
    rec("E20 CONNECT 被拦域名", "403 或 204", f"{first_line(buf)}", status_of(buf) in (403, 204), raw_bytes=buf)

    buf, to, _ = raw(P, b"CONNECT 127.0.0.1:99999 HTTP/1.1\r\nHost: x\r\n\r\n")
    st = status_of(buf)
    rec("E21 CONNECT 端口越界", "400（不得崩）", f"{first_line(buf)} alive={alive()}", st == 400 and alive(), raw_bytes=buf)

    buf, to, _ = raw(P, b"CONNECT \r\n\r\n")
    st = status_of(buf)
    rec("E22 CONNECT 空目标", "400（不得崩）", f"{first_line(buf)} alive={alive()}", st == 400 and alive(), raw_bytes=buf)

    # ---- 4. 慢速滴入 ----
    t0 = time.time()
    s = socket.create_connection(("127.0.0.1", P), timeout=30)
    s.settimeout(30)
    payload = b"GET http://127.0.0.1:%d/page.html HTTP/1.1\r\nHost: x\r\n\r\n" % O
    closed = False
    try:
        for b in payload[:20]:
            s.sendall(bytes([b]))
            time.sleep(0.25)
        try:
            closed = (s.recv(100) == b"")
        except socket.timeout:
            closed = False
        except OSError:
            closed = True
    except OSError:
        closed = True
    finally:
        try:
            s.close()
        except OSError:
            pass
    el = round(time.time() - t0, 2)
    rec("E23 慢速滴入被收口", "连接关闭或 ≤30s 内响应（说明有读超时）",
        f"closed={closed} elapsed={el}s alive={alive()}", (closed or el < 25) and alive())

    # ---- 5. 稳定性 ----
    buf, to, _ = raw(P, b"GET http://127.0.0.1:%d/page.html HTTP/1.1\r\nHost: x\r\n\r\n" % O)
    st = status_of(buf)
    rec("E24 野蛮输入后仍正常服务", "200", f"{first_line(buf)} alive={alive()}", st == 200 and alive())

    try:
        with open(log_path, "rb") as f:
            log_txt = f.read().decode("utf-8", "replace")
    except OSError:
        log_txt = ""
    panics = log_txt.count("panicked at")
    rec("E25 日志无 panic", "'panicked at' 出现 0 次", f"count={panics}", panics == 0,
        note="出现 panic 说明有未捕获的越界/unwrap")

    try:
        proc.terminate()
        proc.wait(timeout=10)
    except Exception:
        proc.kill()
    rec("E26 进程可正常终止", "已退出", f"returncode={proc.returncode}", proc.poll() is not None)

    logf.close()
    fails = [r for r in RESULTS if not r["pass"]]
    report = {"binary": args.binary, "total": len(RESULTS), "fail": len(fails), "results": RESULTS}
    with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"\n==== FUZZ total={len(RESULTS)} fail={len(fails)} ====")
    for r in fails:
        print(f"  FAIL {r['case']} 期望={r['expect']} 实际={r['got']}")
    return 0 if not fails else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc()
        sys.exit(2)
