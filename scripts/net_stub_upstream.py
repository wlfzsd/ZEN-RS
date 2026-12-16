# theme=net-regress status=active date=2026-12-11
# 上游形态本地桩：一个脚本三种形态，供"上游 https / socks5"10 次 CONNECT 实测使用。
#   1) http  : 明文 HTTP CONNECT 转发代理（同时兼容 absolute-form GET，便于 Go 镜像腿对照取上游）
#   2) https : 同 1，但先在本端做 TLS 服务端（自签证书；Rust 侧用 upstream.tls.insecure=true 接受）
#   3) socks5: RFC 1928 CONNECT（无认证），逐条记录握手/连接结果
# 每个 CONNECT 都写一行结构化日志（时间/形态/目标/结果/耗时），供统计成功率与失败原因。
#
# 用法：
#   python net_stub_upstream.py <http|https|socks5> <port> <log_path> [cert.pem key.pem]
# 输出：log_path（每行一条 JSON）；同时 stdout 打印同样的行
import io
import json
import os
import socket
import ssl
import struct
import sys
import threading
import time

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace", line_buffering=True)

LOG_LOCK = threading.Lock()


def log(path, rec):
    rec["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    line = json.dumps(rec, ensure_ascii=False)
    with LOG_LOCK:
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    print(line)


def read_head(sock, limit=65536):
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            return buf
        buf += chunk
        if len(buf) > limit:
            return buf
    return buf


def relay(a, b):
    try:
        while True:
            r, _, _ = __import__("select").select([a, b], [], [], 30)
            if not r:
                continue
            for s in r:
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except (OSError, ValueError):
        return


def handle_http_connect(conn, kind, log_path):
    """读请求头；CONNECT → 建隧道；absolute-form GET → 改写成 origin-form 并中继响应。"""
    t0 = time.monotonic()
    head = read_head(conn)
    if not head:
        log(log_path, {"kind": kind, "event": "empty_request", "ok": False, "reason": "client closed"})
        return
    lines = head.split(b"\r\n")
    request_line = lines[0].decode("latin-1")
    if request_line.startswith("CONNECT"):
        try:
            target = request_line.split()[1]
            host, port = target.rsplit(":", 1)
            port = int(port)
        except (IndexError, ValueError):
            log(log_path, {"kind": kind, "event": "bad_connect", "ok": False, "line": request_line})
            conn.close()
            return
        try:
            up = socket.create_connection((host, port), timeout=15)
        except OSError as e:
            log(log_path, {"kind": kind, "event": "connect", "ok": False, "target": target,
                           "reason": "%s: %s" % (type(e).__name__, e),
                           "ms": round((time.monotonic() - t0) * 1000.0, 1)})
            try:
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
            conn.close()
            return
        conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        log(log_path, {"kind": kind, "event": "connect", "ok": True, "target": target,
                       "ms": round((time.monotonic() - t0) * 1000.0, 1)})
        relay(conn, up)
        for s in (conn, up):
            try:
                s.close()
            except OSError:
                pass
        return

    # absolute-form（http 目标经上游转发）：GET http://host:port/path HTTP/1.1 → origin-form
    try:
        parts = request_line.split()
        url = parts[1]
        scheme, _, rest = url.partition("://")
        hostport, _, path = rest.partition("/")
        host, _, port_s = hostport.partition(":")
        port = int(port_s or 80)
        origin_line = "%s /%s %s" % (parts[0], path, parts[2])
        new_lines = [origin_line] + [ln for ln in lines[1:] if not ln.lower().startswith(b"proxy-")]
        up = socket.create_connection((host, port), timeout=15)
        up.sendall(b"\r\n".join(new_lines))
        log(log_path, {"kind": kind, "event": "forward", "ok": True, "target": hostport,
                       "ms": round((time.monotonic() - t0) * 1000.0, 1)})
        relay(conn, up)
        for s in (conn, up):
            try:
                s.close()
            except OSError:
                pass
    except Exception as e:
        log(log_path, {"kind": kind, "event": "forward", "ok": False,
                       "reason": "%s: %s" % (type(e).__name__, e), "line": request_line})
        try:
            conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        except OSError:
            pass
        conn.close()


def handle_socks5(conn, log_path):
    t0 = time.monotonic()
    try:
        hdr = conn.recv(2)
        if len(hdr) < 2 or hdr[0] != 5:
            log(log_path, {"kind": "socks5", "event": "greeting", "ok": False, "reason": "bad version"})
            conn.close()
            return
        nmethods = hdr[1]
        methods = conn.recv(nmethods) if nmethods else b""
        conn.sendall(b"\x05\x00")  # no auth
        req = b""
        while len(req) < 4:
            chunk = conn.recv(4 - len(req))
            if not chunk:
                raise OSError("client closed during request header")
            req += chunk
        ver, cmd, _rsv, atyp = req
        if ver != 5 or cmd != 1:
            conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")  # command not supported
            log(log_path, {"kind": "socks5", "event": "request", "ok": False,
                           "reason": "unsupported cmd=%d ver=%d" % (cmd, ver)})
            conn.close()
            return
        if atyp == 1:
            addr = conn.recv(4)
            host = ".".join(str(b) for b in addr)
        elif atyp == 3:
            ln = conn.recv(1)[0]
            host = conn.recv(ln).decode("latin-1")
        elif atyp == 4:
            addr = conn.recv(16)
            host = ":".join("%02x" % b for b in [addr[i] for i in range(0, 16, 2)])
        else:
            log(log_path, {"kind": "socks5", "event": "request", "ok": False, "reason": "bad atyp %d" % atyp})
            conn.close()
            return
        port = struct.unpack("!H", conn.recv(2))[0]
        try:
            up = socket.create_connection((host, port), timeout=15)
        except OSError as e:
            conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")  # connection refused
            log(log_path, {"kind": "socks5", "event": "connect", "ok": False, "target": "%s:%d" % (host, port),
                           "reason": "%s: %s" % (type(e).__name__, e),
                           "ms": round((time.monotonic() - t0) * 1000.0, 1)})
            conn.close()
            return
        conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        log(log_path, {"kind": "socks5", "event": "connect", "ok": True, "target": "%s:%d" % (host, port),
                       "ms": round((time.monotonic() - t0) * 1000.0, 1)})
        relay(conn, up)
        for s in (conn, up):
            try:
                s.close()
            except OSError:
                pass
    except Exception as e:
        log(log_path, {"kind": "socks5", "event": "error", "ok": False,
                       "reason": "%s: %s" % (type(e).__name__, e)})
        try:
            conn.close()
        except OSError:
            pass


def main():
    kind = sys.argv[1]
    port = int(sys.argv[2])
    log_path = sys.argv[3]
    ssl_ctx = None
    if kind == "https":
        cert, key = sys.argv[4], sys.argv[5]
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(cert, key)
        # 上游只服务 CONNECT，不需要 ALPN；显式拒掉非 TLS 连接即可
    if os.path.exists(log_path):
        os.truncate(log_path, 0)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    print(json.dumps({"event": "stub_listening", "kind": kind, "port": port, "log": log_path}))

    def worker(conn):
        if ssl_ctx is not None:
            try:
                conn = ssl_ctx.wrap_socket(conn, server_side=True)
            except (ssl.SSLError, OSError) as e:
                log(log_path, {"kind": kind, "event": "tls_handshake", "ok": False,
                               "reason": "%s: %s" % (type(e).__name__, e)})
                try:
                    conn.close()
                except OSError:
                    pass
                return
        if kind in ("http", "https"):
            handle_http_connect(conn, kind, log_path)
        else:
            handle_socks5(conn, log_path)

    while True:
        try:
            conn, _addr = srv.accept()
        except OSError:
            break
        threading.Thread(target=worker, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
