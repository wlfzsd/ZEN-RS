# theme=net-regress status=active date=2026-12-11
# h2 出站帧级探针：用**手工拼帧**的入站 h2 客户端（自定义 SETTINGS 六值/连接窗口增量/伪头序/
# 常规头序/HEADERS PRIORITY 字段），经 CONNECT 代理或直连打到一个会回显"收到的帧"的源站
# （tls.peet.ws/api/all），把回显解析成六项对照数据。
#
# 为什么不用现成的 python h2 客户端：hyper-h2 的 send_headers 不支持在 HEADERS 帧里带
# PRIORITY 字段（只能另发 PRIORITY 帧），而本轮要验的第 5 项正是"HEADERS 上的优先级字段是否被镜像"。
# 所以这里自己拼 HEADERS 帧（flags 0x20 + 5 字节优先级前缀），HPACK 块用 hpack.Encoder 生成。
#
# 用法：
#   python net_h2_frame_probe.py <proxy_host:port|direct> <https_url> <out_dir> <tag> [normal|priority]
# 输出：<out_dir>/<tag>.json —— 六项解析结果 + 原始回显摘要
#       <out_dir>/<tag>.body —— 源站回显原文
# 退出码：0=HTTP 200 且六项全真；2=HTTP 非 200 或六项未全真；3=异常（err 字段给出原因）
import io
import json
import os
import socket
import ssl
import struct
import sys
import time

import hpack  # hyper-h2 4.4.1 不再暴露 h2.hpack（实测 ModuleNotFoundError）；独立包 hpack 4.2.0 提供 Encoder/Decoder

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace", line_buffering=True)

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

# 入站客户端自己"声明"的六值（顺序即线上顺序，出站应逐值+逐序镜像）
SETTINGS_SIX = [
    (0x01, 8192),      # HEADER_TABLE_SIZE
    (0x02, 0),         # ENABLE_PUSH
    (0x03, 77),        # MAX_CONCURRENT_STREAMS
    (0x04, 1048576),   # INITIAL_WINDOW_SIZE
    (0x05, 32768),     # MAX_FRAME_SIZE
    (0x06, 16384),     # MAX_HEADER_LIST_SIZE
]
CONN_WINDOW_INCREMENT = 65535

# 入站头序（伪头与常规头各一组，出站应保持同一顺序）
PSEUDO_ORDER = [(":method", "GET"), (":authority", "{host}"), (":scheme", "https"), (":path", "{path}")]
FIELD_ORDER = [
    ("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
    ("accept", "*/*"),
]
# HEADERS PRIORITY 字段（priority 模式）：exclusive=1, depends_on=3, wire weight=219 (实际权重 220)
PRI_EXCLUSIVE = 1
PRI_DEPENDS_ON = 3
PRI_WEIGHT_WIRE = 219

SETTINGS_NAMES = {
    0x01: "HEADER_TABLE_SIZE",
    0x02: "ENABLE_PUSH",
    0x03: "MAX_CONCURRENT_STREAMS",
    0x04: "INITIAL_WINDOW_SIZE",
    0x05: "MAX_FRAME_SIZE",
    0x06: "MAX_HEADER_LIST_SIZE",
}
FRAME_NAMES = {0: "DATA", 1: "HEADERS", 2: "PRIORITY", 3: "RST_STREAM", 4: "SETTINGS",
               5: "PUSH_PROMISE", 6: "PING", 7: "GOAWAY", 8: "WINDOW_UPDATE", 9: "CONTINUATION"}


def mk_frame(ftype, flags, sid, payload=b""):
    return struct.pack("!I", len(payload))[1:] + bytes([ftype, flags]) + struct.pack("!I", sid) + payload


def hpack_encode(pairs):
    enc = hpack.Encoder()
    return b"".join(enc.encode([[k.encode(), v.encode()]]) for k, v in pairs)


def connect_via_proxy(host, port, proxy, timeout=15):
    ph, pp = proxy.rsplit(":", 1)
    sock = socket.create_connection((ph, int(pp)), timeout=timeout)
    req = ("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n" % (host, port, host, port)).encode()
    sock.sendall(req)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("proxy closed during CONNECT: %r" % buf)
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n")[0].decode("latin-1")
    if " 200 " not in status_line + " ":
        raise RuntimeError("CONNECT failed: %s" % status_line)
    if rest:
        raise RuntimeError("unexpected bytes after CONNECT: %r" % rest[:120])
    return sock, status_line


class FrameReader(object):
    """从 TLS 流按序读 h2 帧；返回 (type, flags, sid, payload)。"""

    def __init__(self, tls):
        self.tls = tls
        self.buf = b""

    def read_frame(self):
        while len(self.buf) < 9:
            chunk = self.tls.recv(65536)
            if not chunk:
                return None
            self.buf += chunk
        length = struct.unpack("!I", b"\x00" + self.buf[:3])[0]
        if length > 16 * 1024 * 1024:
            raise RuntimeError("非法帧长 %d（疑似流已损坏）" % length)
        ftype = self.buf[3]
        flags = self.buf[4]
        sid = struct.unpack("!I", self.buf[5:9])[0]
        while len(self.buf) < 9 + length:
            chunk = self.tls.recv(65536)
            if not chunk:
                return None
            self.buf += chunk
        payload = self.buf[9:9 + length]
        self.buf = self.buf[9 + length:]
        return ftype, flags, sid, payload


def read_response(tls, t0):
    """读到 END_STREAM，返回 (status, resp_headers, body, frames_meta, ttfb_ms)。"""
    rd = FrameReader(tls)
    dec = hpack.Decoder()
    status = None
    headers = []
    body = b""
    frames_meta = []
    pending_block = None
    ttfb = None

    def consume_block(block):
        nonlocal status
        for name, value in dec.decode(block):
            if name == ":status":
                status = value
            else:
                headers.append((name, value))

    while True:
        got = rd.read_frame()
        if got is None:
            break
        ftype, flags, sid, payload = got
        frames_meta.append({"type": FRAME_NAMES.get(ftype, ftype), "flags": flags, "sid": sid, "len": len(payload)})
        if ftype == 1:  # HEADERS
            hb = payload
            if flags & 0x08:  # PADDED
                pad = hb[0]
                hb = hb[1:len(hb) - pad]
            if flags & 0x20:  # PRIORITY
                hb = hb[5:]
            pending_block = hb
            if flags & 0x04:  # END_HEADERS
                consume_block(pending_block)
                pending_block = None
        elif ftype == 9:  # CONTINUATION
            pending_block = (pending_block or b"") + payload
            if flags & 0x04:
                consume_block(pending_block)
                pending_block = None
        elif ftype == 0:  # DATA
            body += payload
            if ttfb is None:
                ttfb = round((time.monotonic() - t0) * 1000.0, 1)
        if flags & 0x01 and ftype in (0, 1):  # END_STREAM
            break
    return status, headers, body, frames_meta, ttfb


def extract_six(peet, inbound):
    """从 peet 回显里提取六项，并与入站声明逐项比对。"""
    if not isinstance(peet, dict) or "http2" not in peet:
        return None
    h2doc = peet.get("http2") or {}
    sent = h2doc.get("sent_frames") or []
    order = [f.get("frame_type") for f in sent]
    settings_frame = next((f for f in sent if f.get("frame_type") == "SETTINGS"), None)
    win_frame = next((f for f in sent if f.get("frame_type") == "WINDOW_UPDATE"), None)
    hdr_frame = next((f for f in sent if f.get("frame_type") == "HEADERS"), None)

    # 1) SETTINGS 六值（值 + 线上顺序）
    settings_items = []
    if settings_frame:
        for raw in settings_frame.get("settings") or []:
            name, _, val = str(raw).partition(" = ")
            try:
                ival = int(val.strip())
            except ValueError:
                ival = None
            settings_items.append({"name": name.strip(), "value": ival})
    settings_expected = [{"name": SETTINGS_NAMES[i], "value": v} for i, v in SETTINGS_SIX]
    settings_match = settings_items == settings_expected

    # 2) 连接窗口增量
    win_increment = win_frame.get("increment") if win_frame else None

    # 3) 伪头顺序 / 4) 常规头顺序
    headers = (hdr_frame or {}).get("headers") or []

    def header_name(line):
        # peet 回显形如 ":method: GET" / "user-agent: Mozilla..."：
        # 伪头名以冒号开头，因此要在去掉首个冒号后再找分隔冒号。
        s = str(line)
        if s.startswith(":"):
            name, _, _ = s[1:].partition(":")
            return ":" + name.strip()
        name, _, _ = s.partition(":")
        return name.strip()

    names = [header_name(h) for h in headers]
    pseudo = [n for n in names if n.startswith(":")]
    fields = [n for n in names if not n.startswith(":")]
    pseudo_expected = [k for k, _ in PSEUDO_ORDER]
    fields_expected = ["user-agent", "accept"]
    pseudo_match = pseudo == pseudo_expected
    fields_match = fields == fields_expected

    # 5) HEADERS 优先级字段：peet 在 flags 里报 Priority(0x20)；解析到 5 字节前缀时另给 wire 值
    flags = (hdr_frame or {}).get("flags") or []
    pri_present = any("Priority" in str(f) or "0x20" in str(f) for f in flags)
    pri_parsed = None
    for key in ("priority", "header_priority", "headerPriority"):
        if (hdr_frame or {}).get(key):
            pri_parsed = (hdr_frame or {})[key]
    if inbound.get("priority"):
        pri_match = pri_present
        if isinstance(pri_parsed, dict):
            try:
                pri_match = (pri_present
                             and int(pri_parsed.get("exclusive", -1)) == PRI_EXCLUSIVE
                             and int(pri_parsed.get("depends_on", -1)) == PRI_DEPENDS_ON)
            except (TypeError, ValueError):
                pri_match = pri_present
    else:
        pri_match = not pri_present

    # 6) 帧序（SETTINGS → WINDOW_UPDATE → HEADERS）
    first3 = order[:3]
    order_match = first3 == ["SETTINGS", "WINDOW_UPDATE", "HEADERS"]

    return {
        "frame_order": order,
        "frame_order_first3": first3,
        "frame_order_match": order_match,
        "settings": settings_items,
        "settings_expected": settings_expected,
        "settings_match": settings_match,
        "window_increment": win_increment,
        "window_increment_expected": CONN_WINDOW_INCREMENT,
        "window_increment_match": win_increment == CONN_WINDOW_INCREMENT,
        "pseudo_header_order": pseudo,
        "pseudo_header_order_expected": pseudo_expected,
        "pseudo_header_order_match": pseudo_match,
        "regular_header_order": fields,
        "regular_header_order_expected": fields_expected,
        "regular_header_order_match": fields_match,
        "headers_priority_flags": flags,
        "headers_priority_present": pri_present,
        "headers_priority_parsed": pri_parsed,
        "headers_priority_match": pri_match,
        "akamai_fingerprint": h2doc.get("akamai_fingerprint"),
        "peet_http_version": peet.get("http_version"),
        "ja3_hash": (peet.get("tls") or {}).get("ja3_hash"),
        "all_six_match": bool(settings_match and win_increment == CONN_WINDOW_INCREMENT
                              and pseudo_match and fields_match and pri_match and order_match),
    }


def main():
    proxy, url, out_dir, tag = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
    mode = sys.argv[5] if len(sys.argv) > 5 else "normal"
    # 2026-12-12 JA3 对拍：可选第 6 参指定入站 ALPN 列表（逗号分隔），默认仅 h2。
    alpn_spec = sys.argv[6] if len(sys.argv) > 6 else "h2"
    alpn_protocols = [x for x in alpn_spec.split(",") if x]
    priority = mode == "priority"
    os.makedirs(out_dir, exist_ok=True)

    from urllib.parse import urlsplit
    u = urlsplit(url)
    host = u.hostname
    port = u.port or 443
    path = (u.path or "/") + ("?" + u.query if u.query else "")

    t0 = time.monotonic()
    result = {"tag": tag, "mode": mode, "via": proxy, "url": url,
              "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "inbound_priority": priority}
    sock = tls = None
    try:
        if proxy == "direct":
            sock = socket.create_connection((host, port), timeout=15)
            result["connect_status"] = "direct"
        else:
            sock, status_line = connect_via_proxy(host, port, proxy)
            result["connect_status"] = status_line
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(alpn_protocols)
        result["offered_alpn"] = alpn_protocols
        tls = ctx.wrap_socket(sock, server_hostname=host)
        result["inbound_alpn"] = tls.selected_alpn_protocol()
        tls.settimeout(20)

        payload = b"".join(struct.pack("!HI", i, v) for i, v in SETTINGS_SIX)
        out = PREFACE + mk_frame(4, 0, 0, payload) + mk_frame(8, 0, 0, struct.pack("!I", CONN_WINDOW_INCREMENT))
        pairs = [(k, v.format(host=host, path=path)) for k, v in PSEUDO_ORDER] + FIELD_ORDER
        block = hpack_encode(pairs)
        if priority:
            pri = struct.pack("!I", (0x80000000 if PRI_EXCLUSIVE else 0) | PRI_DEPENDS_ON) + struct.pack("B", PRI_WEIGHT_WIRE)
            out += mk_frame(1, 0x25, 1, pri + block)  # END_STREAM|END_HEADERS|PRIORITY
            result["inbound_priority_wire"] = pri.hex()
        else:
            out += mk_frame(1, 0x05, 1, block)        # END_STREAM|END_HEADERS
        tls.sendall(out)
        t_send = time.monotonic()
        status, headers, body, frames_meta, ttfb = read_response(tls, t_send)
        result["status"] = status
        result["resp_headers"] = headers[:12]
        result["body_bytes"] = len(body)
        result["ttfb_ms"] = ttfb
        result["resp_frames"] = frames_meta
        result["elapsed_ms"] = round((time.monotonic() - t0) * 1000.0, 1)
        with open(os.path.join(out_dir, tag + ".body"), "wb") as f:
            f.write(body)
        try:
            peet = json.loads(body.decode("utf-8", "replace"))
        except Exception:
            peet = None
        six = extract_six(peet, {"priority": priority})
        result["six"] = six
        if six is None:
            result["error"] = "peet 回显不可解析（body 前 200 字节：%r）" % body[:200]
    except Exception as e:
        result["error"] = "%s: %s" % (type(e).__name__, e)
        result["elapsed_ms"] = round((time.monotonic() - t0) * 1000.0, 1)
    finally:
        for s in (tls, sock):
            try:
                if s is not None:
                    s.close()
            except Exception:
                pass

    out_json = os.path.join(out_dir, tag + ".json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=1)
    print(json.dumps(result, ensure_ascii=False))
    code = 0 if (result.get("status") == "200" and result.get("six") and result["six"].get("all_six_match")) else 2
    sys.exit(code)


if __name__ == "__main__":
    main()
