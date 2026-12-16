#!/usr/bin/env python3
# theme=net status=active date=2026-12-11
"""capture_requests.py —— 经参考代理抓取真实请求指纹，落成 JSONL（供 replay_ab.py 回放）。

为什么：浏览器长测慢、不可复现、两侧无法逐条对比。本脚本把一次真实浏览的
请求/响应指纹固定下来：之后回放同一批请求，就能在完全相同的输入下比较
参考代理（A）与我们代理（B）的差异，把"偶发卡顿"变成可复算的计数。

用法：
  python capture_requests.py --out E:\\ab-harness\\out\\requests.jsonl
  python capture_requests.py --hosts youtube,ytimg,baidu --total 120 --concurrency 3
  python capture_requests.py --proxy http://127.0.0.1:20122 --interval 1.5

字段（每行一条 JSON）：
  method, url, req_headers, resp_status, resp_content_length, resp_body_sha256,
  resp_content_type, elapsed_ms, host
  另附诊断字段：resp_body_bytes（实际解压后字节数）、resp_body_truncated、
  url_final（发生重定向时的最终 URL）

约束：
  - 同一 host family 内严格串行，相邻请求间隔 --interval 秒（默认 1.5s，规则24；
    配置多少生效多少，不夹紧）；不同 family 之间并行，并行数受 --concurrency 限制。
  - 只抓成功拿到响应的请求；异常重试 2 次仍失败则跳过并计数，绝不写伪造行。
  - 响应体按 requests 自动解压后的字节做 sha256（回放侧同口径）。
"""

from __future__ import annotations

import argparse
import hashlib
import html as html_mod
import io
import json
import os
import re
import sys
import threading
import time
import traceback
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests

if sys.stdout.encoding is None or sys.stdout.encoding.lower() != "utf-8":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace", line_buffering=True)

MAX_BODY = 32 * 1024 * 1024          # 单响应最多哈希 32MB；超出标记 truncated（两侧同口径）
BODY_CHUNK = 64 * 1024
QUEUE_CAP = 600                       # 单 family 待抓队列上限，防无限爬
MAX_DEPTH = 2
RETRIES = 2

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
ACCEPT_LANG = "en-US,en;q=0.9,zh-CN;q=0.8"

# host family：按后缀匹配（www.youtube.com / m.youtube.com 都算 youtube）
FAMILIES = {
    "youtube": ["youtube.com"],
    "ytimg": ["ytimg.com"],
    "googlevideo": ["googlevideo.com"],
    "gstatic": ["gstatic.com"],
    "baidu": ["baidu.com"],
    "bilibili": ["bilibili.com"],
}

# 每个 family 的发现种子（真实 URL；抓取过程中还会从 HTML 里继续发现同族资源）
SEEDS = {
    "youtube": [
        "https://www.youtube.com/",
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        "https://www.youtube.com/results?search_query=music",
        "https://www.youtube.com/feed/trending",
        "https://www.youtube.com/feed/explore",
        "https://www.youtube.com/@YouTube",
    ],
    "ytimg": ["https://i.ytimg.com/generate_204"],
    "googlevideo": [],
    "gstatic": [
        "https://www.gstatic.com/generate_204",
        "https://www.gstatic.com/images/branding/googlelogo/2x/googlelogo_color_92x30dp.png",
        "https://www.gstatic.com/images/branding/product/1x/translate_24dp.png",
        "https://www.gstatic.com/webp/gallery/1.webp",
        "https://www.gstatic.com/recaptcha/api2/logo_48.png",
        "https://www.gstatic.com/favicon.ico",
    ],
    "baidu": [
        "https://www.baidu.com/",
        "https://www.baidu.com/more/",
        "https://www.baidu.com/s?wd=test",
    ],
    "bilibili": [
        "https://www.bilibili.com/",
        "https://www.bilibili.com/video/BV1GJ411x7h7",
        "https://www.bilibili.com/v/popular/all",
    ],
}

# 默认配额权重（合计=默认 --total 300）；某族资源不足时，余量按权重再分配。
WEIGHTS = {"youtube": 35, "ytimg": 90, "googlevideo": 30, "gstatic": 25, "baidu": 60, "bilibili": 60}

# 跨 family 发现种子：视频地址只嵌在 YouTube 页面的 JS 里；只抓 googlevideo 时先拉一次
# YouTube 页做发现，该请求本身不进入结果（不计入 --total）。
CROSS_DISCOVERY = {
    "googlevideo": ["https://www.youtube.com/watch?v=dQw4w9WgXcQ"],
}

ABS_URL_RE = re.compile(r'(?:(?:https?:)?//)[^\s"\'<>\\`]+')
REL_PATH_RE = re.compile(r'(?:href|src)\s*=\s*["\'](/[^"\'#]+)["\']', re.IGNORECASE)
KEEP_HEADERS = {"accept", "content-type", "range", "user-agent"}
KEEP_PREFIXES = ("sec-fetch-",)

IMG_EXT = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico", ".avif", ".svg", ".bmp")
JS_EXT = (".js", ".mjs")
CSS_EXT = (".css",)


def log(msg: str) -> None:
    print(msg, flush=True)


def family_of(host: str, families) -> str | None:
    host = (host or "").lower().rstrip(".")
    for fam in families:
        for suffix in FAMILIES[fam]:
            if host == suffix or host.endswith("." + suffix):
                return fam
    return None


def normalize_url(raw: str) -> str | None:
    """清理 HTML/JS 里的 URL 转义与尾随标点，只留 http(s)。"""
    if not raw:
        return None
    u = raw.strip()
    u = u.replace("\\u0026", "&").replace("\\/", "/").replace("&amp;", "&")
    u = u.rstrip(".,;:)]}\"'")
    if u.startswith("//"):
        u = "https:" + u
    if u.startswith("/"):
        return None  # 相对路径由调用方补全
    if not (u.startswith("http://") or u.startswith("https://")):
        return None
    try:
        parts = urlsplit(u)
    except ValueError:
        return None
    if not parts.hostname:
        return None
    if any(ch in u for ch in ("{", "}", " ", "\\")):
        return None
    # 去掉 fragment，保留 query（签名/range 等都在 query）
    return parts._replace(fragment="").geturl()


def dest_of(url: str) -> str:
    low = url.lower()
    if "generate_204" in low or "videoplayback" in low or low.endswith(IMG_EXT):
        if "videoplayback" in low or low.endswith(IMG_EXT):
            return "image" if not "videoplayback" in low else "media"
        return "empty"
    if low.endswith(JS_EXT):
        return "script"
    if low.endswith(CSS_EXT):
        return "style"
    return "document"


def accept_of(dest: str) -> str:
    if dest == "image":
        return "image/avif,image/webp,image/apng,image/*,*/*;q=0.8"
    if dest == "document":
        return "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
    return "*/*"


def build_headers(url: str, extra: dict) -> dict:
    dest = dest_of(url)
    headers = {
        "User-Agent": UA,
        "Accept": accept_of(dest),
        "Accept-Language": ACCEPT_LANG,
        "Sec-Fetch-Dest": dest,
        "Sec-Fetch-Mode": "navigate" if dest == "document" else "no-cors",
        "Sec-Fetch-Site": "none",
    }
    if dest == "document":
        headers["Sec-Fetch-User"] = "?1"
    headers.update(extra or {})
    return headers


def record_req_headers(headers: dict) -> dict:
    out = {}
    for key, value in headers.items():
        low = key.lower()
        if low in KEEP_HEADERS or any(low.startswith(p) for p in KEEP_PREFIXES):
            out[low] = value
    return out


def is_videoplayback(url: str) -> bool:
    return "googlevideo.com/videoplayback?" in url


class State:
    def __init__(self, families, total):
        self.lock = threading.Lock()
        self.queues = {fam: deque() for fam in families}
        self.seen = set()
        self.records = []
        self.failures = []
        self.captured = 0
        self.active = 0
        self.total = total
        self.families = families
        self.started = time.time()
        self.last_req = {fam: 0.0 for fam in families}

    def push(self, url: str, depth: int, extra: dict | None = None, source_host: str = "") -> bool:
        with self.lock:
            return self._push_locked(url, depth, extra, source_host)

    def _push_locked(self, url, depth, extra, source_host) -> bool:
        fam = family_of(urlsplit(url).hostname or "", self.families)
        if fam is None:
            return False
        if is_videoplayback(url):
            added = False
            for k in range(12):  # 视频分片：同一签名 URL 取 12 段 256KB Range，指纹互不相同
                key = "%s#range:%d" % (url, k)
                if key in self.seen:
                    continue
                self.seen.add(key)
                self.queues[fam].append({"url": url, "depth": depth, "seen_key": key,
                                         "headers": {"Range": "bytes=%d-%d" % (k * 262144, (k + 1) * 262144 - 1)}})
                added = True
            return added
        key = url
        if key in self.seen:
            return False
        self.seen.add(key)
        if len(self.queues[fam]) >= QUEUE_CAP:
            return False
        self.queues[fam].append({"url": url, "depth": depth, "seen_key": key,
                                 "headers": dict(extra or {}), "source_host": source_host})
        return True

    def pop(self, fam):
        with self.lock:
            if self.queues[fam]:
                return self.queues[fam].popleft()
            return None


def wait_interval(state: State, fam: str, interval: float) -> None:
    """同 family 相邻请求至少间隔 interval 秒（规则24：配置多少生效多少）。"""
    with state.lock:
        now = time.monotonic()
        earliest = state.last_req.get(fam, 0.0) + interval
        wait = earliest - now
        if wait > 0:
            state.last_req[fam] = earliest
        else:
            state.last_req[fam] = now
    if wait > 0:
        time.sleep(wait)


def discover(state: State, page_url: str, body: bytes, content_type: str, depth: int) -> int:
    """从 HTML 发现同族 URL；只走到 MAX_DEPTH 层。返回新增条数。"""
    if depth >= MAX_DEPTH or "html" not in (content_type or "").lower():
        return 0
    try:
        text = body.decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001 - 解码失败直接放弃发现，不影响已抓记录
        return 0
    # YouTube 页面里的播放地址是 JS 字符串（\u0026 / \/ 转义），先还原再提取，
    # 否则 URL 会在第一个反斜杠处被截断，拿不到带完整签名参数的 videoplayback。
    text = text.replace("\\u0026", "&").replace("\\u003d", "=").replace("\\/", "/")
    parts = urlsplit(page_url)
    base = "%s://%s" % (parts.scheme or "https", parts.netloc)
    added = 0
    for raw in ABS_URL_RE.findall(text):
        url = normalize_url(raw)
        if url and state.push(url, depth + 1, source_host=parts.hostname or ""):
            added += 1
    for raw in REL_PATH_RE.findall(text):
        if not raw.startswith("/"):
            continue
        url = normalize_url(base + raw)
        if url and state.push(url, depth + 1, source_host=parts.hostname or ""):
            added += 1
    return added


def fetch_one(session, item, args):
    """执行一次抓取，返回 (record, err)。record 为 None 时 err 说明原因。"""
    url = item["url"]
    headers = build_headers(url, item.get("headers") or {})
    t0 = time.perf_counter()
    try:
        resp = session.get(url, headers=headers, timeout=(min(args.timeout, 15), args.timeout),
                           stream=True, allow_redirects=True)
    except Exception as exc:  # noqa: BLE001 - 网络错误按失败计数
        return None, "send:%s:%s" % (type(exc).__name__, str(exc)[:180])
    try:
        digest = hashlib.sha256()
        body_parts = []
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
            body_parts.append(take)
            total += len(take)
            if len(take) < len(chunk):
                truncated = True
                break
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    except Exception as exc:  # noqa: BLE001 - 读体失败=该请求失败
        try:
            resp.close()
        except Exception:  # noqa: BLE001 - 关闭失败无信息
            pass
        return None, "body:%s:%s" % (type(exc).__name__, str(exc)[:180])
    finally:
        try:
            resp.close()
        except Exception:  # noqa: BLE001 - 关闭失败无信息
            pass

    body = b"".join(body_parts)
    content_type = resp.headers.get("content-type", "")
    cl_raw = resp.headers.get("content-length")
    cl = int(cl_raw) if (cl_raw or "").strip().isdigit() else -1
    record = {
        "method": "GET",
        "url": url,
        "req_headers": record_req_headers(headers),
        "resp_status": resp.status_code,
        "resp_content_length": cl,
        "resp_body_sha256": digest.hexdigest(),
        "resp_content_type": content_type,
        "elapsed_ms": elapsed_ms,
        "host": urlsplit(url).hostname,
        "resp_body_bytes": total,
        "resp_body_truncated": truncated,
    }
    if resp.url and resp.url != url:
        record["url_final"] = resp.url
    return record, body


def worker(fam: str, quota: int, args, state: State, source: list) -> int:
    session = requests.Session()
    session.trust_env = False  # 只用 --proxy，不读系统代理环境变量
    session.proxies = {"http": args.proxy, "https": args.proxy}
    local = 0
    idle_since = None
    while True:
        with state.lock:
            if state.captured >= state.total or local >= quota:
                break
        item = state.pop(fam)
        if item is None:
            with state.lock:
                if state.active == 0 and not state.queues[fam]:
                    break
            if idle_since is None:
                idle_since = time.monotonic()
            if time.monotonic() - idle_since > 60:
                break
            time.sleep(0.1)
            continue
        idle_since = None
        wait_interval(state, fam, args.interval)
        with state.lock:
            state.active += 1
        rec = None
        body = None
        for attempt in range(RETRIES + 1):
            rec, body = fetch_one(session, item, args)
            if rec is not None:
                break
            if attempt < RETRIES:
                time.sleep(0.5 * (attempt + 1))
        if rec is None:
            with state.lock:
                state.active -= 1
                state.failures.append({"url": item["url"], "range": (item.get("headers") or {}).get("Range"), "error": body})
            continue
        if rec.get("resp_body_truncated"):
            with state.lock:
                state.failures.append({"url": item["url"], "error": "body_truncated>32MB（已截断，回放同口径）"})
        added = discover(state, item["url"], bytes(body or b""), rec["resp_content_type"], item.get("depth", 0))
        with state.lock:
            state.active -= 1
            state.records.append(rec)
            state.captured += 1
            local += 1
        print("[capture] %3d %-4s %s -> %s len=%s %sms%s" % (
            state.captured, fam, item["url"][:96], rec["resp_status"], rec["resp_content_length"],
            rec["elapsed_ms"], (" +%d发现" % added) if added else ""), flush=True)
        source.append((fam, rec))
    return local


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="经参考代理抓取真实请求指纹为 JSONL")
    parser.add_argument("--out", default="requests.jsonl", help="输出 JSONL 路径")
    parser.add_argument("--proxy", default="http://127.0.0.1:20122", help="参考代理地址（A）")
    parser.add_argument("--total", type=int, default=300, help="目标抓取条数（默认 300）")
    parser.add_argument("--hosts", default=",".join(FAMILIES.keys()),
                        help="host family 过滤，逗号分隔：%s" % ",".join(FAMILIES.keys()))
    parser.add_argument("--concurrency", type=int, default=6, help="跨 family 并发上限（默认 6）")
    parser.add_argument("--interval", type=float, default=1.5,
                        help="同 family 相邻请求间隔秒（默认 1.5，规则24；按配置生效不夹紧）")
    parser.add_argument("--timeout", type=float, default=30.0, help="单请求超时秒（默认 30）")
    parser.add_argument("--max-per-host", type=int, default=0, help="单 family 上限（0=按权重自动）")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    families = []
    for token in [x.strip() for x in args.hosts.split(",") if x.strip()]:
        if token in FAMILIES:
            families.append(token)
            continue
        fam = family_of(token, list(FAMILIES.keys()))
        if fam is None:
            log("[capture] 未知 host family/域名：%s（可选：%s）" % (token, ",".join(FAMILIES.keys())))
            return 2
        if fam not in families:
            families.append(fam)
    if not families:
        log("[capture] --hosts 为空")
        return 2
    args.concurrency = max(1, min(args.concurrency, len(families)))
    state = State(families, max(1, args.total))
    for fam in families:
        for seq, url in enumerate(SEEDS.get(fam, [])):
            if state.push(url, 0, source_host="seed"):
                pass
    cross_session = requests.Session()
    cross_session.trust_env = False
    cross_session.proxies = {"http": args.proxy, "https": args.proxy}
    for fam in families:
        for seed_url in CROSS_DISCOVERY.get(fam, []):
            try:
                resp = cross_session.get(seed_url, headers=build_headers(seed_url, {}),
                                         timeout=(min(args.timeout, 15), args.timeout), stream=False)
                added = discover(state, seed_url, resp.content, resp.headers.get("content-type", ""), 0)
                log("[capture] 跨族发现 %s：+%d 条（来源 %s）" % (fam, added, seed_url))
            except Exception as exc:  # noqa: BLE001 - 发现失败不阻断其余抓取
                log("[capture] 跨族发现失败 %s：%s: %s" % (seed_url, type(exc).__name__, str(exc)[:160]))
    cross_session.close()
    log("[capture] 开始：target=%d families=%s proxy=%s concurrency=%d interval=%.2fs out=%s" % (
        args.total, ",".join(families), args.proxy, args.concurrency, args.interval, os.path.abspath(args.out)))
    if not any(state.queues[fam] for fam in families):
        log("[capture] 无种子可抓（该 host 过滤下没有种子 URL）")
        return 1

    remaining = {fam: WEIGHTS.get(fam, 20) for fam in families}
    pass_no = 0
    while state.captured < state.total and pass_no < 4:
        pass_no += 1
        with state.lock:
            left_total = max(1, state.total - state.captured)
            open_fams = [fam for fam in families if state.queues[fam]]
        if not open_fams:
            break
        weight_sum = sum(remaining[fam] for fam in open_fams) or len(open_fams)
        quotas = {}
        for fam in open_fams:
            quota = int(round(left_total * (remaining[fam] / weight_sum)))
            if args.max_per_host > 0:
                quota = min(quota, args.max_per_host)
            quotas[fam] = max(1, quota)
        log("[capture] 第 %d 轮：配额 %s" % (pass_no, json.dumps(quotas, ensure_ascii=False)))
        results = []
        with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
            futures = [pool.submit(worker, fam, quotas[fam], args, state, results) for fam in open_fams]
            for fut in futures:
                try:
                    done = fut.result()
                except Exception:  # noqa: BLE001 - 单 worker 崩溃不拖垮整批
                    log("[capture] worker 异常：\n%s" % traceback.format_exc())
                    done = 0
                log("[capture] worker 退出，本轮完成 %d 条" % done)
        for fam in open_fams:
            remaining[fam] = max(remaining[fam], 1)
        if state.captured >= state.total:
            break
        with state.lock:
            progressed = bool(state.records)
        if not progressed:
            break

    records = state.records
    os.makedirs(os.path.dirname(os.path.abspath(args.out)) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fp:
        for rec in records:
            fp.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
    by_host = {}
    for rec in records:
        by_host[rec["host"]] = by_host.get(rec["host"], 0) + 1
    elapsed = time.time() - state.started
    log("[capture] 完成：captured=%d failures=%d elapsed=%.1fs out=%s" % (
        len(records), len(state.failures), elapsed, os.path.abspath(args.out)))
    log("[capture] 按 host：%s" % json.dumps(dict(sorted(by_host.items())), ensure_ascii=False))
    if state.failures:
        log("[capture] 失败样例（前 10）：")
        for fail in state.failures[:10]:
            log("  - %s %s" % (fail.get("url", "")[:100], fail.get("error", "")))
    meta = {
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "proxy": args.proxy,
        "target": args.total,
        "captured": len(records),
        "failures": len(state.failures),
        "hosts": dict(sorted(by_host.items())),
        "interval_s": args.interval,
        "elapsed_s": round(elapsed, 1),
    }
    meta_path = os.path.splitext(os.path.abspath(args.out))[0] + ".meta.json"
    with open(meta_path, "w", encoding="utf-8") as fp:
        json.dump(meta, fp, ensure_ascii=False, indent=2)
    log("[capture] meta=%s" % meta_path)
    return 0 if records else 1


if __name__ == "__main__":
    sys.exit(main())
