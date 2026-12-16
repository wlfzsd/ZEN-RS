#!/usr/bin/env python3
# theme=hashbase status=active date=2026-12-11
"""hash_matrix.py —— 判定哈希回归闸门 / 基准语料生成器（单文件，仅标准库，Python 3.8+）

配套文档：docs/DECISION_HASH_GUARD.md（§3 口径、§10 上游差异、§11 同口径比较纪律）
判定口径来源：crates/zen-filter/examples/parity_engine.rs:414-476（verdict = 变体+URL+should_block+redirect_url）

为什么需要两条子命令
  · build ：把 parity_engine 的逐请求 TSV（ZEN_PARITY_VERDICTS 产物）确定性抽样成「基准语料 JSONL」，可复跑、可核对
  · diff  ：把两份「实现输出的 JSONL」做多重集对称差；EXIT=0 当且仅当对称差为 0（这就是 sa-rules-v33 的回归闸门）

行格式（JSONL，一行 = 一个「URL × 请求类型」判定）
  {"url": "...", "variant": "S"|"N", "blocked": 0|1, "redirect": "", "canon_sha256": "..."}
  · variant  S=子资源（不带 Sec-Fetch-*）/ N=顶层导航（Sec-Fetch-Dest=document 等），与 parity_engine 同口径
  · blocked  1=should_block；redirect  非空=改写/重定向目标（口径内原样记录，空串表示无）
  · canon_sha256  canonical 后的输入摘要 = sha256("h1\\n" + variant + "\\n" + url)
    注意：这是「不改写的归一键」，**禁止**对 URL 做大小写/百分号/尾斜杠归一（会改变判定语义）

用法示例（Windows，系统 python 直接跑；无第三方依赖，uv 亦可 `uv run scripts/hash_matrix.py ...`）
  1) 生成 2000 行基准语料（1000 URL × S/N；命中/未命中分层各半）
     python scripts/hash_matrix.py build --tsv 测试临时/hashbase/verdicts_full.tsv \
         --out 测试临时/hashbase/corpus_v323.jsonl --limit 2000 --seed 20261211 \
         --stratify --urls-out 测试临时/hashbase/urls_1000.txt
  2) 回归对拍（sa-rules-v33 改完后，同一份 URL 清单重跑、转成 JSONL）
     python scripts/hash_matrix.py diff 测试临时/hashbase/corpus_v323.jsonl \
         测试临时/hashbase/corpus_v33.jsonl --samples 5 --json 测试临时/hashbase/diff_v33.json
     → EXIT=0 表示口径内判定完全一致；EXIT=1 表示有差异（按 only_left/only_right/changed 分类给出）
  3) 自检（不需要任何输入文件）
     python scripts/hash_matrix.py --self-test

  4) 生成规则集指纹（输入侧，同一份 31 列表目录）
     python scripts/hash_matrix.py fingerprint --corpus-dir 测试临时/bigcfg-20261210-0407/data/filters \
         --out 测试临时/hashbase/rules_fingerprint.json --parity-json 测试临时/hashbase/parity_full.json

  从 TSV 直接生成「改后」语料（与 build 同一套行格式，便于成对比较）：
     python scripts/hash_matrix.py build --tsv 测试临时/hashbase/verdicts_v33.tsv \
         --out 测试临时/hashbase/corpus_v33.jsonl --urls-in 测试临时/hashbase/urls_1000.txt

退出码
  0  对称差为 0（口径内判定一致）
  1  存在差异（单侧独有 / 判定变化 / 重复键 / 行数差）
  2  用法或输入错误
"""

import argparse
import datetime
import hashlib
import io
import json
import os
import subprocess
import sys

try:  # Windows 控制台默认 GBK，中文输出会 UnicodeEncodeError；显式转 UTF-8
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
# 防御: 旧 Python/被重定向到非 TextIO 时没有 reconfigure，编码问题不该让整次对拍崩掉｜依据: scripts/hash_matrix.py:54｜移除: 全平台 Python>=3.9 且不再重定向 stdout 后
except Exception:
    pass

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SELFTEST_DIR = os.path.join(SCRIPT_DIR, ".hash_matrix_selftest")

EXIT_OK = 0
EXIT_DIFF = 1
EXIT_USAGE = 2

REQUIRED_FIELDS = ("url", "variant", "blocked", "redirect")
VARIANTS = ("S", "N")

# `ZEN_RELOAD_DIAG_HASH=1` 那条路（crates/zen-net/src/app.rs:2143-2153）算的 rules_hash
# 只存在 ReloadStages 结构里，唯一出口是 App::last_reload_stages()（app.rs:965-967）；
# 本仓当前没有读它的探针（reloadfast 装置是一次性产物，已不在工作区），因此本脚本只记录
# 「未捕获」与复现配方，不编造数值。
RULES_HASH_RECIPE = (
    "开 ZEN_RELOAD_DIAG_HASH=1 启动 zen-plus-rs（隔离 cfg/data，--headless 即可），"
    "由探针调用 App::last_reload_stages() 读 stages.rules_hash / stages.rule_texts；"
    "算法见 crates/zen-net/src/app.rs:2143-2153（all_rule_texts 排序后逐条喂 DefaultHasher）"
)


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------
def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    digest = hashlib.sha256()
    with io.open(path, "rb") as handle:
        while True:
            chunk = handle.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def canon_sha256(variant, url):
    """canonical 输入摘要：只做长度无关的定域拼接后哈希，不改写 URL 本身。"""
    payload = ("h1\n" + variant + "\n" + url).encode("utf-8")
    return sha256_bytes(payload)


def is_hit(row):
    """口径内「命中」= 拦截 或 有重定向目标。"""
    return int(row["blocked"]) == 1 or str(row["redirect"]) != ""


# ---------------------------------------------------------------------------
# JSONL 读写（diff 的输入）
# ---------------------------------------------------------------------------
def load_jsonl(path):
    """返回 (rows, errors)。errors 非空即视为输入不可用（EXIT=2），不静默跳过。"""
    rows = []
    errors = []
    with io.open(path, "r", encoding="utf-8", newline="") as handle:
        for lineno, raw in enumerate(handle, 1):
            text = raw.strip()
            if not text:
                continue
            try:
                obj = json.loads(text)
            except Exception as exc:  # noqa: BLE001 - 原文照发，不吞
                errors.append("{}:{} JSON 解析失败: {}".format(path, lineno, exc))
                continue
            if not isinstance(obj, dict):
                errors.append("{}:{} 不是 JSON 对象".format(path, lineno))
                continue
            missing = [name for name in REQUIRED_FIELDS if name not in obj]
            if missing:
                errors.append("{}:{} 缺字段 {}".format(path, lineno, ",".join(missing)))
                continue
            variant = str(obj["variant"]).strip()
            if variant not in VARIANTS:
                errors.append("{}:{} variant 非法: {!r}".format(path, lineno, obj["variant"]))
                continue
            try:
                blocked = int(obj["blocked"])
            except Exception:  # noqa: BLE001
                errors.append("{}:{} blocked 非整数: {!r}".format(path, lineno, obj["blocked"]))
                continue
            row = {
                "url": str(obj["url"]),
                "variant": variant,
                "blocked": 1 if blocked else 0,
                "redirect": "" if obj.get("redirect") is None else str(obj["redirect"]),
            }
            applied = obj.get("applied")
            if applied is not None:
                try:
                    row["applied"] = int(applied)
                except Exception:  # noqa: BLE001
                    errors.append("{}:{} applied 非整数: {!r}".format(path, lineno, applied))
                    continue
            rows.append(row)
    return rows, errors


def write_jsonl(path, rows):
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    with io.open(path, "w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")


def key_of(row):
    return (row["variant"], row["url"])


def side_stats(path, rows):
    return {
        "path": os.path.abspath(path),
        "sha256": sha256_file(path),
        "rows": len(rows),
        "hits": sum(1 for row in rows if is_hit(row)),
        "blocked": sum(1 for row in rows if row["blocked"] == 1),
        "redirected": sum(1 for row in rows if row["redirect"] != ""),
    }


# ---------------------------------------------------------------------------
# diff：多重集对称差
# ---------------------------------------------------------------------------
def compare(left_path, right_path, sample_limit):
    left_rows, left_errors = load_jsonl(left_path)
    right_rows, right_errors = load_jsonl(right_path)
    errors = left_errors + right_errors
    if errors:
        print("输入错误 {} 条（示例最多 10 条）：".format(len(errors)))
        for item in errors[:10]:
            print("  " + item)
        return EXIT_USAGE, None

    def index(rows):
        table = {}
        for row in rows:
            table.setdefault(key_of(row), []).append(row)
        return table

    left_index = index(left_rows)
    right_index = index(right_rows)
    left_keys = set(left_index)
    right_keys = set(right_index)

    only_left = sorted(left_keys - right_keys, key=lambda k: (k[1], k[0]))
    only_right = sorted(right_keys - left_keys, key=lambda k: (k[1], k[0]))
    common = sorted(left_keys & right_keys, key=lambda k: (k[1], k[0]))

    changed = []
    duplicate_keys = 0
    for key in common:
        left_side = left_index[key]
        right_side = right_index[key]
        if len(left_side) != 1 or len(right_side) != 1:
            duplicate_keys += 1
            continue
        left_row = left_side[0]
        right_row = right_side[0]
        decision_left = (left_row["blocked"], left_row["redirect"])
        decision_right = (right_row["blocked"], right_row["redirect"])
        applied_left = left_row.get("applied")
        applied_right = right_row.get("applied")
        if decision_left == decision_right and applied_left == applied_right:
            continue
        changed.append(
            {
                "key": key,
                "left": left_row,
                "right": right_row,
                "block_changed": left_row["blocked"] != right_row["blocked"],
                "redirect_changed": left_row["redirect"] != right_row["redirect"],
                "applied_changed": applied_left != applied_right,
            }
        )

    for key, bucket in left_index.items():
        if len(bucket) > 1:
            duplicate_keys += 1
    for key, bucket in right_index.items():
        if key not in left_index and len(bucket) > 1:
            duplicate_keys += 1

    total = len(only_left) + len(only_right) + len(changed) + duplicate_keys
    summary = {
        "left": side_stats(left_path, left_rows),
        "right": side_stats(right_path, right_rows),
        "diff": {
            "total": total,
            "only_left": len(only_left),
            "only_right": len(only_right),
            "changed": len(changed),
            "only_left_hits": sum(1 for key in only_left if is_hit(left_index[key][0])),
            "only_right_hits": sum(1 for key in only_right if is_hit(right_index[key][0])),
            "block_changed": sum(1 for item in changed if item["block_changed"]),
            "redirect_changed": sum(1 for item in changed if item["redirect_changed"]),
            "applied_changed": sum(1 for item in changed if item["applied_changed"]),
            "duplicate_keys": duplicate_keys,
        },
        "samples": {
            "only_left": [
                {"key": list(key), "row": left_index[key][0]} for key in only_left[:sample_limit]
            ],
            "only_right": [
                {"key": list(key), "row": right_index[key][0]} for key in only_right[:sample_limit]
            ],
            "changed": [
                {
                    "key": list(item["key"]),
                    "left": item["left"],
                    "right": item["right"],
                }
                for item in changed[:sample_limit]
            ],
        },
        "verdict": "SAME" if total == 0 else "DIFF",
        "exit": EXIT_OK if total == 0 else EXIT_DIFF,
    }

    print("LEFT   " + summary["left"]["path"])
    print(
        "       rows={rows} hits={hits} blocked={blocked} redirected={redirected} sha256={sha256}".format(
            **summary["left"]
        )
    )
    print("RIGHT  " + summary["right"]["path"])
    print(
        "       rows={rows} hits={hits} blocked={blocked} redirected={redirected} sha256={sha256}".format(
            **summary["right"]
        )
    )
    diff = summary["diff"]
    print(
        "差异条数 total={total}  only_left(消失)={only_left}  only_right(新增)={only_right}  changed(判定变化)={changed}".format(
            **diff
        )
    )
    print(
        "  子类  only_left_hits={only_left_hits} only_right_hits={only_right_hits}"
        " block_changed={block_changed} redirect_changed={redirect_changed}"
        " applied_changed={applied_changed} duplicate_keys={duplicate_keys}".format(**diff)
    )
    if total == 0:
        print("差异样例：无（两侧多重集完全一致）")
        print("EXIT=0 对称差为 0")
        return EXIT_OK, summary

    print(
        "差异样例（每类最多 {} 条；本类实际条数见上）：".format(sample_limit)
    )
    for item in only_left[:sample_limit]:
        row = left_index[item][0]
        print(
            "  [only_left  消失命中] {} {} blocked={} redirect={!r}".format(
                row["variant"], row["url"], row["blocked"], row["redirect"]
            )
        )
    for item in only_right[:sample_limit]:
        row = right_index[item][0]
        print(
            "  [only_right 新增命中] {} {} blocked={} redirect={!r}".format(
                row["variant"], row["url"], row["blocked"], row["redirect"]
            )
        )
    for item in changed[:sample_limit]:
        print(
            "  [changed    判定变化] {} {} left(blocked={},redirect={!r}) -> right(blocked={},redirect={!r})".format(
                item["key"][0],
                item["key"][1],
                item["left"]["blocked"],
                item["left"]["redirect"],
                item["right"]["blocked"],
                item["right"]["redirect"],
            )
        )
    print("EXIT=1 对称差非 0")
    return EXIT_DIFF, summary


# ---------------------------------------------------------------------------
# build：TSV → 基准语料 JSONL（确定性抽样）
# ---------------------------------------------------------------------------
def parse_verdict_tsv(path):
    """TSV 口径见 parity_engine.rs:458-466：variant \\t block \\t redirect \\t url。"""
    by_url = {}
    errors = []
    with io.open(path, "r", encoding="utf-8", newline="") as handle:
        for lineno, raw in enumerate(handle, 1):
            text = raw.rstrip("\r\n")
            if not text:
                continue
            parts = text.split("\t", 3)
            if len(parts) != 4:
                errors.append("{}:{} 列数不是 4（{!r}）".format(path, lineno, text))
                continue
            variant, block_text, redirect, url = parts
            variant = variant.strip()
            if variant not in VARIANTS:
                errors.append("{}:{} variant 非法（{!r}）".format(path, lineno, variant))
                continue
            try:
                blocked = 1 if int(block_text) else 0
            except Exception:  # noqa: BLE001
                errors.append("{}:{} block 非整数（{!r}）".format(path, lineno, block_text))
                continue
            by_url.setdefault(url, []).append(
                {"url": url, "variant": variant, "blocked": blocked, "redirect": redirect}
            )
    return by_url, errors


def deterministic_rank(seed, text):
    return sha256_bytes((str(seed) + "\t" + text).encode("utf-8"))


def select_urls(by_url, limit, seed, stratify, urls_in=None):
    """返回选中 URL 列表（排序后）。limit = 目标输出行数（URL×请求类型）。"""
    if urls_in is not None:
        wanted = []
        with io.open(urls_in, "r", encoding="utf-8", newline="") as handle:
            for raw in handle:
                text = raw.rstrip("\r\n")
                if text:
                    wanted.append(text)
        missing = [url for url in wanted if url not in by_url]
        return wanted, missing

    all_urls = sorted(by_url)
    # 防御: --limit 非正或超过全量时直接全返回，避免把"全量"误算成"抽一半"｜依据: scripts/hash_matrix.py:391｜移除: 改为对 --limit 强制正数校验并禁用 0/None 后
    if limit is None or limit <= 0 or limit >= sum(len(rows) for rows in by_url.values()):
        return all_urls, []

    # 防御: --limit=1 时 1//2=0 会产出空语料并让 diff 恒 EXIT=2，最少留 1 个 URL｜依据: scripts/hash_matrix.py:394｜移除: 强制 --limit>=2 并加参数校验后
    target_urls = max(1, limit // 2)
    if target_urls >= len(all_urls):
        return all_urls, []

    if not stratify:
        ranked = sorted(all_urls, key=lambda url: deterministic_rank(seed, url))
        return sorted(ranked[:target_urls]), []

    hit_urls = [url for url in all_urls if any(is_hit(row) for row in by_url[url])]
    rest_urls = [url for url in all_urls if url not in set(hit_urls)]
    half = target_urls // 2
    chosen_hit = sorted(hit_urls, key=lambda url: deterministic_rank(seed, url))[: min(half, len(hit_urls))]
    chosen_rest = sorted(rest_urls, key=lambda url: deterministic_rank(seed, url))[: min(target_urls - len(chosen_hit), len(rest_urls))]
    chosen = set(chosen_hit) | set(chosen_rest)
    if len(chosen) < target_urls:  # 命中/未命中任一侧不够时用另一侧补齐，保持确定性
        leftover = [url for url in all_urls if url not in chosen]
        leftover.sort(key=lambda url: deterministic_rank(seed, url))
        needed = target_urls - len(chosen)
        chosen.update(leftover[:needed])
    return sorted(chosen), []


def run_build(args):
    by_url, errors = parse_verdict_tsv(args.tsv)
    if errors:
        print("输入错误 {} 条：".format(len(errors)))
        for item in errors[:10]:
            print("  " + item)
        return EXIT_USAGE
    if not by_url:
        print("TSV 里没有任何判定行：{}".format(args.tsv))
        return EXIT_USAGE

    urls, missing = select_urls(by_url, args.limit, args.seed, args.stratify, args.urls_in)
    if missing:
        print("错误：--urls-in 里有 {} 条 URL 不在该 TSV 中（示例 5 条）".format(len(missing)))
        for url in missing[:5]:
            print("  " + url)
        return EXIT_USAGE
    if not urls:
        print("错误：没有选中任何 URL（--limit={}）".format(args.limit))
        return EXIT_USAGE

    variant_order = {"S": 0, "N": 1}
    rows = []
    for url in urls:
        bucket = sorted(by_url[url], key=lambda row: variant_order[row["variant"]])
        if len(bucket) != 2 and args.urls_in is None:
            print(
                "警告：URL 只有 {} 条判定（期望 S/N 两条），按实际写出：{}".format(len(bucket), url)
            )
        for row in bucket:
            out_row = {
                "url": row["url"],
                "variant": row["variant"],
                "blocked": row["blocked"],
                "redirect": row["redirect"],
                "canon_sha256": canon_sha256(row["variant"], row["url"]),
            }
            rows.append(out_row)

    write_jsonl(args.out, rows)
    if args.urls_out:
        parent = os.path.dirname(os.path.abspath(args.urls_out))
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        with io.open(args.urls_out, "w", encoding="utf-8", newline="\n") as handle:
            for url in urls:
                handle.write(url + "\n")

    hits = sum(1 for row in rows if is_hit(row))
    print(
        "BUILD rows={} urls={} hits={} blocked={} redirected={}".format(
            len(rows),
            len(urls),
            hits,
            sum(1 for row in rows if row["blocked"] == 1),
            sum(1 for row in rows if row["redirect"] != ""),
        )
    )
    print("  tsv      = {}".format(os.path.abspath(args.tsv)))
    print("  out      = {}  sha256={}".format(os.path.abspath(args.out), sha256_file(args.out)))
    if args.urls_out:
        print("  urls_out = {}  sha256={}".format(os.path.abspath(args.urls_out), sha256_file(args.urls_out)))
    print("  抽样口径 = seed={} stratify={} limit={} urls_in={}".format(
        args.seed, args.stratify, args.limit, args.urls_in))
    return EXIT_OK


# ---------------------------------------------------------------------------
# fingerprint：规则集输入侧指纹（与 parity_engine.rs:306-330 同一套统计口径）
# ---------------------------------------------------------------------------
def rust_line_count(text):
    """等价 Rust `str::lines().count()`：只按 \\n 切，末行无换行也算一行。"""
    # 防御: 空文本按 0 行计（Rust str::lines() 对 "" 也是 0），与 parity_engine 口径对齐｜依据: scripts/hash_matrix.py:488｜移除: 改为调用方保证文本非空后
    if not text:
        return 0
    count = text.count("\n")
    if not text.endswith("\n"):
        count += 1
    return count


def rust_rule_line_count(text):
    """等价 parity_engine.rs:214-229 的 text_stats 行谓词：trim 后跳过空行与 !/[ /# 开头行。"""
    count = 0
    for line in text.split("\n"):
        trimmed = line.strip()
        if not trimmed:
            continue
        if trimmed[0] in ("!", "[", "#"):
            continue
        count += 1
    return count


def load_parity_json(path):
    with io.open(path, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    # 编排器产物是 {"rust": {...}, "go": {...}}；parity_engine 直出的是单个 {...}
    return payload.get("rust", payload) if isinstance(payload, dict) else payload


def run_fingerprint(args):
    corpus_dir = os.path.abspath(args.corpus_dir)
    if not os.path.isdir(corpus_dir):
        print("读不到列表缓存目录：{}".format(corpus_dir))
        return EXIT_USAGE
    names = [
        name
        for name in os.listdir(corpus_dir)
        if name.endswith(".cache.txt") and os.path.isfile(os.path.join(corpus_dir, name))
    ]
    names.sort()
    if not names:
        print("目录里没有 *.cache.txt：{}".format(corpus_dir))
        return EXIT_USAGE

    manifest = hashlib.sha256()
    lists = []
    total_bytes = 0
    total_raw_lines = 0
    total_rule_lines = 0
    for name in names:
        path = os.path.join(corpus_dir, name)
        with io.open(path, "rb") as handle:
            data = handle.read()
        text = data.decode("utf-8", errors="replace")
        digest = sha256_bytes(data)
        stem = name[: -len(".cache.txt")]
        raw_lines = rust_line_count(text)
        rule_lines = rust_rule_line_count(text)
        manifest.update(stem.encode("utf-8") + b"\t" + digest.encode("utf-8") + b"\n")
        lists.append(
            {
                "name": stem,
                "file": name,
                "bytes": len(data),
                "sha256": digest,
                "raw_lines": raw_lines,
                "rule_lines": rule_lines,
            }
        )
        total_bytes += len(data)
        total_raw_lines += raw_lines
        total_rule_lines += rule_lines

    manifest_sha256 = manifest.hexdigest()
    fingerprint = {
        "schema": "zen-plus-rs/rules-fingerprint/v1",
        "generated_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "source": {
            "corpus_dir": corpus_dir,
            "files": len(lists),
            "hashed_by": "scripts/hash_matrix.py fingerprint（算法对齐 crates/zen-filter/examples/parity_engine.rs:306-330）",
        },
        "manifest_sha256": manifest_sha256,
        "totals": {
            "bytes": total_bytes,
            "raw_lines": total_raw_lines,
            "rule_lines": total_rule_lines,
        },
        "rules_hash": None,
        "rule_texts": None,
        "rules_hash_status": "NOT_CAPTURED",
        "rules_hash_recipe": RULES_HASH_RECIPE,
        "lists": lists,
    }
    if args.engine_exe:
        exe = os.path.abspath(args.engine_exe)
        fingerprint["source"]["engine_exe"] = exe
        fingerprint["source"]["engine_exe_sha256"] = sha256_file(exe) if os.path.isfile(exe) else None
    if args.parity_json:
        rust = load_parity_json(args.parity_json)
        counts = rust.get("counts", {}) if isinstance(rust, dict) else {}
        decision = rust.get("decision", {}) if isinstance(rust, dict) else {}
        fingerprint["engine_run"] = {
            "parity_json": os.path.abspath(args.parity_json),
            "corpus_files": rust.get("corpus_files"),
            "corpus_bytes": rust.get("corpus_bytes"),
            "corpus_raw_lines": rust.get("corpus_raw_lines"),
            "corpus_rule_lines": rust.get("corpus_rule_lines"),
            "corpus_manifest_sha256": rust.get("corpus_manifest_sha256"),
            "load_counts": counts,
            "decision": decision,
        }
        fingerprint["crosscheck"] = {
            "manifest_sha256_match": rust.get("corpus_manifest_sha256") == manifest_sha256,
            "bytes_match": rust.get("corpus_bytes") == total_bytes,
            "raw_lines_match": rust.get("corpus_raw_lines") == total_raw_lines,
            "rule_lines_match": rust.get("corpus_rule_lines") == total_rule_lines,
        }

    parent = os.path.dirname(os.path.abspath(args.out))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    with io.open(args.out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(fingerprint, ensure_ascii=False, indent=2, sort_keys=True) + "\n")

    print(
        "FINGERPRINT files={} bytes={} raw_lines={} rule_lines={}".format(
            len(lists), total_bytes, total_raw_lines, total_rule_lines
        )
    )
    print("  manifest_sha256 = {}".format(manifest_sha256))
    print("  rules_hash      = NOT_CAPTURED（{}）".format(RULES_HASH_RECIPE))
    if "crosscheck" in fingerprint:
        checks = fingerprint["crosscheck"]
        ok = all(checks.values())
        print("  与引擎记录对拍：{}（{}）".format("全等" if ok else "存在不一致", checks))
        if not ok:
            print("  out             = {}  sha256={}".format(os.path.abspath(args.out), sha256_file(args.out)))
            return EXIT_DIFF
    print("  out             = {}  sha256={}".format(os.path.abspath(args.out), sha256_file(args.out)))
    return EXIT_OK


# ---------------------------------------------------------------------------
# 自检：真跑本脚本 diff，检查退出码（0/1 两态）
# ---------------------------------------------------------------------------


def run_selftest():
    os.makedirs(SELFTEST_DIR, exist_ok=True)
    base = [
        {"url": "https://example.org/a.js", "variant": "S", "blocked": 1, "redirect": ""},
        {"url": "https://example.org/a.js", "variant": "N", "blocked": 0, "redirect": ""},
        {"url": "https://ads.example.net/x?ad=1", "variant": "S", "blocked": 1, "redirect": ""},
        {"url": "https://ads.example.net/x?ad=1", "variant": "N", "blocked": 0, "redirect": "https://ads.example.net/landing"},
        {"url": "https://news.example.com/", "variant": "S", "blocked": 0, "redirect": ""},
        {"url": "https://news.example.com/", "variant": "N", "blocked": 0, "redirect": ""},
    ]
    for row in base:
        row["canon_sha256"] = canon_sha256(row["variant"], row["url"])
    path_a = os.path.join(SELFTEST_DIR, "a_base.jsonl")
    path_same = os.path.join(SELFTEST_DIR, "b_identical.jsonl")
    path_order = os.path.join(SELFTEST_DIR, "c_reordered.jsonl")
    path_flip = os.path.join(SELFTEST_DIR, "d_flip.jsonl")
    path_drop = os.path.join(SELFTEST_DIR, "e_drop.jsonl")
    path_add = os.path.join(SELFTEST_DIR, "f_add.jsonl")

    write_jsonl(path_a, base)
    write_jsonl(path_same, base)
    write_jsonl(path_order, list(reversed(base)))

    flip = [dict(row) for row in base]
    flip[0]["blocked"] = 0
    write_jsonl(path_flip, flip)

    write_jsonl(path_drop, base[1:])
    added = [dict(row) for row in base]
    extra = {"url": "https://tracker.example.io/p.gif", "variant": "S", "blocked": 1, "redirect": ""}
    extra["canon_sha256"] = canon_sha256(extra["variant"], extra["url"])
    added.append(extra)
    write_jsonl(path_add, added)

    # build 确定性：同一 TSV 跑两次应产出逐字节相同的 JSONL
    tsv_path = os.path.join(SELFTEST_DIR, "g_verdicts.tsv")
    with io.open(tsv_path, "w", encoding="utf-8", newline="\n") as handle:
        for row in base:
            handle.write(
                "{}\t{}\t{}\t{}\n".format(row["variant"], row["blocked"], row["redirect"], row["url"])
            )
    build_one = os.path.join(SELFTEST_DIR, "h_build_one.jsonl")
    build_two = os.path.join(SELFTEST_DIR, "i_build_two.jsonl")

    cases = []
    cases.append(("相同内容（逐行同序）→ 期望 EXIT=0", ["diff", path_a, path_same], EXIT_OK))
    cases.append(("相同内容（行序反转）→ 期望 EXIT=0", ["diff", path_a, path_order], EXIT_OK))
    cases.append(("一条判定翻转 → 期望 EXIT=1", ["diff", path_a, path_flip], EXIT_DIFF))
    cases.append(("少一条判定行 → 期望 EXIT=1", ["diff", path_a, path_drop], EXIT_DIFF))
    cases.append(("多一条判定行 → 期望 EXIT=1", ["diff", path_a, path_add], EXIT_DIFF))
    cases.append(
        (
            "build 两次同 TSV → 期望两文件 sha256 相同",
            ["build", "--tsv", tsv_path, "--out", build_one],
            EXIT_OK,
        )
    )
    cases.append(
        (
            "build 第二次 → 期望 EXIT=0",
            ["build", "--tsv", tsv_path, "--out", build_two],
            EXIT_OK,
        )
    )

    # 边界输入：非 ASCII / 超长 / 含 U+2028、U+0085、引号的 URL —— 两侧完全相同必须 EXIT=0
    edge = [
        {"url": "https://例子.测试/路径?q=中文&x=😀", "variant": "N", "blocked": 1, "redirect": ""},
        {"url": "https://example.com/" + "a" * 4000, "variant": "S", "blocked": 0, "redirect": ""},
        {
            "url": 'https://example.com/a?q="x"&u=\u2028&v=\u0085',
            "variant": "N",
            "blocked": 0,
            "redirect": "https://r.example/中文?q=1",
        },
        {"url": "https://example.com/%E4%B8%AD%E6%96%87", "variant": "S", "blocked": 1, "redirect": ""},
    ]
    for row in edge:
        row["canon_sha256"] = canon_sha256(row["variant"], row["url"])
    path_edge_left = os.path.join(SELFTEST_DIR, "j_edge_left.jsonl")
    path_edge_right = os.path.join(SELFTEST_DIR, "j_edge_right.jsonl")
    write_jsonl(path_edge_left, edge)
    write_jsonl(path_edge_right, edge)
    cases.append(
        (
            "边界输入（非 ASCII/超长/U+2028/U+0085）相同 → 期望 EXIT=0",
            ["diff", path_edge_left, path_edge_right],
            EXIT_OK,
        )
    )
    path_missing = os.path.join(SELFTEST_DIR, "k_missing.jsonl")
    cases.append(
        ("输入文件不存在 → 期望 EXIT=2（用法错误，不出 traceback）", ["diff", path_missing, path_a], EXIT_USAGE)
    )

    script = os.path.abspath(__file__)
    failures = 0
    for title, argv, expected in cases:
        completed = subprocess.run(
            [sys.executable, script] + argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        status = "ok" if completed.returncode == expected else "FAIL"
        if status == "FAIL":
            failures += 1
        print("[{}] {}（exit={}，期望 {}）".format(status, title, completed.returncode, expected))
        if status == "FAIL":
            # 防御: 子进程可能无输出（崩溃前被杀），空串也要能打印失败上下文｜依据: scripts/hash_matrix.py:746｜移除: 改为强制捕获并保证 stdout 非空后
            for line in (completed.stdout or "").splitlines()[-8:]:
                print("      | " + line)

    identical = sha256_file(build_one) == sha256_file(build_two)
    print("[{}] build 产物逐字节一致（sha256 {}）".format("ok" if identical else "FAIL", sha256_file(build_one)))
    if not identical:
        failures += 1

    if failures:
        print("SELFTEST=FAIL failures={}".format(failures))
        return EXIT_DIFF
    print("SELFTEST=OK cases={}".format(len(cases) + 1))
    print("自检产物保留在 {}（每次复跑覆盖；不自动删除）".format(SELFTEST_DIR))
    return EXIT_OK


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------
def build_parser():
    parser = argparse.ArgumentParser(
        description="判定哈希回归闸门：diff 多重集对称差 / build 基准语料 / --self-test",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--self-test", action="store_true", help="跑内置两态自检（相同→EXIT0，人为差异→EXIT1）")
    sub = parser.add_subparsers(dest="command")

    diff_parser = sub.add_parser("diff", help="两份实现输出 JSONL 的多重集对称差")
    diff_parser.add_argument("left", help="基准侧 JSONL（例：corpus_v323.jsonl）")
    diff_parser.add_argument("right", help="对照侧 JSONL（例：corpus_v33.jsonl）")
    diff_parser.add_argument("--samples", type=int, default=5, help="每类差异样例条数（默认 5）")
    diff_parser.add_argument("--json", dest="json_out", default=None, help="把机读摘要写到该路径")

    build_parser_obj = sub.add_parser("build", help="TSV → 基准语料 JSONL（确定性抽样）")
    build_parser_obj.add_argument("--tsv", required=True, help="parity_engine 的 ZEN_PARITY_VERDICTS 产物")
    build_parser_obj.add_argument("--out", required=True, help="输出 JSONL 路径")
    build_parser_obj.add_argument(
        "--limit", type=int, default=0, help="目标输出行数（URL×请求类型；0/缺省=全量）"
    )
    build_parser_obj.add_argument("--seed", type=int, default=20261211, help="抽样种子（默认 20261211）")
    build_parser_obj.add_argument("--stratify", action="store_true", help="命中/未命中分层各半")
    build_parser_obj.add_argument("--urls-out", default=None, help="把选中的 URL 清单写到该路径（复跑用）")
    build_parser_obj.add_argument("--urls-in", default=None, help="按给定 URL 清单取样（改后侧复跑用）")

    fp_parser = sub.add_parser("fingerprint", help="规则集输入侧指纹 JSON（清单哈希/逐列表/装载计数）")
    fp_parser.add_argument("--corpus-dir", required=True, help="31 个 *.cache.txt 所在目录")
    fp_parser.add_argument("--out", required=True, help="输出 JSON 路径")
    fp_parser.add_argument(
        "--parity-json", default=None, help="parity 运行摘要 JSON（用于对拍装载计数与清单哈希）"
    )
    fp_parser.add_argument("--engine-exe", default=None, help="被测二进制路径（记录 sha256）")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return _dispatch(parser, args)
    except OSError as exc:
        # 输入不可读（不存在/权限/编码）属用法错误：不让 traceback 冒充"差异"
        print("输入错误：{}（EXIT=2）".format(exc))
        return EXIT_USAGE


def _dispatch(parser, args):
    if args.self_test:
        return run_selftest()

    if args.command == "diff":
        if args.samples < 0:
            print("--samples 不能为负")
            return EXIT_USAGE
        code, summary = compare(args.left, args.right, args.samples)
        # 防御: compare 返回 (EXIT_USAGE, None) 时 summary 为空，不能拿它写 --json（会写 None）｜依据: scripts/hash_matrix.py:820｜移除: 让 compare 统一返回非空 summary 后
        if code == EXIT_USAGE or summary is None:
            return code
        if args.json_out:
            parent = os.path.dirname(os.path.abspath(args.json_out))
            if parent and not os.path.isdir(parent):
                os.makedirs(parent, exist_ok=True)
            with io.open(args.json_out, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
            print("机读摘要 = {}".format(os.path.abspath(args.json_out)))
        return code

    if args.command == "build":
        return run_build(args)

    if args.command == "fingerprint":
        return run_fingerprint(args)

    parser.print_help()
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
