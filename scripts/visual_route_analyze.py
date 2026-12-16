#!/usr/bin/env python3
# theme=rust-port status=oneoff date=2026-12-11
"""视觉核对（截图路线）· 取色与版面测量

配套 `scripts\\visual_route_shots.ps1`（生成 10 张 450x670 客户区截图与 capture-report.json）。
本脚本只读截图，产出：
  - colors.json：每图版面指标（尺寸/唯一色数/主色占比/最右墨迹/底部视口）+ 五类颜色
    （背景/面板/边框/强调色/文字主色）实测 RGB 与对 docs\\PALETTE_MEASURED.md
    （Go 原版实机像素）的 CIEDE2000 偏差 + 「已知有意差异」单列；
  - montage-5x2.png：5 页 × 2 主题拼图（带主题/页名标注）。

调用方式（参数/输入/输出/退出码）：
  python scripts\\visual_route_analyze.py
    输入 E:\\zen-accept\\visual\\work\\capture-report.json ＋ E:\\zen-accept\\visual\\shots\\*.png
    输出 E:\\zen-accept\\visual\\work\\colors.json 与 E:\\zen-accept\\visual\\montage-5x2.png
    末行 VISUALROUTE_ANALYZE=PASS|FAIL；退出码 0=10 图全通过 1=有图不通过 2=输入缺失

为什么不复用 theme_shots.ps1：它只测亮度/对比度（不产出逐角色 RGB、不拼图）；
视觉核对脚本只采集、本脚本只测量/判定，便于逐图复跑与后续回归对比。
取色口径沿用 docs\\PALETTE_MEASURED.md：填充=区域众数；1px 线=扫描行/列众数；
文字笔画=区域亮度极值（浅色取最暗、深色取最亮），不把抗锯齿灰当设计色。
"""

import datetime
import io
import json
import math
import os
import sys
from collections import Counter

from PIL import Image, ImageDraw, ImageFont

REPORT = r"E:\zen-accept\visual\work\capture-report.json"
OUT_JSON = r"E:\zen-accept\visual\work\colors.json"
OUT_MONTAGE = r"E:\zen-accept\visual\montage-5x2.png"

SIZE = (450, 670)
CONTENT_TOP = 75
CONTENT_BOTTOM = 616
PANEL_TOP = 624
TAB_BAR = (33, 62)          # 页签栏文字/图标带
TABS_CENTER_X = (38, 116, 194, 262)

# 每角色期望值（light, dark），来源 docs\PALETTE_MEASURED.md §1 表（2026-12-09 Go 实机采样）。
# 说明：该文档 depends 的 theme.rs 哈希已变化 ⇒ 数值只作对照基线（规则29：对象指纹不匹配=线索）。
EXPECTED = {
    "page_bg":          ((0xF5, 0xF8, 0xFA), (0x2F, 0x34, 0x3C)),
    "header_bg":        ((0xF5, 0xF8, 0xFA), (0x2F, 0x34, 0x3C)),
    "tab_active_bg":    ((0xD7, 0xDA, 0xDD), (0x47, 0x4F, 0x5C)),
    "header_border":    ((0xD3, 0xD6, 0xD9), (0x59, 0x5D, 0x63)),
    "panel_top_border": ((0xD3, 0xD6, 0xD9), (0x59, 0x5D, 0x63)),
    "divider":          ((0xD3, 0xD6, 0xD9), (0x59, 0x5D, 0x63)),
    "textarea_bg":      ((0xFF, 0xFF, 0xFF), (0x26, 0x2A, 0x31)),
    "dropdown_bg":      ((0xF7, 0xF8, 0xF8), (0x30, 0x37, 0x40)),
    "button_bg":        ((0xF7, 0xF8, 0xF8), (0x30, 0x37, 0x40)),
    "input_border":     ((0xC9, 0xCA, 0xCB), (0x56, 0x5A, 0x5F)),
    "button_border":    ((0xBD, 0xC0, 0xC4), (0x44, 0x4A, 0x53)),
    "primary_btn_bg":   ((0x2D, 0x72, 0xD2), (0x2D, 0x72, 0xD2)),
    "primary_btn_border": ((0x34, 0x66, 0xAB), (0x41, 0x7F, 0xD7)),
    "section_header_bg": ((0x2D, 0x72, 0xD2), (0x2D, 0x72, 0xD2)),
    "section_border":   ((0x24, 0x5A, 0xC7), (0x24, 0x5A, 0xC7)),
    "donate":           ((0xBF, 0x39, 0x89), (0xBF, 0x39, 0x89)),
    "switch_on":        ((0x2D, 0x72, 0xD2), (0x2D, 0x72, 0xD2)),
    "switch_off":       ((0xD6, 0xDB, 0xE2), (0x4C, 0x52, 0x5D)),
    "tab_text":         ((0x1C, 0x21, 0x27), (0xFF, 0xFF, 0xFF)),
    "tab_text_off":     ((0x1C, 0x21, 0x27), (0xFF, 0xFF, 0xFF)),
    "body_text":        ((0x00, 0x00, 0x00), (0xF6, 0xF7, 0xF9)),
    "muted_text":       ((0x5F, 0x6B, 0x7C), (0xAB, 0xB3, 0xBF)),
}

# 验收阈值（CIEDE2000）。填充色沿用 PALETTE_MEASURED 口径：<=3 视为对齐；3-6 需说明；>6 偏差。
# 1px 线与文字因抗锯齿/坐标取样，放宽到 <=6，超阈值的必须在「已知有意差异/问题清单」给依据。
FILL_TOL = 3.0
LINE_TEXT_TOL = 6.0

CLASSES = {
    "背景": ["page_bg", "header_bg", "tab_active_bg"],
    "面板": ["textarea_bg", "dropdown_bg", "button_bg"],
    "边框": ["header_border", "panel_top_border", "divider", "input_border", "button_border"],
    "强调色": ["primary_btn_bg", "section_header_bg", "section_border", "switch_on", "donate"],
    "文字主色": ["tab_text", "body_text", "muted_text"],
}

# 已由 docs 决策固化、本轮只记录不判缺陷的角色（任务书"问题清单"之外的已知有意差异）。
INTENTIONAL = {
    "primary_btn_border": "主按钮底边改用“填充×0.86”而非 Go 的 #3466ab/#417fd7，见 docs\\UI_FIX_2.md:55（避免深色主题出现比填充更亮的边；theme_shots 正文色启发式误判）",
    "tab_text_off": "未选中页签浅色用 muted #5f6b7c（Go 实机页签文字色，代码注释 crates\\zen-gui\\src\\ui\\mod.rs:335-343）；Go 表 tab_text 取的是选中态 #1c2127",
}

SCROLLBAR_COLORS = {(0x8B, 0x8B, 0x8B), (0x9F, 0x9F, 0x9F)}


def rel_lum(rgb):
    def f(v):
        s = v / 255.0
        return s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4
    return 0.2126 * f(rgb[0]) + 0.7152 * f(rgb[1]) + 0.0722 * f(rgb[2])


def to_lab(rgb):
    def lin(v):
        s = v / 255.0
        return s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4
    r, g, b = lin(rgb[0]), lin(rgb[1]), lin(rgb[2])
    x = 0.4124 * r + 0.3576 * g + 0.1805 * b
    y = 0.2126 * r + 0.7152 * g + 0.0722 * b
    z = 0.0193 * r + 0.1192 * g + 0.9505 * b
    xn, yn, zn = x / 0.95047, y / 1.0, z / 1.08883
    fx = xn ** (1 / 3) if xn > 0.008856 else (7.787 * xn + 16 / 116)
    fy = yn ** (1 / 3) if yn > 0.008856 else (7.787 * yn + 16 / 116)
    fz = zn ** (1 / 3) if zn > 0.008856 else (7.787 * zn + 16 / 116)
    return (116 * fy - 16, 500 * (fx - fy), 200 * (fy - fz))


def ciede2000(rgb1, rgb2):
    L1, a1, b1 = to_lab(rgb1)
    L2, a2, b2 = to_lab(rgb2)
    C1, C2 = math.hypot(a1, b1), math.hypot(a2, b2)
    Cb = (C1 + C2) / 2.0
    G = 0.5 * (1 - math.sqrt(Cb ** 7 / (Cb ** 7 + 25 ** 7)))
    ap1, ap2 = (1 + G) * a1, (1 + G) * a2
    Cp1, Cp2 = math.hypot(ap1, b1), math.hypot(ap2, b2)
    hp1 = math.degrees(math.atan2(b1, ap1)) % 360
    hp2 = math.degrees(math.atan2(b2, ap2)) % 360
    dL = L2 - L1
    dC = Cp2 - Cp1
    if Cp1 * Cp2 == 0:
        dh = 0
    elif abs(hp2 - hp1) <= 180:
        dh = hp2 - hp1
    elif hp2 - hp1 > 180:
        dh = hp2 - hp1 - 360
    else:
        dh = hp2 - hp1 + 360
    dH = 2 * math.sqrt(Cp1 * Cp2) * math.sin(math.radians(dh / 2))
    Lb = (L1 + L2) / 2
    Cpb = (Cp1 + Cp2) / 2
    if Cp1 * Cp2 == 0:
        hb = hp1 + hp2
    elif abs(hp1 - hp2) <= 180:
        hb = (hp1 + hp2) / 2
    elif hp1 + hp2 < 360:
        hb = (hp1 + hp2 + 360) / 2
    else:
        hb = (hp1 + hp2 - 360) / 2
    T = (1 - 0.17 * math.cos(math.radians(hb - 30)) + 0.24 * math.cos(math.radians(2 * hb))
         + 0.32 * math.cos(math.radians(3 * hb + 6)) - 0.20 * math.cos(math.radians(4 * hb - 63)))
    dth = 30 * math.exp(-(((hb - 275) / 25) ** 2))
    RC = 2 * math.sqrt(Cpb ** 7 / (Cpb ** 7 + 25 ** 7))
    SL = 1 + (0.015 * (Lb - 50) ** 2) / math.sqrt(20 + (Lb - 50) ** 2)
    SC = 1 + 0.045 * Cpb
    SH = 1 + 0.015 * Cpb * T
    RT = -math.sin(math.radians(2 * dth)) * RC
    return math.sqrt((dL / SL) ** 2 + (dC / SC) ** 2 + (dH / SH) ** 2
                     + RT * (dC / SC) * (dH / SH))


def hexs(rgb):
    return "#%02x%02x%02x" % tuple(rgb)


def mode_color(px, x0, x1, y0, y1):
    cnt = Counter()
    for y in range(y0, y1):
        for x in range(x0, x1):
            cnt[px[x, y][:3]] += 1
    top, n = cnt.most_common(1)[0]
    return top, n, (x1 - x0) * (y1 - y0)


def nonbg_mode(px, x0, x1, y0, y1, bg, tol=12):
    cnt = Counter()
    for y in range(y0, y1):
        for x in range(x0, x1):
            c = px[x, y][:3]
            if all(abs(c[i] - bg[i]) <= tol for i in range(3)):
                continue
            cnt[c] += 1
    if not cnt:
        return None
    return cnt.most_common(1)[0][0]


def text_extremum(px, x0, x1, y0, y1, want_dark):
    best, best_l = None, (2.0 if want_dark else -1.0)
    for y in range(y0, y1):
        for x in range(x0, x1):
            c = px[x, y][:3]
            lum = rel_lum(c)
            if (want_dark and lum < best_l) or ((not want_dark) and lum > best_l):
                best, best_l = c, lum
    return best


def saturated_pixel(px, x0, x1, y0, y1):
    best, best_s = None, -1
    for y in range(y0, y1):
        for x in range(x0, x1):
            c = px[x, y][:3]
            s = max(c) - min(c)
            if s > best_s:
                best, best_s = c, s
    return best


def scan_long_run_row(px, xs, ys, min_run, exclude):
    """逐行找“同一颜色连续游程 >= min_run”的行（分隔线是满宽单色；两个按钮的描边行
    虽然也很长，但中间有 12px 间隙，游程只有 ~200px，因此不会被误判成列表分隔线）。"""
    for y in ys:
        max_run, max_color = 0, None
        run, color = 0, None
        for x in xs:
            c = px[x, y][:3]
            if c == color:
                run += 1
            else:
                color, run = c, 1
            if run > max_run:
                max_run, max_color = run, color
        if max_run >= min_run and max_color not in exclude:
            return max_color, y
    return None, None


def scan_line(px, xs, ys, horizontal, min_frac, exclude):
    """扫描行/列，返回第一个“单一颜色占比 >= min_frac 且不等于 exclude”的行/列色。"""
    for q in (ys if horizontal else xs):
        if horizontal:
            cnt = Counter(px[x, q][:3] for x in xs)
        else:
            cnt = Counter(px[q, y][:3] for y in ys)
        top, n = cnt.most_common(1)[0]
        total = len(xs) if horizontal else len(ys)
        if n >= total * min_frac and top not in exclude:
            return top, q
    return None, None


def sample_role(role, px, theme, shot, w, h):
    """按角色取一个实测色；坐标基于 450x670 客户区实测（见 docs\\VISUAL_ROUTE.md 坐标表）。"""
    want_dark = theme == "light"
    page_bg = mode_color(px, 2, 6, 150, 560)[0]
    if role == "page_bg":
        return page_bg
    if role == "header_bg":
        return mode_color(px, 320, 430, 34, 58)[0]
    if role == "tab_active_bg":
        tx = shot.get("tab_x")
        if tx is None or tx < 0:
            tx = TABS_CENTER_X[0]      # logs 页选中项仍是主页
        return mode_color(px, tx - 16, tx + 16, 39, 55)[0]
    if role == "tab_text":
        tx = shot.get("tab_x")
        if tx is None or tx < 0:
            tx = TABS_CENTER_X[0]
        return text_extremum(px, tx - 13, tx + 13, 40, 56, want_dark)
    if role == "tab_text_off":
        tx = shot.get("tab_x")
        if tx is None or tx < 0:
            tx = TABS_CENTER_X[0]
        other = TABS_CENTER_X[3] if tx != TABS_CENTER_X[3] else TABS_CENTER_X[1]
        return text_extremum(px, other - 13, other + 13, 40, 56, want_dark)
    if role == "header_border":
        c, _ = scan_line(px, list(range(15, 436)), list(range(60, 75)), True, 0.95, {page_bg})
        return c
    if role == "panel_top_border":
        c, _ = scan_line(px, list(range(15, 436)), list(range(618, 628)), True, 0.95, {page_bg})
        return c
    if role == "divider":
        if shot["tab"] != "filters":
            return None
        # 过滤列表的行分隔线是满宽单色线（游程 ~420px）；按钮描边行中间有间隙（游程 ~200px），
        # 之前用“行众数占比≥0.6”会把两个并排按钮的上下描边误判成分隔线（实测 #bdc0c4）。
        c, _ = scan_long_run_row(px, list(range(14, 437)), list(range(150, 600)), 380, {page_bg})
        return c
    if role == "textarea_bg":
        if shot["tab"] != "rules":
            return None
        return mode_color(px, 150, 400, 200, 300)[0]
    if role == "dropdown_bg":
        if shot["tab"] != "settings":
            return None
        return mode_color(px, 30, 120, 148, 163)[0]
    if role == "button_bg":
        if shot["tab"] != "settings":
            return None
        return mode_color(px, 30, 88, 516, 537)[0]
    if role == "input_border":
        if shot["tab"] != "settings":
            return None
        bg = mode_color(px, 30, 120, 148, 163)[0]
        c, _ = scan_line(px, list(range(26, 162)), list(range(135, 176)), True, 0.80, {page_bg, bg})
        return c
    if role == "button_border":
        if shot["tab"] != "settings":
            return None
        bg = mode_color(px, 30, 88, 516, 537)[0]
        c, _ = scan_line(px, list(range(26, 160)), list(range(508, 516)), True, 0.80, {page_bg, bg})
        return c
    if role == "primary_btn_bg":
        return mode_color(px, 20, 430, 636, 650)[0]
    if role == "primary_btn_border":
        fill = mode_color(px, 20, 430, 636, 650)[0]
        c, _ = scan_line(px, list(range(20, 431)), list(range(655, 668)), True, 0.50, {page_bg, fill})
        return c
    if role == "section_header_bg":
        if shot["tab"] != "settings":
            return None
        return mode_color(px, 100, 380, 75, 89)[0]
    if role == "section_border":
        if shot["tab"] != "settings":
            return None
        c, _ = scan_line(px, list(range(430, 448)), list(range(100, 600)), False, 0.50, {page_bg})
        return c
    if role == "donate":
        if shot["tab"] != "home":
            return None
        return saturated_pixel(px, 350, 400, 4, 28)
    if role == "switch_on":
        if shot["tab"] != "filters":
            return None
        return nonbg_mode(px, 399, 431, 136, 154, page_bg)
    if role == "switch_off":
        if shot["tab"] != "filters":
            return None
        return nonbg_mode(px, 399, 431, 245, 263, page_bg)
    if role == "body_text":
        if shot["tab"] != "settings":
            return None
        return text_extremum(px, 20, 300, 300, 360, want_dark)
    if role == "muted_text":
        if shot["tab"] != "settings":
            return None
        # 说明文字「选择您偏好的语言」实测在 y=183..193（y=146..163 是语言下拉内部，取到的是正文黑字）。
        return text_extremum(px, 20, 146, 181, 195, want_dark)
    return None


def main():
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace", line_buffering=True)
    if not os.path.exists(REPORT):
        print(f"VISUALROUTE_ANALYZE=FAIL 缺少 {REPORT}")
        return 2
    with open(REPORT, "r", encoding="utf-8") as f:
        report = json.load(f)
    shots = report.get("shots", [])
    if len(shots) != 10:
        print(f"VISUALROUTE_ANALYZE=FAIL 截图数量={len(shots)}，期望 10")
        return 1

    per_shot, role_samples = [], {}
    problems = []
    for s in shots:
        theme, path = s["theme"], s["path"]
        if not os.path.exists(path):
            problems.append(f"{path} 不存在")
            continue
        im = Image.open(path).convert("RGB")
        px = im.load()
        w, h = im.size
        cnt = Counter(px[x, y] for y in range(h) for x in range(w))
        top, n = cnt.most_common(1)[0]
        entry = {
            "theme": theme, "index": s["index"], "tab": s["tab"], "path": path,
            "size": [w, h], "size_ok": [w, h] == list(SIZE),
            "unique_colors": len(cnt), "mode_color": hexs(top),
            "mode_share": round(n / (w * h), 4),
            "blank": not (len(cnt) >= 40 and n / (w * h) <= 0.97),
        }
        roles = role_samples.setdefault(theme, {})
        for role in EXPECTED:
            v = sample_role(role, px, theme, s, w, h)
            if v is not None:
                roles.setdefault(role, []).append(v)

        # 版面：最右墨迹（排除浮动滚动条灰）＋底部视口裁切
        page_lum = rel_lum(mode_color(px, 2, 6, 150, 560)[0])
        max_ink_x = -1
        for y in range(CONTENT_TOP, CONTENT_BOTTOM):
            for x in range(w):
                c = px[x, y]
                if abs(rel_lum(c) - page_lum) > 0.28:
                    if x >= 438 and (c in SCROLLBAR_COLORS or max(c) - min(c) <= 8):
                        continue
                    if x > max_ink_x:
                        max_ink_x = x
        bottom_ink = 0
        for y in range(CONTENT_BOTTOM - 6, CONTENT_BOTTOM + 8):
            for x in range(8, w - 8):
                if abs(rel_lum(px[x, y]) - page_lum) > 0.28:
                    bottom_ink += 1
        entry["max_ink_x"] = max_ink_x
        entry["overflow_right"] = max_ink_x >= 444
        entry["bottom_ink_pixels"] = bottom_ink
        per_shot.append(entry)

        if entry["blank"]:
            problems.append(f"{theme}-{s['index']}-{s['tab']} 疑似空白（唯一色={len(cnt)}，主色占比={entry['mode_share']}）")
        if not entry["size_ok"]:
            problems.append(f"{theme}-{s['index']} 尺寸={w}x{h}，期望 {SIZE[0]}x{SIZE[1]}")
        if entry["overflow_right"]:
            problems.append(f"{theme}-{s['index']}-{s['tab']} 右缘墨迹达 x={max_ink_x}（>=444，可能横向溢出/裁切）")

    # ---- 逐角色实测中位色 + ΔE ----
    role_out = {}
    for theme, rr in role_samples.items():
        idx = 0 if theme == "light" else 1
        out = {}
        for role, vals in rr.items():
            if not vals:
                continue
            try:
                med = sorted(vals, key=rel_lum)[len(vals) // 2]
            except TypeError:
                med = vals[len(vals) // 2]
            exp = EXPECTED[role][idx]
            de = ciede2000(med, exp)
            tol = LINE_TEXT_TOL if role in (
                "header_border", "panel_top_border", "divider", "input_border", "button_border",
                "primary_btn_border", "section_border", "tab_text", "tab_text_off",
                "body_text", "muted_text") else FILL_TOL
            out[role] = {
                "measured": hexs(med), "measured_rgb": list(med),
                "expected": hexs(exp), "delta_e": round(de, 2), "tol": tol,
                "ok": de <= tol, "samples": [list(v) for v in vals],
                "intentional": role in INTENTIONAL,
            }
        role_out[theme] = out

    # ---- 五类归并（intentional 角色不进专项判定） ----
    class_out = {}
    for theme in ("light", "dark"):
        rr = role_out.get(theme, {})
        class_out[theme] = {}
        for cls, members in CLASSES.items():
            rows = [(m, rr[m]) for m in members if m in rr]
            if not rows:
                continue
            worst = max(rows, key=lambda kv: kv[1]["delta_e"])
            class_out[theme][cls] = {
                "roles": [{"role": m, "measured": v["measured"], "expected": v["expected"],
                           "delta_e": v["delta_e"]} for m, v in rows],
                "worst_role": worst[0], "worst_delta_e": worst[1]["delta_e"],
                "pass": all(v["delta_e"] <= v["tol"] for _, v in rows if not v["intentional"]),
            }

    intentional_out = {}
    for theme in ("light", "dark"):
        rr = role_out.get(theme, {})
        for role, note in INTENTIONAL.items():
            if role in rr:
                v = rr[role]
                intentional_out.setdefault(role, {"light": None, "dark": None, "reason": note})
                intentional_out[role][theme] = {
                    "measured": v["measured"], "expected": v["expected"], "delta_e": v["delta_e"]}
    # 底部 4px 黑条：Go page_black_strip #000000 / Rust 改为页底留白 6px（UI_FIX_2.md:55、app.rs:390-391）
    intentional_out["page_black_strip"] = {
        "light": {"measured": "Rust 无黑条：客户区 y664..669 = #f5f8fa（页底）",
                  "expected": "#000000（Go y627..630 四行纯黑）"},
        "dark": {"measured": "Rust 无黑条：客户区 y664..669 = #2f343c（页底）",
                 "expected": "#000000（Go y627..630 四行纯黑）"},
        "reason": "UI_FIX_2.md:55 / app.rs:390-391：bottom panel 高 46 = 按钮 40 + 页底留白 6，用留白替代 Go 的 4px 黑条",
    }

    # ---- 拼图（2 主题 × 5 页） ----
    labels = {1: "主页", 2: "过滤列表", 3: "规则", 4: "设置", 5: "主页-日志"}
    theme_cn = {"light": "浅色", "dark": "深色"}
    cell_w, cell_h, pad, gap, lab_h = SIZE[0], SIZE[1], 10, 8, 24
    montage = Image.new("RGB", (pad * 2 + 5 * cell_w + 4 * gap,
                                pad * 2 + 2 * (cell_h + lab_h) + gap), (238, 238, 238))
    try:
        font = ImageFont.truetype(r"C:\Windows\Fonts\msyh.ttc", 15)
    except Exception:
        font = ImageFont.load_default()
    dr = ImageDraw.Draw(montage)
    for row, theme in enumerate(("light", "dark")):
        for col in range(5):
            item = next((p for p in per_shot if p["theme"] == theme and p["index"] == col + 1), None)
            x0 = pad + col * (cell_w + gap)
            y0 = pad + row * (cell_h + lab_h + gap)
            dr.rectangle([x0, y0, x0 + cell_w, y0 + lab_h], fill=(32, 38, 48))
            dr.text((x0 + 6, y0 + 4), f"{theme_cn[theme]} {col + 1} {labels[col + 1]}",
                    fill=(255, 255, 255), font=font)
            if item:
                montage.paste(Image.open(item["path"]).convert("RGB"), (x0, y0 + lab_h))
    montage.save(OUT_MONTAGE)

    for s in per_shot:
        print("shot {t}-{i}-{tab}: {w}x{h} colors={u} mode={m}({p:.1%}) max_ink_x={mx} overflow={ov} bottom_ink={bi}".format(
            t=s["theme"], i=s["index"], tab=s["tab"], w=s["size"][0], h=s["size"][1],
            u=s["unique_colors"], m=s["mode_color"], p=s["mode_share"], mx=s["max_ink_x"],
            ov=s["overflow_right"], bi=s["bottom_ink_pixels"]))
    for theme in ("light", "dark"):
        print(f"-- {theme} --")
        for role, v in role_out.get(theme, {}).items():
            flag = " INTENTIONAL" if v["intentional"] else ""
            print(f"   {role:20s} {v['measured']} vs {v['expected']} dE={v['delta_e']:5.2f}"
                  f" tol={v['tol']}{'' if v['ok'] or v['intentional'] else '  <== 超阈值'}{flag}")
        for cls, v in class_out.get(theme, {}).items():
            print(f"   [{cls}] worst={v['worst_role']} dE={v['worst_delta_e']} pass={v['pass']}")

    payload = {
        "generated_at": datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
        "source_report": REPORT,
        "binary": report.get("binary"), "binary_sha256": report.get("binary_sha256"),
        "binary_mtime": report.get("binary_mtime"),
        "ia_note": report.get("ia_note"),
        "tab_names": report.get("tab_names"),
        "theme_probe": report.get("theme_probe"),
        "shots": per_shot,
        "roles": role_out,
        "classes": class_out,
        "intentional_diffs": intentional_out,
        "montage": OUT_MONTAGE,
        "expectation_source": "docs\\PALETTE_MEASURED.md §1（Go 原版实机像素，2026-09 采样；对象指纹已变，仅作对照基线）",
        "problems": problems,
    }
    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    print("problems:", problems if problems else "无")
    print(f"montage -> {OUT_MONTAGE}")
    print(f"colors  -> {OUT_JSON}")
    hard = [p for p in problems]
    if hard:
        print(f"VISUALROUTE_ANALYZE=FAIL problems={len(hard)}")
        return 1
    print("VISUALROUTE_ANALYZE=PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
