# theme=visual-route status=active date=2026-12-11
"""visual_route_gate.py —— 界面核对产物的只读复验门（S3/S4 可复跑命令）。

只读：不启动应用、不写任何文件（除 stdout）。四种模式：
  --check layout  10 张截图：尺寸/非纯色/横向溢出（最右墨迹 ≤440）
  --check tabs    页签：4 簇位置 + 浅色选中/未选中文字色 + 深色文字色
  --check report  capture-report.json：10 张、客户区 450x670、主题切换两轮都成功
  --selftest      反例自检：坏样本（纯色图 / 选中未选中同色）必须判 FAIL

退出码：0 = PASS，1 = 判据不满足，2 = 环境问题（缺文件/缺库）。
末行固定：GATE_LAYOUT=PASS|FAIL、GATE_TABS=PASS|FAIL、GATE_REPORT=PASS|FAIL、GATE_SELFTEST=PASS|FAIL
"""
import json
import os
import sys

try:
    import numpy as np
    from PIL import Image
except Exception as e:  # 环境缺库按 exit 2，不能静默当通过
    print("ENV_MISSING=%s" % e)
    sys.exit(2)

SHOT_DIR = r"E:\zen-accept\visual\shots"
REPORT = r"E:\zen-accept\visual\work\capture-report.json"
THEMES = ("light", "dark")
PAGES = (("1", "home"), ("2", "filters"), ("3", "rules"), ("4", "settings"), ("5", "home-logs"))
SIZE = (450, 670)
PAGE_BG = {"light": (0xF5, 0xF8, 0xFA), "dark": (0x2F, 0x34, 0x3C)}
TAB_BG = {"light": (0xD7, 0xDA, 0xDD), "dark": (0x47, 0x4F, 0x5C)}
SLOTS = ((17, 58), (82, 151), (174, 215), (241, 282))
SLOT_CENTERS = (37.5, 116.5, 194.5, 261.5)
TAB_TEXT_SEL = (0x1C, 0x21, 0x27)
TAB_TEXT_OFF_LIGHT = (0x5F, 0x6B, 0x7C)
TAB_TEXT_DARK = (0xFF, 0xFF, 0xFF)
CLUSTER_TOL = 8
COLOR_TOL = 12
MIN_CHAN_DIFF = 25
MAX_INK_X = 440


def load(theme, index, tab):
    path = os.path.join(SHOT_DIR, "%s-%s-%s.png" % (theme, index, tab))
    if not os.path.isfile(path):
        return None, path
    return np.asarray(Image.open(path).convert("RGB"), dtype=np.int16), path


def text_ink(arr, slot, dark):
    """槽内“文字墨迹”代表色：浅色取最暗众数、深色取最亮众数（排除页面底/页签底色）。"""
    x0, x1 = slot
    sub = arr[30:61, x0:x1].reshape(-1, 3)
    keep = []
    for c in sub:
        if max(abs(int(c[0]) - b) for b in PAGE_BG["light"]) <= 6:
            continue
        if max(abs(int(c[0]) - b) for b in PAGE_BG["dark"]) <= 6:
            continue
        key = tuple(int(v) for v in c)
        if key in (TAB_BG["light"], TAB_BG["dark"]):
            continue
        keep.append(key)
    if not keep:
        return None, 0
    uniq, counts = np.unique(np.asarray(keep, dtype=np.int16), axis=0, return_counts=True)
    keys = [tuple(int(v) for v in u) for u in uniq]
    idx = int(np.argmax([sum(k) for k in keys])) if dark else int(np.argmin([sum(k) for k in keys]))
    return keys[idx], int(counts[idx])


def active_slot(arr, theme):
    """按页签激活底色像素数判定选中槽。"""
    bg = np.asarray(TAB_BG[theme], dtype=np.int16)
    counts = []
    for x0, x1 in SLOTS:
        sub = arr[32:60, x0:x1]
        counts.append(int(np.sum(np.all(np.abs(sub - bg) <= 3, axis=2))))
    return counts.index(max(counts)), counts


def check_layout():
    fails = []
    rows = []
    for theme in THEMES:
        for index, tab in PAGES:
            arr, path = load(theme, index, tab)
            if arr is None:
                fails.append("缺图：%s" % path)
                continue
            h, w = arr.shape[:2]
            if (w, h) != SIZE:
                fails.append("%s 尺寸 %dx%d != %dx%d" % (os.path.basename(path), w, h, *SIZE))
                continue
            uniq = len(np.unique(arr.reshape(-1, 3), axis=0))
            colors, counts = np.unique(arr.reshape(-1, 3), axis=0, return_counts=True)
            mode_share = float(counts.max()) / float(w * h)
            if uniq < 40 or mode_share > 0.97:
                fails.append("%s 疑似纯色（唯一色=%d，众数占比=%.4f）" % (os.path.basename(path), uniq, mode_share))
            bg = np.asarray(PAGE_BG[theme], dtype=np.int16)
            page_lum = float(np.mean(bg))
            region = arr[75:616, :, :]
            lum = (0.2126 * region[:, :, 0] + 0.7152 * region[:, :, 1] + 0.0722 * region[:, :, 2]) / 255.0
            # 相对亮度近似：直接和页面底亮度比较（判据沿用脚本主逻辑的 rel 亮度差 0.28）
            rel = lum ** 2.2
            page_rel = (page_lum / 255.0) ** 2.2
            ink = np.abs(rel - page_rel) > 0.28
            neutral = (region.max(axis=2) - region.min(axis=2)) <= 8
            for x in range(SIZE[0] - 1, -1, -1):
                col = ink[:, x]
                if not col.any():
                    continue
                if x >= 438 and bool(np.all(neutral[col])):
                    continue
                mx = x
                break
            else:
                mx = -1
            if mx >= MAX_INK_X:
                fails.append("%s 最右墨迹 x=%d（>=%d）" % (os.path.basename(path), mx, MAX_INK_X))
            rows.append((os.path.basename(path), w, h, uniq, round(mode_share, 4), mx))
    print("shot  size   uniq  mode_share  max_ink_x")
    for r in rows:
        print("%-26s %dx%d %5d  %.4f  %s" % r)
    return fails


def check_tabs():
    fails = []
    for theme in THEMES:
        dark = theme == "dark"
        for index, tab in PAGES:
            arr, path = load(theme, index, tab)
            if arr is None:
                fails.append("缺图：%s" % path)
                continue
            bg = np.asarray(PAGE_BG[theme], dtype=np.int16)
            # 页签栏非底色墨迹的分簇（y=27..66），只用于位置检查
            band = arr[27:67, :, :]
            lum = 0.2126 * band[:, :, 0] + 0.7152 * band[:, :, 1] + 0.0722 * band[:, :, 2]
            ink = np.abs(lum - float(np.mean(0.2126 * bg[0] + 0.7152 * bg[1] + 0.0722 * bg[2]))) > 12
            xs = np.where(ink.any(axis=0))[0]
            x0, x1 = int(xs.min()), int(xs.max())
            if not ink.any():
                fails.append("%s 页签栏无墨迹" % os.path.basename(path))
                continue
            mask = ink.any(axis=0)
            clusters = []
            start = None
            gap = 0
            for x in range(SIZE[0]):
                if mask[x]:
                    if start is None:
                        start = x
                    gap = 0
                else:
                    if start is not None:
                        gap += 1
                        if gap >= 14:
                            clusters.append((start, x - gap))
                            start = None
            if start is not None:
                clusters.append((start, SIZE[0] - 1))
            if len(clusters) != 4:
                fails.append("%s 页签簇数=%d（期望 4；%s）" % (os.path.basename(path), len(clusters), clusters))
                continue
            centers = [round((a + b) / 2.0, 1) for a, b in clusters]
            for want, got in zip(SLOT_CENTERS, centers):
                if abs(want - got) > CLUSTER_TOL:
                    fails.append("%s 簇中心 %.1f 偏离期望 %.1f（±%d）" % (os.path.basename(path), got, want, CLUSTER_TOL))
            sel, counts = active_slot(arr, theme)
            inks = []
            for slot in SLOTS:
                c, n = text_ink(arr, slot, dark)
                inks.append(c)
            if theme == "light":
                if inks[sel] is None:
                    fails.append("%s 选中槽无文字墨迹" % os.path.basename(path))
                    continue
                if any(abs(inks[sel][i] - TAB_TEXT_SEL[i]) > COLOR_TOL for i in range(3)):
                    fails.append("%s 选中页签字 %s != #1c2127（±%d）" % (os.path.basename(path), inks[sel], COLOR_TOL))
                for k, c in enumerate(inks):
                    if k == sel:
                        continue
                    if c is None or any(abs(c[i] - TAB_TEXT_OFF_LIGHT[i]) > COLOR_TOL for i in range(3)):
                        fails.append("%s 未选中页签字 %s != #5f6b7c（±%d）" % (os.path.basename(path), c, COLOR_TOL))
                dmax = max(abs(inks[sel][i] - inks[k][i]) for i in range(3) for k in range(4) if k != sel and inks[k] is not None)
                if dmax < MIN_CHAN_DIFF:
                    fails.append("%s 选中/未选中文字色最大通道差=%d（<%d）" % (os.path.basename(path), dmax, MIN_CHAN_DIFF))
            else:
                for c in inks:
                    if c is None or any(abs(c[i] - TAB_TEXT_DARK[i]) > COLOR_TOL for i in range(3)):
                        fails.append("%s 页签字 %s != #ffffff（±%d）" % (os.path.basename(path), c, COLOR_TOL))
            print("%-26s clusters=%s centers=%s sel=%d inks=%s" % (os.path.basename(path), clusters, centers, sel, inks))
    return fails


def check_report():
    fails = []
    if not os.path.isfile(REPORT):
        return ["报告不存在：%s" % REPORT]
    with open(REPORT, "r", encoding="utf-8-sig") as fh:
        rep = json.load(fh)
    shots = rep.get("shots") or []
    if len(shots) != 10:
        fails.append("报告 shots=%d（期望 10）" % len(shots))
    for s in shots:
        if s.get("client_w") != 450 or s.get("client_h") != 670:
            fails.append("%s 客户区=%sx%s（期望 450x670）" % (s.get("path"), s.get("client_w"), s.get("client_h")))
        if not os.path.isfile(s.get("path", "")):
            fails.append("报告引用的图不存在：%s" % s.get("path"))
    probes = rep.get("theme_probe") or []
    if len(probes) != 2:
        fails.append("theme_probe 条数=%d（期望 2）" % len(probes))
    for p in probes:
        note = str(p.get("note", ""))
        if "switched=True" not in note:
            fails.append("主题切换未成功：theme=%s note=%s" % (p.get("theme"), note[:80]))
    sha = str(rep.get("binary_sha256", ""))
    if not sha.startswith("81e5404"):
        fails.append("报告 binary_sha256=%s（不是本次修复后的构建）" % sha[:16])
    print("report shots=%d probes=%d binary=%s" % (len(shots), len(probes), sha[:16]))
    return fails


def selftest():
    """反例：纯色图应判纯色；浅色选中/未选中同色应判页签字不达标。"""
    fails = []
    blank = np.tile(np.asarray(PAGE_BG["light"], dtype=np.int16), (670, 450, 1))
    uniq = len(np.unique(blank.reshape(-1, 3), axis=0))
    share = float(np.unique(blank.reshape(-1, 3), axis=0, return_counts=True)[1].max()) / (450 * 670)
    if not (uniq < 40 or share > 0.97):
        fails.append("自检失败：纯色图未被判为纯色（uniq=%d share=%.4f）" % (uniq, share))

    # 坏页签：4 个槽位置正确但文字全部 #000000（改前缺陷形态）
    bad = blank.copy()
    for x0, x1 in SLOTS:
        bad[38:52, x0 + 12:x0 + 30, :] = (0, 0, 0)
    sel, _ = active_slot(bad, "light")
    inks = [text_ink(bad, slot, False)[0] for slot in SLOTS]
    if inks[sel] == (0, 0, 0) and any(abs(inks[sel][i] - TAB_TEXT_SEL[i]) > COLOR_TOL for i in range(3)):
        pass
    else:
        fails.append("自检失败：坏页签样本未被判为选中色不达标（sel=%d inks=%s）" % (sel, inks))
    inside = (inks[sel][0] <= 8 and inks[sel][1] <= 8 and inks[sel][2] <= 8)
    if not inside:
        fails.append("自检失败：坏页签样本未显示近黑文字（%s）" % (inks[sel],))
    print("selftest blank(uniq=%d share=%.4f) bad_tab_ink=%s -> expect FAIL" % (uniq, share, inks[sel]))
    return fails


def main(argv):
    mode = ""
    for i, a in enumerate(argv):
        if a == "--check" and i + 1 < len(argv):
            mode = argv[i + 1]
    if mode == "layout":
        fails = check_layout()
        print("GATE_LAYOUT=%s" % ("FAIL" if fails else "PASS"))
    elif mode == "tabs":
        fails = check_tabs()
        print("GATE_TABS=%s" % ("FAIL" if fails else "PASS"))
    elif mode == "report":
        fails = check_report()
        print("GATE_REPORT=%s" % ("FAIL" if fails else "PASS"))
    elif mode == "selftest":
        fails = selftest()
        print("GATE_SELFTEST=%s" % ("FAIL" if fails else "PASS"))
    else:
        print("ENV_MISSING=--check layout|tabs|report|selftest")
        return 2
    for f in fails[:10]:
        print("  x " + f)
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
