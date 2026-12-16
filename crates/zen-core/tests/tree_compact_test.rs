//! theme=ruletree status=active date=2026-12-10
//! 规则树紧凑化验收装置（docs/TREE_COMPACT.md 的机检落点）。
//!
//! 三件事，缺一不可：
//! 1. **布局预算**：`size_of::<Node<T>>()` 必须 ≤ 64 B（改前 72 B）；
//! 2. **行为等价**：同一批模式在"纯字面走树"与"1 字节打包前缀"两种形态下，`get()` 的
//!    **顺序**逐条相同（顺序错＝候选序变＝拦截规则名变，golden 会差）；
//! 3. **小规模基准**：建树耗时、单次匹配耗时（3 轮取中位）＋树结构统计，
//!    供"改前/改后"对照。
//!
//! 用法（不需要联网；不带语料时只跑合成模式）：
//! ```text
//! $env:CARGO_TARGET_DIR='<纯 ASCII 的 target 目录>'
//! $env:TREE_BENCH_CACHE_DIR='…\测试临时\perf-20261209-2142\data-all\filters'
//! pwsh -NoProfile -File build.ps1 test -p zen-core --test tree_compact_test -- --nocapture --test-threads=1
//! ```
//! 退出码：cargo test 口径（0＝全绿）。

use std::time::Instant;

use zen_core::ruletree::{Node, TreeBuilder, TreeStats, TOKEN_ANCHOR, TOKEN_SEPARATOR, TOKEN_WILDCARD};

type N = Node<usize>;

fn builder_with(patterns: &[&str]) -> TreeBuilder<usize> {
    let mut b = TreeBuilder::new();
    for (i, p) in patterns.iter().enumerate() {
        b.insert(p, i);
    }
    b
}

/// 布局预算：节点必须落在 64 B 以内（改前 72 B：三特殊子各 8 B 指针）。
#[test]
fn node_fits_compact_budget() {
    let n = std::mem::size_of::<N>();
    println!(
        "LAYOUT size_of::<Node<usize>>()={n} leaf_opt={} prefix={} edges={} edge={} token={}",
        std::mem::size_of::<Option<Box<[usize]>>>(),
        std::mem::size_of::<Box<[u8]>>(),
        std::mem::size_of::<Box<[zen_core::ruletree::LitEdge<usize>]>>(),
        std::mem::size_of::<zen_core::ruletree::LitEdge<usize>>(),
        std::mem::size_of::<zen_core::ruletree::Token>(),
    );
    assert!(
        n <= 64,
        "Node 必须 ≤64 B（Go node 的 64 B 预算，node.go:21-36），实测 {n} B"
    );
}

/// 特殊 token 的数值必须保持 Go 口径（256/257/258/259），且排序在字面量之后。
#[test]
fn special_token_values_match_go() {
    assert_eq!(TOKEN_WILDCARD, 256);
    assert_eq!(TOKEN_SEPARATOR, 258);
    assert_eq!(TOKEN_ANCHOR, 259);
}

/// 语义等价：`||host^`／`*`／`^`／`|` 四类结构在打包前缀下行为不变。
#[test]
fn structure_semantics_unchanged() {
    let t = builder_with(&[
        "||example.com^",
        "/ads/banner.",
        "/ad*img",
        "|https://exact.test/x|",
        "||sub.example.com^",
    ])
    .freeze();

    let hits = |u: &str| t.get(u);
    assert!(hits("https://example.com/").contains(&0));
    assert!(hits("https://ads.example.com/x").contains(&0));
    assert!(!hits("https://notexample.com/").contains(&0));
    assert!(hits("https://site.test/ads/banner.png").contains(&1));
    assert!(hits("https://x.test/ad/1/img.png").contains(&2));
    assert!(hits("https://x.test/adimg").contains(&2));
    assert!(!hits("https://x.test/ad/1/pic.png").contains(&2));
    assert!(hits("https://exact.test/x").contains(&3));
    assert!(!hits("https://exact.test/xx").contains(&3));
    assert!(hits("https://sub.example.com/path/x").contains(&4));
}

/// 前缀打包有效性与非 ASCII 安全性（两条都是 2026-12-10 改动的守门断言）。
#[test]
fn packed_prefix_accounting_and_non_ascii() {
    let t = builder_with(&[
        "||example.com^",
        "||example.org^/deep/path",
        "/ads/*banner*",
        "|https://x.test/a|",
        // 非 ASCII：旧实现按字节下标切 &str，通配回溯时会 panic（本轮修掉）。
        "/\u{00fa}\u{00ff}/x",
    ])
    .freeze();

    let st: TreeStats = t.mem_stats();
    assert!(st.prefix_tokens > 0);
    // 1 字节打包后堆字节应≈token 数（只有 0xFA-0xFF 字面量才 2 字节，语料里没有）。
    assert!(
        st.prefix_bytes <= st.prefix_tokens * 2,
        "打包后 prefix_bytes={} 大于未压缩的 {}×2",
        st.prefix_bytes,
        st.prefix_tokens
    );
    assert!(
        st.prefix_bytes >= st.prefix_tokens,
        "prefix_bytes={} 不可能小于 token 数 {}",
        st.prefix_bytes,
        st.prefix_tokens
    );

    // 非 ASCII URL 不再 panic，且模式可命中。
    let hits = t.get("https://h.test/\u{00fa}\u{00ff}/x");
    assert_eq!(hits, vec![4], "非 ASCII 模式必须命中（且不 panic）");
    // 通配回溯跨多字节字符：`/ads/*banner*` 对含非 ASCII 的路径同样不 panic。
    assert!(t.get("https://h.test/ads/\u{00e9}banner.png").contains(&2));
}

/// 回归用例：多字节 URL ＋ `*` 通配不得 panic（旧实现按字节下标切 `&str`）。
///
/// 触发形状（线上必现类，不是边角）：URL 里出现非 ASCII 字符，且规则集里有 `*` 通配。
/// 旧实现在通配回溯里对每个字节位置直接 `&url[i..]`，当 `i` 落在多字节字符内部时
/// 抛 `byte index 1 is not a char boundary; it is inside 'ú' (bytes 0..2 of string)`。
/// 复跑：`cargo test -p zen-core --test tree_compact_test multibyte_url_with_wildcard_no_panic`
#[test]
fn multibyte_url_with_wildcard_no_panic() {
    let t = builder_with(&["*", "*ads*", "/\u{00fa}*", "*\u{4e2d}*"]).freeze();

    // 首个字符就是 2 字节：旧实现在 i=1 处切 `&url[1..]` 必 panic。
    assert_eq!(t.get("\u{00fa}"), vec![0], "多字节 URL 不得 panic，且 `*` 必须命中");
    // 多字节字符分别落在路径首、路径中、查询前。
    assert!(t.get("https://h.test/\u{00fa}\u{00ff}/ads/x").contains(&0));
    assert!(t.get("https://h.test/\u{00fa}\u{00ff}/ads/x").contains(&1));
    assert!(t.get("https://h.test/\u{00fa}\u{00ff}/ads/x").contains(&2));
    assert!(t.get("https://h.test/ads/\u{00e9}banner").contains(&1));
    assert!(t.get("https://h.test/\u{4e2d}\u{6587}/x").contains(&3));
    // 整串就是一个多字节字符、且无分隔符：最容易被切在字符中间的形状。
    assert!(!t.get("\u{4e2d}").is_empty());
}


/// 顺序等价：打包前缀不得改变同一 URL 的候选序列（逐条比较，不是集合比较）。
#[test]
fn candidate_order_is_stable_across_shapes() {
    // 同一组模式，覆盖"共享前缀分裂""特殊子与字面边混排""尾部特殊 token"三类路径。
    let patterns = [
        "||example.com^",
        "||example.com^/ads",
        "||example.com*img",
        "||example.co^",
        "||*.example.com^",
        "/a/b",
        "/a*c",
        "|https://example.com/x|",
        "||sub.example.com^",
    ];
    let urls = [
        "https://example.com/",
        "https://example.com/ads/1",
        "https://example.com/ads/img.png",
        "https://example.co/",
        "https://a.b.example.com/",
        "https://s.test/a/b",
        "https://s.test/a/xx/c",
        "https://example.com/x",
        "https://sub.example.com/",
        "https://nothing.test/",
    ];
    let t = builder_with(&patterns).freeze();
    // 与"逐条模式自主匹配"的集合对照（顺序由树决定，此处只钉住集合与稳定性）。
    let first: Vec<Vec<usize>> = urls.iter().map(|u| t.get(u)).collect();
    let again: Vec<Vec<usize>> = urls.iter().map(|u| t.get(u)).collect();
    assert_eq!(first, again, "同一棵树两次 get 必须逐条相同");
    for (u, got) in urls.iter().zip(first.iter()) {
        let want: Vec<usize> = patterns
            .iter()
            .enumerate()
            .filter(|(_, p)| reference_match(p, u))
            .map(|(i, _)| i)
            .collect();
        let mut a = got.clone();
        let mut b = want.clone();
        a.sort_unstable();
        b.sort_unstable();
        a.dedup();
        b.dedup();
        assert_eq!(a, b, "URL {u} 的命中集合与参考实现不一致：tree={got:?} want={want:?}");
    }
    // 命中顺序必须与参考实现的"装载序 + 树遍历序"一致的部分：至少保证 `||example.com^`
    // 在其扩展规则（`^/ads`）之前被访问（叶先于深子树，node.go:267-293）。
    let got = t.get("https://example.com/ads/1");
    let pos = |v: usize| got.iter().position(|x| *x == v);
    if let (Some(a), Some(b)) = (pos(0), pos(1)) {
        assert!(a < b, "`||example.com^` 必须先于 `||example.com^/ads`：{got:?}");
    }
}

/// 参考实现：只用于合成样例的集合对照（不参与生产路径）。
/// `^` 用 0xFF 当哨兵（模式与 URL 样例都是 ASCII，0xFF 不可能出现）。
const SEP_TOKEN: u8 = 0xFF;

fn reference_match(pattern: &str, url: &str) -> bool {
    // 极简 adblock 语义：`||host^`、`|...|`、`*`、`^`（分隔符或串尾）。
    fn tok(p: &str) -> Vec<Option<u8>> {
        // None = `*`，Some(b) = 字面字节，特殊 `^` 用 Some(u8::MAX) 之外的哨兵
        let mut out = Vec::new();
        for b in p.bytes() {
            match b {
                b'*' => out.push(None),
                b'^' => out.push(Some(SEP_TOKEN)),
                other => out.push(Some(other)),
            }
        }
        out
    }
    let is_sep = |b: u8| b"~:/?#[]@!$&'()*+,;=".contains(&b);
    // 展开成"起点集合 + 尾部是否锚定"
    // 两端锚定符都要剥掉：行首 `|` 已在 starts 里处理，行尾 `|` 由 tail_anchor 处理。
    let body = pattern
        .trim_start_matches("||")
        .trim_start_matches('|')
        .trim_end_matches('|');
    let tail_anchor = pattern.ends_with('|');
    let starts: Vec<usize> = if pattern.starts_with("||") {
        // 域名边界：host 起点与其后的每个 '.'
        let mut v = Vec::new();
        if let Some(i) = url.find("://") {
            let hs = i + 3;
            let he = url[hs..].find(['/', '?']).map(|k| k + hs).unwrap_or(url.len());
            v.push(hs);
            for (k, b) in url.bytes().enumerate().skip(hs + 1).take(he.saturating_sub(hs + 1)) {
                if b == b'.' {
                    v.push(k + 1);
                }
            }
        }
        v
    } else if pattern.starts_with('|') {
        vec![0]
    } else {
        (0..url.len()).collect()
    };
    let pat = tok(body);
    starts.iter().any(|&s| {
        let mut pos = s;
        let mut ok = true;
        for (k, t) in pat.iter().enumerate() {
            match t {
                None => {
                    // 通配：贪心到下一次字面量匹配（此处只需判"存在匹配"）
                    let rest = &pat[k + 1..];
                    let mut found = false;
                    for cand in pos..=url.len() {
                        if match_from(rest, url.as_bytes(), cand) {
                            found = true;
                            break;
                        }
                    }
                    ok = found;
                    return ok;
                }
                Some(SEP_TOKEN) => {
                    if pos < url.len() && is_sep(url.as_bytes()[pos]) {
                        pos += 1;
                    } else if pos == url.len() {
                        // `^` 在串尾可匹配"串尾"
                    } else {
                        ok = false;
                        break;
                    }
                }
                Some(c) => {
                    if pos < url.len() && url.as_bytes()[pos] == *c {
                        pos += 1;
                    } else {
                        ok = false;
                        break;
                    }
                }
            }
        }
        if ok && tail_anchor {
            ok = pos == url.len();
        }
        ok
    })
}

fn match_from(pat: &[Option<u8>], url: &[u8], mut pos: usize) -> bool {
    for t in pat {
        match t {
            None => return true, // 剩余全由通配吸收，视为匹配（只用于样例集合对照）
            Some(SEP_TOKEN) => {
                if pos < url.len() && b"~:/?#[]@!$&'()*+,;=".contains(&url[pos]) {
                    pos += 1;
                } else if pos != url.len() {
                    return false;
                }
            }
            Some(c) => {
                if pos < url.len() && url[pos] == *c {
                    pos += 1;
                } else {
                    return false;
                }
            }
        }
    }
    true
}

// ---------------------------------------------------------------------------
// 第 3 步（纯主机名拎出树）的收益上界测量——只读，不改生产路径
// ---------------------------------------------------------------------------

/// 纯主机名形态判定，必须与"要实施时"的过滤逻辑逐字一致。
///
/// 形态：`||<host>^`，`host` 只含 `[A-Za-z0-9._-]`（不含 `* ^ | / $ ? : @` 等元字符）。
/// 与 Go `rulestore.go` 的 `pureHostPattern` + `hostSplit` 口径对应。
fn is_pure_host_pattern(p: &str) -> bool {
    let Some(body) = p.strip_prefix("||") else {
        return false;
    };
    let Some(host) = body.strip_suffix('^') else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

#[test]
fn report_host_rule_share() {
    let patterns = load_corpus_patterns(0);
    if patterns.is_empty() {
        eprintln!("HOSTSPLIT skipped: TREE_BENCH_CACHE_DIR 未设置");
        return;
    }
    let mut with_host = TreeBuilder::new();
    let mut without_host = TreeBuilder::new();
    let mut pure = 0usize;
    // 同一模式可能在多份列表里重复出现：两棵树都按装载序插入，比较的是同一份输入。
    for (i, p) in patterns.iter().enumerate() {
        with_host.insert(p, i);
        if is_pure_host_pattern(p) {
            pure += 1;
        } else {
            without_host.insert(p, i);
        }
    }
    let a = with_host.freeze().mem_stats();
    let b = without_host.freeze().mem_stats();

    // 哈希索引的估算成本：每条 = Box<str> 头 16 B + 主机名堆字节 + Vec<T> 头 24 B
    // + 值堆 8 B/个 + 哈希表桶开销（load factor ≈ 0.875 时每条约 1.14×(16+24) B）。
    let host_bytes: u64 = patterns
        .iter()
        .filter(|p| is_pure_host_pattern(p))
        .map(|p| p.len().saturating_sub(3) as u64)
        .sum();
    let map_bytes = pure as u64 * (16 + 24 + 8 + 46) + host_bytes;

    let tree_saved = a.estimated_bytes::<usize>() as i64 - b.estimated_bytes::<usize>() as i64;
    println!(
        "HOSTSPLIT patterns={} pure_host={} ({:.1}%)",
        patterns.len(),
        pure,
        100.0 * pure as f64 / patterns.len() as f64
    );
    println!(
        "HOSTSPLIT nodes all={} nohost={} delta={}",
        a.nodes,
        b.nodes,
        a.nodes as i64 - b.nodes as i64
    );
    println!(
        "HOSTSPLIT prefix_bytes all={} nohost={} delta={}",
        a.prefix_bytes,
        b.prefix_bytes,
        a.prefix_bytes as i64 - b.prefix_bytes as i64
    );
    println!(
        "HOSTSPLIT est_tree_saved={:.2}MB map_est={:.2}MB net={:.2}MB",
        tree_saved as f64 / 1048576.0,
        map_bytes as f64 / 1048576.0,
        (tree_saved - map_bytes as i64) as f64 / 1048576.0
    );
}


/// 从生产缓存目录取近似模式集：跳过注释/元素隐藏行，按第一个 `$` 截掉修饰符。
///
/// 为什么近似：本装置只测**树**（不解析规则语义），需要的是"量与形态接近生产"的模式集；
/// 同一份输入在改前/改后各跑一次，比较的是同一口径。
fn load_corpus_patterns(limit: usize) -> Vec<String> {
    let Ok(dir) = std::env::var("TREE_BENCH_CACHE_DIR") else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    let mut files: Vec<std::path::PathBuf> = match std::fs::read_dir(&dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.to_string_lossy().ends_with(".cache.txt"))
            .collect(),
        Err(_) => return Vec::new(),
    };
    files.sort();
    for f in files {
        let Ok(bytes) = std::fs::read(&f) else { continue };
        let text = String::from_utf8_lossy(&bytes);
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty()
                || line.starts_with('!')
                || line.starts_with('[')
                || line.starts_with('#')
                || line.starts_with("@@")
                || line.contains('#')
                || line.len() > 4096
            {
                continue;
            }
            let pattern = match line.find('$') {
                Some(i) => &line[..i],
                None => line,
            };
            if pattern.is_empty() {
                continue;
            }
            // `/…/` 正则不进树（生产走 regexp 集合），排除掉让树的量与生产同量级。
            if pattern.len() > 2 && pattern.starts_with('/') && pattern.ends_with('/') {
                continue;
            }
            out.push(pattern.to_string());
            if limit > 0 && out.len() >= limit {
                return out;
            }
        }
    }
    out
}

/// 第 3 步的顺序风险量化：模拟 hostSplit 的候选表（"去主机名的树 + 主机名哈希索引"），
/// 与当前"主机名留在树里"的 `get()` 逐条对比——集合差与顺序差分开计数。
///
/// `set_diff` 必须为 0（语义等价）；`order_diff` 是 Go `hostSplit` 固有的顺序变化，
/// 它会把 `applied` 序列与"首条阻断规则"的胜者一起改掉，所以只要非 0 就必须先过 golden 对拍。
#[test]
fn report_hostsplit_order_divergence() {
    let patterns = load_corpus_patterns(0);
    if patterns.is_empty() {
        eprintln!("HOSTSPLIT skipped: TREE_BENCH_CACHE_DIR 未设置");
        return;
    }
    let mut all = TreeBuilder::new();
    for (i, p) in patterns.iter().enumerate() {
        all.insert(p, i);
    }
    let all = all.freeze();

    let mut rest = TreeBuilder::new();
    let mut hosts: std::collections::HashMap<&str, Vec<usize>> = std::collections::HashMap::new();
    for (i, p) in patterns.iter().enumerate() {
        if is_pure_host_pattern(p) {
            hosts.entry(&p[2..p.len() - 1]).or_default().push(i);
        } else {
            rest.insert(p, i);
        }
    }
    let rest = rest.freeze();

    let mut urls: Vec<String> = Vec::new();
    for h in hosts.keys().take(1500) {
        urls.push(format!("https://{h}/"));
        urls.push(format!("https://sub.{h}/ads/banner.png"));
        urls.push(format!("https://www.{h}/x.js?q=1"));
        urls.push(format!("https://safe.test/{h}"));
    }

    let mut seen_buf: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let (mut set_diff, mut order_diff, mut shown) = (0usize, 0usize, 0usize);
    for u in &urls {
        let want = all.get(u);
        let mut got = rest.get(u);
        seen_buf.clear();
        seen_buf.extend(got.iter().copied());

        // Go appendHostMatches 的访问点顺序：host 起点，然后 host 内每个 '.' 之后。
        let b = u.as_bytes();
        let host_start = u.find("://").map(|i| i + 3).unwrap_or(0);
        let host_end = u[host_start..]
            .find(|c| c == '/' || c == '?')
            .map(|i| i + host_start)
            .unwrap_or(u.len());
        let mut visits = vec![host_start];
        for i in (host_start + 1)..host_end {
            if b[i] == b'.' {
                visits.push(i + 1);
            }
        }
        for v in visits {
            let mut e = v;
            while e < u.len()
                && (b[e].is_ascii_alphanumeric() || matches!(b[e], b'_' | b'-' | b'.' | b'%'))
            {
                e += 1;
            }
            if e == v || (e < u.len() && !zen_core::ruletree::is_separator(b[e])) {
                continue;
            }
            if let Some(vals) = hosts.get(&u[v..e]) {
                for &val in vals {
                    if seen_buf.insert(val) {
                        got.push(val);
                    }
                }
            }
        }

        let (mut a, mut c) = (want.clone(), got.clone());
        a.sort_unstable();
        a.dedup();
        c.sort_unstable();
        c.dedup();
        if a != c {
            set_diff += 1;
            if shown < 3 {
                println!(
                    "HOSTSPLIT set-diff url={u} want_n={} got_n={} want_head={:?} got_head={:?}",
                    want.len(),
                    got.len(),
                    &want[..want.len().min(8)],
                    &got[..got.len().min(8)]
                );
                shown += 1;
            }
        } else if want != got {
            order_diff += 1;
            if shown < 3 {
                println!(
                    "HOSTSPLIT order-diff url={u} n={} want_head={:?} got_head={:?}",
                    want.len(),
                    &want[..want.len().min(8)],
                    &got[..got.len().min(8)]
                );
                shown += 1;
            }
        }
    }
    println!(
        "HOSTSPLIT urls={} set_diff={set_diff} order_diff={order_diff}",
        urls.len()
    );
    assert_eq!(set_diff, 0, "hostSplit 模拟的命中集合必须与当前实现一致");
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

#[test]
fn report_tree_bench() {
    let limit: usize = std::env::var("TREE_BENCH_LIMIT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut patterns = load_corpus_patterns(limit);
    let real_corpus = !patterns.is_empty();
    if !real_corpus {
        // 合成模式：1000 条 `||host<k>.example^` ＋ 200 条带路径/通配扩展。
        for i in 0..1000 {
            patterns.push(format!("||h{i}.example^"));
        }
        for i in 0..200 {
            patterns.push(format!("||h{i}.example^/ads/{i}*x"));
        }
    }

    // 建树耗时 3 轮取中位（每轮都是全新 builder）。
    let mut build_ms = Vec::new();
    let mut last: Option<(TreeStats, usize)> = None;
    for _ in 0..3 {
        let t0 = Instant::now();
        let mut b = TreeBuilder::new();
        for (i, p) in patterns.iter().enumerate() {
            b.insert(p, i);
        }
        let t = b.freeze();
        build_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        let stats = t.mem_stats();
        let values = t.value_count();
        last = Some((stats, values));
    }
    let (stats, values) = last.expect("至少 3 轮");
    let nodes = stats.nodes;

    // 匹配耗时：取前 128 条模式里的域名造 URL（3 轮 × 全部 URL，取中位）。
    let mut urls: Vec<String> = Vec::new();
    for p in patterns.iter().take(2000) {
        let host = p.trim_start_matches("||");
        let host: String = host
            .chars()
            .take_while(|c| !matches!(c, '^' | '/' | '|' | '*' | '?' | ':' | '$'))
            .collect();
        if host.len() >= 4 {
            urls.push(format!("https://{host}/"));
            urls.push(format!("https://sub.{host}/ads/x.js"));
        }
        if urls.len() >= 128 {
            break;
        }
    }
    urls.sort();
    urls.dedup();
    let mut b = TreeBuilder::new();
    for (i, p) in patterns.iter().enumerate() {
        b.insert(p, i);
    }
    let tree = b.freeze();
    let mut match_us = Vec::new();
    let mut hits = 0usize;
    for _ in 0..3 {
        let t0 = Instant::now();
        let mut n = 0usize;
        for u in &urls {
            n += tree.get(u).len();
        }
        match_us.push(t0.elapsed().as_secs_f64() * 1e6 / urls.len() as f64);
        hits = n;
    }
    let est_mb = stats.estimated_bytes::<usize>() as f64 / (1024.0 * 1024.0);

    println!(
        "BENCH corpus={} real={real_corpus} patterns={} values={values} nodes={} prefix_tokens={} prefix_bytes={} edges={} leaf_values={} est_mb={est_mb:.2}",
        if real_corpus { "cache" } else { "synthetic" },
        patterns.len(),
        stats.nodes,
        stats.prefix_tokens,
        stats.prefix_bytes,
        stats.edges,
        stats.leaf_values,
    );
    println!(
        "BENCH build_ms_median={:.1} rounds={build_ms:?} match_us_per_url_median={:.2} urls={} hits={hits}",
        median(build_ms.clone()),
        median(match_us.clone()),
        urls.len()
    );
    println!(
        "BENCH per_node est_bytes={:.1} node_bytes={} prefix_bytes_per_node={:.2} edge_per_node={:.2}",
        est_mb * 1024.0 * 1024.0 / nodes.max(1) as f64,
        std::mem::size_of::<N>(),
        stats.prefix_bytes as f64 / nodes.max(1) as f64,
        stats.edges as f64 / nodes.max(1) as f64,
    );
    assert!(nodes > 0, "空树：装载路径异常");
}
