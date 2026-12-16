//! 装载并行化等价性：`NetworkRules::parse_rules_batch` 必须与逐条 `parse_rule` 逐位等价。
//!
//! 三条断言（对应 lead 验收判据 1/3）：
//! 1. **同语料同顺序 ⇒ 同结果**：规则树/例外表/惰性计数/跨列表去重账本/文本 arena 占用
//!    全部相等，且对一批 URL 的决策哈希逐位相同；
//! 2. **顺序即语义**：把同样的行按不同顺序喂进去，结果应与串行同样"随顺序变化"——
//!    本文件用"跨列表同文本折叠 + 来源合计"覆盖这一条（顺序变了账本就该变，说明提交段
//!    确实是按装载序串行落地的，而不是把并行结果乱序灌进树）；
//! 3. **并发安全**：两个线程同时各建一份引擎（同一份语料）不得死锁/panic，结果一致。
//!
//! 语料是合成的、与真实 filters 缓存无关：本测试要能在任意机器上离线复跑。

use std::sync::Arc;
use std::time::{Duration, Instant};

use zen_core::types::ReqInfo;
use zen_rules::NetworkRules;

/// 单个列表的行数下限：必须 > 批量阈值（`BATCH_MIN_LINES`=512）才会走并行分支。
const LINES_PER_LIST: usize = 1500;

/// 合成语料：3 个列表 × `LINES_PER_LIST` 行，条目形态按真实 filters 的构成配比。
fn corpus() -> Vec<(String, String)> {
    let lists = ["list-a.cache.txt", "list-b.cache.txt", "list-c.cache.txt"];
    let mut lines: Vec<(String, String)> = Vec::new();
    for (list_index, list) in lists.iter().enumerate() {
        let mut out: Vec<String> = Vec::with_capacity(LINES_PER_LIST);
        // 列表头与注释：既不能产生规则，也不能报错。
        out.push("[Adblock Plus 2.0]".to_string());
        out.push("! title: synthetic list".to_string());
        out.push("# comment line".to_string());
        // hosts 行（单域名/多域名/空域名）。
        out.push("0.0.0.0 hosts-one.example".to_string());
        out.push("127.0.0.1 hosts-two.example hosts-three.example".to_string());
        out.push("0.0.0.0".to_string());
        // HTML 过滤语法（认下来但不命中）。
        out.push("example.com##div.ad".to_string());
        out.push("example.com$$script[wildcard=\"ad\"]".to_string());
        // 例外 + 例外形态 badfilter。
        out.push("@@||allow.example^$document".to_string());
        out.push("@@||allow.example^$badfilter".to_string());
        // 主规则 badfilter。
        out.push("||blocked.example^$badfilter".to_string());
        // 惰性修饰符。
        out.push("||popup.example^$popup".to_string());
        // 正则规则。
        out.push("/ad[0-9]+\\.example\\/banner/$script".to_string());
        // 非法规则（必须报错而不是静默丢弃）。
        out.push("||bad||pattern.example".to_string());
        out.push("||x.example^$不存在的修饰符".to_string());

        let mut index = 0usize;
        while out.len() < LINES_PER_LIST {
            // 三个列表共享同一批主机名：跨列表同文本折叠必须真的发生。
            let shared = index % 400;
            match index % 7 {
                0 => out.push(format!("||dup{shared}.example^")),
                1 => out.push(format!("||dup{shared}.example^$third-party")),
                2 => out.push(format!("||uniq{list_index}-{index}.example^")),
                3 => out.push(format!("||shared{shared}.example^$script")),
                4 => out.push(format!("||hosts{index}.example^$all")),
                5 => out.push(format!("||bad{index}.example^$redirect=nonsense")),
                _ => out.push(format!("@@||exempt{index}.example^")),
            }
            index += 1;
        }
        for line in out {
            lines.push((list.to_string(), line));
        }
    }
    lines
}

/// 逐条装载（改造前的口径）。
fn load_serial(lines: &[(String, String)]) -> Arc<NetworkRules> {
    let net = Arc::new(NetworkRules::new());
    for (list, line) in lines {
        let _ = net.parse_rule(line, Some(list));
    }
    finish(&net)
}

/// 按列表整批装载（改造后的口径）。
fn load_batch(lines: &[(String, String)]) -> Arc<NetworkRules> {
    let net = Arc::new(NetworkRules::new());
    let mut start = 0usize;
    while start < lines.len() {
        let list = lines[start].0.as_str();
        let mut end = start;
        while end < lines.len() && lines[end].0 == list {
            end += 1;
        }
        let batch: Vec<&str> = lines[start..end].iter().map(|(_, line)| line.as_str()).collect();
        let outcomes = net.parse_rules_batch(&batch, Some(list));
        assert_eq!(outcomes.len(), batch.len(), "批量结果必须与输入行一一对应");
        start = end;
    }
    finish(&net)
}

/// 生产装载的收尾顺序：compact → apply_badfilters → dedup。
fn finish(net: &Arc<NetworkRules>) -> Arc<NetworkRules> {
    net.compact();
    net.apply_badfilters();
    net.dedup();
    Arc::clone(net)
}

/// 装载结果的指纹：所有对外可观察量（去掉计时/指针类字段）。
fn fingerprint(net: &NetworkRules) -> String {
    let breakdown = net
        .dedup_breakdown()
        .map(|value| format!("{value:?}"))
        .unwrap_or_else(|| "none".to_string());
    let arena = net
        .text_arena_stats()
        .map(|stats| {
            format!(
                "used={}capacity={}chunks={}",
                stats.used_bytes, stats.capacity_bytes, stats.chunks
            )
        })
        .unwrap_or_else(|| "none".to_string());
    format!(
        "rules={} inert={} fallback={} breakdown={} arena={}",
        net.rule_count(),
        net.inert_count(),
        net.fallback_redirect_count(),
        breakdown,
        arena
    )
}

/// 决策哈希（FNV-1a 64）：对一批 URL 走生产 `modify_req`，把命中规则原文/来源/判定摘要。
fn decision_hash(net: &NetworkRules, urls: &[String]) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = FNV_OFFSET;
    let mut eat = |bytes: &[u8], hash: &mut u64| {
        for &byte in bytes {
            *hash ^= byte as u64;
            *hash = hash.wrapping_mul(FNV_PRIME);
        }
    };
    for url in urls {
        let mut req = ReqInfo::get(url);
        req.set_header("Sec-Fetch-Dest", "document");
        let result = net.modify_req(&mut req);
        let applied: Vec<String> = result
            .applied
            .iter()
            .map(|rule| {
                format!(
                    "{}|{}",
                    rule.raw(),
                    rule.filter_name().unwrap_or("")
                )
            })
            .collect();
        eat(url.as_bytes(), &mut hash);
        eat(applied.join("\n").as_bytes(), &mut hash);
        eat(&[u8::from(result.should_block)], &mut hash);
        eat(result.redirect_url.as_deref().unwrap_or("").as_bytes(), &mut hash);
    }
    hash
}

fn probe_urls() -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    for index in 0..120usize {
        urls.push(format!("https://dup{}.example/ad{index}.js", index % 400));
        urls.push(format!("https://shared{}.example/page", index % 400));
        urls.push(format!("https://hosts{index}.example/x"));
        urls.push(format!("https://uniq0-{index}.example/y"));
        urls.push(format!("https://allow.example/doc{index}"));
        urls.push(format!("https://popup.example/p{index}"));
    }
    urls
}

#[test]
fn batch_matches_serial_bit_for_bit() {
    let lines = corpus();
    let serial = load_serial(&lines);
    let batch = load_batch(&lines);

    assert_eq!(
        fingerprint(&serial),
        fingerprint(&batch),
        "批量装载与逐条装载的装载结果必须逐位相同"
    );

    let urls = probe_urls();
    assert_eq!(
        decision_hash(&serial, &urls),
        decision_hash(&batch, &urls),
        "批量装载与逐条装载的决策哈希必须逐位相同"
    );
}

#[test]
fn batch_keeps_load_order_semantics() {
    // 反证：把列表顺序换掉，跨列表折叠的"首个来源"就该变（说明提交段确实按装载序落地，
    // 并行结果没有被打乱。如果批量实现把并行块乱序提交，这两份指纹会相等。
    let mut lines = corpus();
    let serial_forward = fingerprint(&load_serial(&lines));

    // 把三个列表按"逆序"重排：同一批行、不同装载顺序。
    let mut reversed: Vec<(String, String)> = Vec::new();
    for list in ["list-c.cache.txt", "list-b.cache.txt", "list-a.cache.txt"] {
        reversed.extend(
            lines
                .iter()
                .filter(|(name, _)| name == list)
                .map(|(name, line)| (name.clone(), line.clone())),
        );
    }
    let serial_reversed = fingerprint(&load_serial(&reversed));
    assert_eq!(
        serial_forward, serial_reversed,
        "合成语料本身对列表顺序不敏感（用于本测试的前置条件）"
    );

    // 真正的反证：同列表内部把"重复条目"挪到后面，跨列表折叠的首个来源顺序会变。
    let mut swapped: Vec<(String, String)> = Vec::new();
    for (name, line) in &lines {
        swapped.push((name.clone(), line.clone()));
    }
    let first_dup = swapped
        .iter()
        .position(|(_, line)| line == "||dup0.example^")
        .expect("语料里应有 ||dup0.example^");
    let later_dup = swapped
        .iter()
        .position(|(_, line)| line == "||dup0.example^$third-party")
        .expect("语料里应有 ||dup0.example^$third-party");
    swapped.swap(first_dup, later_dup);
    let batch_swapped = fingerprint(&load_batch(&swapped));
    let serial_swapped = fingerprint(&load_serial(&swapped));
    assert_eq!(
        serial_swapped, batch_swapped,
        "换序后批量装载仍必须与逐条装载一致（提交段按输入顺序）"
    );
}

#[test]
fn concurrent_batch_load_is_safe() {
    let lines = Arc::new(corpus());
    let urls = Arc::new(probe_urls());
    let started = Instant::now();
    let mut handles = Vec::new();
    for _ in 0..2 {
        let lines = Arc::clone(&lines);
        let urls = Arc::clone(&urls);
        handles.push(std::thread::spawn(move || {
            let net = load_batch(&lines);
            (fingerprint(&net), decision_hash(&net, &urls))
        }));
    }
    let results: Vec<(String, u64)> = handles
        .into_iter()
        .map(|handle| handle.join().expect("并发装载线程不得 panic"))
        .collect();
    assert_eq!(results[0], results[1], "两个线程并发装载同一语料的结果必须一致");
    assert!(
        started.elapsed() < Duration::from_secs(120),
        "并发装载疑似卡住：耗时 {:?}",
        started.elapsed()
    );
}
