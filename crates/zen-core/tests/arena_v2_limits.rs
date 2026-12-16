// theme=engine-memory status=active date=2026-12-16
//! A（提交 1562a22，arena V2）行为/压力锚点：旧布局 `prefix_len: u16` / `child_count: u16`
//! 在 `from_roots` 里带 `PREFIX_LEN_MAX = 65535` / `CHILD_COUNT_MAX = 65535` 守卫断言
//! （e445f3e `crates/zen-core/src/ruletree/arena.rs:172-177,204-207`）。V2 把节点行改成
//! 三列 u32 + 尾哨兵（长度=相邻差），守卫连同 u16 上限一起删除（`arena.rs:33-35`）。
//!
//! 本文件是**删除守卫的等价证明**：旧代码在下面两个场景会 `panic`（断言失败），
//! 新代码必须正常冻结并保持与树语义一致的命中/计数；不需要"旧结果"对照——旧结果
//! 是进程崩溃，不是可比较的判定。
//!
//! 守卫覆盖度说明（为什么只有两个场景）：
//! - `child_count`（单节点边数）：结构上限 = 256 条字面边 + 4 条特殊边（`arena.rs:66-69`
//!   的 `Token` 值域 0..=255 + 256..=259），**永远到不了 65535**，所以旧守卫是死断言，
//!   只在 `from_roots` 里做 `debug/release` 都会触发的 `assert!` 校验；V2 不需要它。
//! - `prefix_len`（单节点打包前缀字节数）：无结构上限（`Node::prefix` 是 token 串，
//!   单子链会压成同一节点），一条 `/>65535` 字节的路径规则就能触发旧断言；
//! - 节点总数/边总数 > 65535：旧布局是 u32 偏移，本就不限；V2 也必须无回归。

use zen_core::ruletree::TreeBuilder;

/// 旧 `PREFIX_LEN_MAX` 守卫可触发的场景：单节点压缩前缀 > 65535 字节。
///
/// 旧布局 `prefix_len` 是 u16，`prefix.len() <= 65535` 断言会在 freeze 时 panic；
/// V2 用 `prefix_off` 相邻差算长度，必须能正常冻结且 `node_prefix_len > 65535`，
/// 命中/不命中语义与普通长规则一致。
#[test]
fn compressed_prefix_beyond_old_u16_limit() {
    const N: usize = 70_000;
    let pattern = format!("/{}", "a".repeat(N));
    let mut builder = TreeBuilder::new();
    builder.insert(&pattern, "long-prefix".to_string());
    let tree = builder.freeze();

    assert_eq!(tree.value_count(), 1);
    let max_prefix = (0..tree.node_count() as u32)
        .map(|id| tree.node_prefix_len(id))
        .max()
        .unwrap_or(0);
    assert!(
        max_prefix > u16::MAX as usize,
        "单节点压缩前缀应超过旧 u16 上限 65535，实际 max={max_prefix}"
    );
    assert_eq!(tree.mem_stats().leaf_values, 1);

    // 完整路径命中（多起点遍历允许 /路径 出现在 URL 中间；这里放 URL 末尾最简）。
    let url = format!("https://example.com{pattern}");
    let hits = tree.get(&url);
    assert_eq!(hits, vec!["long-prefix".to_string()]);

    // 前缀只差最后一个字节 ⇒ 不命中（证明按完整 70000 字节比较，不是截断到 u16）。
    let mut near = pattern.clone();
    near.pop();
    near.push('b');
    assert!(
        tree.get(&format!("https://example.com{near}")).is_empty(),
        "倒数第一字节不同不应命中"
    );
    // 比规则短 1 字节 ⇒ 不命中。
    let shorter = format!("https://example.com{}", "a".repeat(N - 1));
    assert!(tree.get(&shorter).is_empty(), "比规则少 1 字节不应命中");
}

/// 旧 `CHILD_COUNT_MAX` 守卫不可达的证明 + 节点/边总数远超 65535 的回归。
///
/// 70,000 条互异域规则 ⇒ 节点数、边数均 > 65535；V2 行索引 u32 无回归；
/// 同时断言任一节点 fanout 不超过结构上限（字面 256 + 特殊 4），即被删的
/// `child_count <= 65535` 断言在数学上恒真、删除不改变可接受输入集合。
#[test]
fn node_and_edge_total_beyond_65535_and_fanout_structurally_bounded() {
    const COUNT: usize = 70_000;
    let mut builder = TreeBuilder::new();
    for i in 0..COUNT {
        builder.insert(&format!("||d{i}.test^"), format!("r{i}"));
    }
    let tree = builder.freeze();
    let stats = tree.mem_stats();

    assert!(
        stats.nodes > 65_535,
        "节点总数应 > 65535，实际 {}",
        stats.nodes
    );
    assert!(
        tree.edge_count() > 65_535,
        "边总数应 > 65535，实际 {}",
        tree.edge_count()
    );
    assert_eq!(tree.value_count(), COUNT);
    assert_eq!(stats.leaf_values, COUNT);

    // 任一节点 fanout ≤ 256 字面 + 4 特殊 = 260 ⇒ 旧 u16 `child_count` 上限恒不可达。
    let max_fanout = (0..tree.node_count() as u32)
        .map(|id| tree.node_fanout(id))
        .max()
        .unwrap_or(0);
    assert!(
        max_fanout <= 260,
        "结构上限应为 260（256 字面 + 4 特殊），实际 {max_fanout}"
    );

    // 首/中/尾/不存在 四类 URL 的命中与不命中。
    assert!(tree.get("https://d0.test/p").iter().any(|v| v == "r0"));
    assert!(tree.get("https://d35000.test/p")
        .iter()
        .any(|v| v == "r35000"));
    assert!(tree.get("https://d69999.test/p")
        .iter()
        .any(|v| v == "r69999"));
    assert!(tree.get("https://d70000.test/p").is_empty());
    assert!(tree.get("https://not-listed.example/p").is_empty());
}
