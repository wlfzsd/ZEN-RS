//! 节点内存布局实测（只读测量，不改结构）。
//!
//! 用途：钉死 `Node<T>` 的真实 `size_of` 与 padding 浪费，供
//! `docs/ENGINE_CORE_DESIGN.md` §9 的树段优化决策引用。
//!
//! 运行：`cargo test -p zen-core --test node_layout -- --nocapture`

use std::mem::{align_of, size_of};
use zen_core::ruletree::{LitEdge, Node};

#[test]
fn node_layout() {
    println!(
        "NODE_LAYOUT Node<u32> size={} align={}",
        size_of::<Node<u32>>(),
        align_of::<Node<u32>>()
    );
    println!(
        "NODE_LAYOUT Node<u8> size={} align={}",
        size_of::<Node<u8>>(),
        align_of::<Node<u8>>()
    );
    println!(
        "NODE_LAYOUT LitEdge<u32> size={} align={}",
        size_of::<LitEdge<u32>>(),
        align_of::<LitEdge<u32>>()
    );
    println!(
        "NODE_LAYOUT parts leaf={} prefix={} edges={} u32={} u8={}",
        size_of::<Option<Box<[u32]>>>(),
        size_of::<Box<[u8]>>(),
        size_of::<Box<[LitEdge<u32>]>>(),
        size_of::<u32>(),
        size_of::<u8>()
    );
    let parts = size_of::<Option<Box<[u32]>>>()
        + size_of::<Box<[u8]>>()
        + size_of::<Box<[LitEdge<u32>]>>();
    let total = size_of::<Node<u32>>();
    println!(
        "NODE_LAYOUT parts_sum={} total={} padding={}",
        parts,
        total,
        total.saturating_sub(parts)
    );
}
