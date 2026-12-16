// theme=ruleline status=oneoff date=2026-12-13
//! 真实 YouTube `watch` 页上的 `$remove-js-constant` 回归用例（lead 2026-12-13 授权：只加测试，不改生产代码）。
//!
//! 背景：线上 `||youtube.com/watch?$remove-js-constant=…` 在某些 watch 页上一个字节都不改，
//! 而同一份播放器对象放进极小页却能删干净。本用例把两种上下文摆在一起，
//! 让「真实页上下文是否真的空转」变成一条红/绿断言。
//!
//! 夹具 `fixtures/watch_realpage.html`：真实匿名 watch 页原样，只在
//! `ytInitialPlayerResponse = {` 之后**平衡地**注入 4 个待删字段，使"有没有删掉"可观测。
//! ⚠ 注入必须让播放器对象的花括号净值为 0：2026-12-13 第一版夹具少了一个 `}`，
//! `matching_brace` 因此返回 None、规则整条失效，把"夹具写坏"误读成"真页面空转"。
//! `fixture_player_object_is_balanced` 就是为此留的哨兵，防止再犯。

use zen_core::types::ResInfo;
use zen_rules::modifier::removejsconstant::RemoveJsConstant;

const RULE: &str = "remove-js-constant=ytInitialPlayerResponse.playerConfig.ssapConfig|ytInitialPlayerResponse.adPlacements|ytInitialPlayerResponse.adSlots|ytInitialPlayerResponse.playerAds";

fn html(body: &str) -> ResInfo {
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=utf-8");
    res.body = body.as_bytes().to_vec();
    res
}

fn rule() -> RemoveJsConstant {
    RemoveJsConstant::parse(RULE).expect("解析 remove-js-constant")
}

/// 手工复刻 `SCRIPT_BLOCK`（`(?is)<script\b[^>]*>(.*?)</script\s*>`）的懒匹配语义，
/// 只用于诊断与哨兵，不参与被测逻辑。
fn script_spans(s: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(p) = s[i..].find("<script") {
        let start = i + p;
        let Some(gt) = s[start..].find('>') else { break };
        let inner_start = start + gt + 1;
        let Some(close) = s[inner_start..].find("</script") else { break };
        let inner_end = inner_start + close;
        out.push((inner_start, inner_end));
        let Some(tail) = s[inner_end..].find('>') else { break };
        i = inner_end + tail + 1;
    }
    out
}

/// 哨兵：夹具里播放器块的花括号必须配平，否则 `matching_brace` 直接返回 None，
/// 测出来的"不命中"是夹具缺陷而不是被测行为。
#[test]
fn fixture_player_object_is_balanced() {
    let page = include_str!("fixtures/watch_realpage.html");
    let spans = script_spans(page);
    let (pa, pb) = spans
        .iter()
        .copied()
        .find(|(a, b)| page[*a..*b].contains("var ytInitialPlayerResponse = {"))
        .expect("夹具里找不到 ytInitialPlayerResponse 播放器块");
    let block = &page[pa..pb];
    let open = block.find('{').expect("播放器块里没有对象起始");
    let bytes = block.as_bytes();
    let (mut depth, mut in_str, mut esc, mut end) = (0i32, false, false, None);
    for (k, &c) in bytes.iter().enumerate().skip(open) {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(k);
                    break;
                }
            }
            _ => {}
        }
    }
    assert_eq!(depth, 0, "播放器对象花括号未配平（depth={depth}）——夹具写坏了");
    let end = end.expect("播放器对象没有闭合");
    assert!(
        block[open..=end].contains("adPlacements"),
        "注入字段不在播放器对象体内"
    );
    eprintln!(
        "DIAG fixture: script_blocks={} player_inner_len={} object_len={} balanced=true",
        spans.len(),
        block.len(),
        end - open + 1
    );
}

#[test]
fn realpage_strips_ad_constants() {
    let page = include_str!("fixtures/watch_realpage.html");
    let tiny = concat!(
        "<!doctype html><html><head><title>t</title></head><body>",
        "<script>var ytInitialPlayerResponse = {\"adPlacements\":[{\"a\":1}],",
        "\"playerConfig\":{\"ssapConfig\":{\"z\":2},\"keep\":1},\"responseContext\":{\"x\":1}};</script>",
        "</body></html>"
    );

    // 对照组：同一修饰符、同一字段、极小页 —— 必须命中。
    let mut res_small = html(tiny);
    let changed_small = rule().modify_res(None, &mut res_small);
    let small_out = String::from_utf8_lossy(&res_small.body).into_owned();

    // 被测组：真实 watch 页（平衡注入 4 个字段）。
    let mut res = html(page);
    let changed = rule().modify_res(None, &mut res);
    let out = String::from_utf8_lossy(&res.body).into_owned();

    eprintln!(
        "DIAG small: changed={} out_has_adPlacements={}",
        changed_small,
        small_out.contains("adPlacements")
    );
    eprintln!(
        "DIAG real : changed={} out_has_adPlacements={} out_has_adSlots={} out_has_playerAds={} out_has_ssapConfig={} out_len={}",
        changed,
        out.contains("adPlacements"),
        out.contains("adSlots"),
        out.contains("playerAds"),
        out.contains("ssapConfig"),
        out.len()
    );

    assert!(
        changed_small,
        "对照组（极小页）必须命中——没命中说明用例本身失效，与被测缺陷无关"
    );
    assert!(
        changed,
        "真实 watch 页：$remove-js-constant 一个字节都没改（期望删掉 4 个广告常量字段）"
    );
    assert!(!out.contains("adPlacements"), "adPlacements 未被删掉");
    assert!(!out.contains("adSlots"), "adSlots 未被删掉");
    assert!(!out.contains("playerAds"), "playerAds 未被删掉");
}
