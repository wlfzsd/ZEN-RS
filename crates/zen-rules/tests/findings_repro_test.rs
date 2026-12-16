//! bh-core 审计发现的复现/回归测试（C-02、C-03、C-04）。
//!
//! 每个用例都对应一条「审计说有问题」的断言：修之前应当 FAIL，修之后必须 PASS。
//! 这样这些缺陷不会悄悄回来（也避免只凭审计报告就改代码——先复现再说）。

use zen_core::types::ReqInfo;
use zen_rules::NetworkRules;

/// C-04：`0.0.0.0 google.com` 只应拦 `google.com`，不应拦 `google.com.au`。
///
/// Go `internal/networkrules/parse.go:35` 展开 hosts 行时写的是 `||%s^`（带 caret），
/// 少了 caret 就变成「主机名以 google.com 开头」——后缀兄弟域全被误杀。
#[test]
fn hosts_rule_does_not_block_sibling_suffix_domains() {
    let net = NetworkRules::new();
    net.parse_rule("0.0.0.0 google.com", Some("hosts"))
        .expect("hosts 行必须能解析");

    let blocked_exact = {
        let mut req = ReqInfo::get("https://google.com/");
        net.modify_req(&mut req).should_block
    };
    assert!(blocked_exact, "hosts 行必须拦 google.com 本身");

    // 兄弟后缀域（不是子域）绝不能被 `0.0.0.0 google.com` 连带拦掉。
    for sibling in [
        "https://google.com.au/",
        "https://google.com.evil.test/",
    ] {
        let mut req = ReqInfo::get(sibling);
        let result = net.modify_req(&mut req);
        assert!(
            !result.should_block,
            "hosts 行不应拦 {sibling}（||google.com 缺 ^ 会把它当后缀匹配）"
        );
    }

    // 真子域仍应命中：ABP 的 `||google.com^` 覆盖子域，Go 语义如此。
    let mut req = ReqInfo::get("https://ads.google.com/");
    assert!(
        net.modify_req(&mut req).should_block,
        "子域 ads.google.com 应被 ||google.com^ 覆盖"
    );
}

/// C-03：`$jsonprune` 遇到非 ASCII 时**不得 panic**（要么解析成功，要么给结构化错误）。
///
/// 真实可达的 panic 路径（2026-12-09 实测）：过滤器里出现非 ASCII 属性名，例如
/// `$jsonprune=$.items[?(@.标题=='私有')]` —— `find_operator` 按字节前进后直接
/// `text[i..]` 切片，i 落在 `标题` 的续字节上就是 `byte index is not a char boundary`。
/// 已在 `find_operator` 加字符边界守卫；本用例把它固定成回归测试。
#[test]
fn jsonprune_non_ascii_never_panics_and_quoted_value_works() {
    let net = NetworkRules::new();
    // ① 中文属性名的移除必须工作（原 panic 路径的触发点）。
    net.parse_rule("||example.com^$jsonprune=$.标题", Some("test"))
        .expect("中文属性名的 JSONPath 必须能解析");
    let req = ReqInfo::get("https://example.com/api");
    let mut res = zen_core::types::ResInfo::new(200);
    res.set_header("content-type", "application/json");
    res.body = "{\"标题\":\"私有\",\"keep\":1}".as_bytes().to_vec();
    let applied = net
        .modify_res(&req, &mut res)
        .expect("modify_res 不应报错");
    assert!(
        !applied.is_empty(),
        "中文属性名的裁剪必须真的生效（applied 为空说明规则没命中）"
    );
    let pruned = String::from_utf8_lossy(&res.body).to_string();
    assert!(!pruned.contains("标题"), "标题 应被裁剪，实际: {pruned}");
    assert!(pruned.contains("keep"), "其它字段必须保留，实际: {pruned}");

    // ② 过滤器里的非 ASCII 属性名：修之前这里 panic，修之后必须能解析。
    let filtered = net.parse_rule(
        "||example.com^$jsonprune=$.items[?(@.标题=='私有')]",
        Some("test"),
    );
    assert!(
        filtered.is_ok(),
        "过滤器里的中文属性名应可解析，实际: {filtered:?}"
    );
}

/// C-02：`@@||site|$generichide` 这类惰性例外不得把同站点的真规则去重掉。
///
/// 去重（coverage dedup）只应让「同签名、同作用域的**块规则**」互相覆盖；
/// 例外规则被当成 owner 时会删掉同站点真正生效的规则（防护静默失效）。
#[test]
fn inert_exception_does_not_prune_real_rules_via_dedup() {
    let net = NetworkRules::new();
    // 真规则：拦该站所有文档。
    net.parse_rule("||site.test^$document", Some("test"))
        .expect("真规则解析");
    // 惰性例外：只取消 generichide，不应覆盖上面的 document 拦截。
    net.parse_rule("@@||site.test|$generichide", Some("test"))
        .expect("例外规则解析");

    let removed = net.dedup();
    assert!(
        removed <= 1,
        "去重不应把主规则与例外规则互相删掉（删了 {removed} 条）"
    );

    let mut req = ReqInfo::get("https://site.test/page");
    // v3.3（条目 3）：`$document` 现在是真实内容类型位（上游 contenttype.go:10-46；
    // v3.2.3 里它还是纯 flag、不限制类型），只命中 Document 类型；本用例要验的是
    // "去重不能删掉文档级拦截"，所以请求必须真的是一条文档导航
    // （旧断言没有 Fetch Metadata，靠 v3.2.3 宽语义碰巧命中）。
    req.set_header("Sec-Fetch-User", "?1");
    req.set_header("Sec-Fetch-Dest", "document");
    let result = net.modify_req(&mut req);
    assert!(
        result.should_block,
        "`@@||site.test|$generichide` 只取消 generichide，文档级拦截必须仍然生效"
    );
}

/// C-05（2026-12-09 实测）：`$network` 未知修饰符把整条规则丢掉。
///
/// 真实日志：装载 AdGuard Base filter 时 **2887 条**规则因
/// `parse rule "193.200.64.30$network": unknown modifier "network"` 被丢弃
/// （samples: `193.200.64.30$network`、`||103.179.189.35^$network`）。
/// `$network` 在 AdGuard 语法里只是"这条规则按网络层生效"的提示，网络层正是本实现的
/// 执行位置 ⇒ 解析必须成功且**行为等同无修饰符**。
/// 注意不能用 `Inert`：惰性=永不命中，这些 IP/域名拦截会静默失效（条款数好看、实际不生效）。
#[test]
fn network_modifier_parses_as_noop_and_rule_still_blocks() {
    let net = NetworkRules::new();
    for (rule, url, why) in [
        ("193.200.64.30$network", "http://193.200.64.30/x", "裸 IP 拦截"),
        (
            "||103.179.189.35^$network",
            "http://103.179.189.35:8080/",
            "锚定域名拦截",
        ),
    ] {
        net.parse_rule(rule, Some("test"))
            .unwrap_or_else(|e| panic!("{rule} 必须能解析（$network 是 noop）: {e:?}"));
        let mut req = ReqInfo::get(url);
        assert!(
            net.modify_req(&mut req).should_block,
            "{rule} 必须仍然拦截 {url}（{why}）"
        );
    }
    assert_eq!(
        net.inert_count(),
        0,
        "$network 不得计入惰性规则（否则这些规则永不命中）"
    );
}

/// C-06（2026-12-09 实测）：`redirect=<本实现未打包的资源>` 不能让整条规则被丢弃。
///
/// 真实日志样本（AdGuard Base filter line 14957）：
/// `||pagead2.googlesyndication.com/pagead/js/adsbygoogle.js$xmlhttprequest,redirect=googlesyndication-adsbygoogle`
/// 报 `unknown uBO/AdGuard resource name` ⇒ 整条丢弃 ⇒ 这个广告 JS **完全不拦**。
/// uBO 语义：`$redirect` 资源不可用时仍拦截请求。所以解析必须成功并保留拦截。
#[test]
fn unknown_redirect_resource_keeps_blocking() {
    let net = NetworkRules::new();
    net.parse_rule(
        "||pagead2.googlesyndication.com/pagead/js/adsbygoogle.js$xmlhttprequest,redirect=googlesyndication-adsbygoogle",
        Some("test"),
    )
    .expect("未知 redirect 资源必须退化为可解析（保留拦截），而不是整条丢弃");

    // 真实规则带 `$xmlhttprequest`，文档型请求本就不该命中；这里用去掉内容类型条件的
    // 同名规则验证"资源缺失仍拦截"这条语义（否则测到的是内容类型条件而非 redirect 退化）。
    net.parse_rule(
        "||pagead2.googlesyndication.com/pagead/js/adsbygoogle.js$redirect=googlesyndication-adsbygoogle",
        Some("test2"),
    )
    .expect("未知 redirect 资源必须退化为可解析");

    let mut req = ReqInfo::get("https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js");
    assert!(
        net.modify_req(&mut req).should_block,
        "$redirect 资源缺失时仍应拦截该请求（uBO 语义）"
    );
}

/// C-07（2026-12-09 实测）：AdGuard 的 HTML 过滤规则（`$$script[...]` / `$script:contains(...)`）
/// 必须被识别成"网络层惰性"，而不是刷成解析失败。
///
/// 理由：这些规则的条件是页面元素/脚本文本，网络层拿不到 ⇒ 永不命中；
/// 但让它们报 `unknown modifier` 有两个坏处：①日志被几千条淹掉（C-05 的
/// `$network` 就是这样被埋的）②`$$script[wildcard="…,*split*eval(function(h"]`
/// 里的逗号会把修饰符切成碎片，逐个报错。
#[test]
fn adguard_html_filtering_rules_are_inert_not_parse_errors() {
    let net = NetworkRules::new();
    let cases = [
        // AdGuard Base filter 真实行（`$$` 型 HTML 过滤，含引号内逗号）
        r#"nidbdcheck.com,9sblog.com$$script[wildcard="*split*eval(function(h,u,n,t,e,r)*"][min-length="20000"][max-length="210000"]"#,
        // AdGuard Spyware filter 真实行（`$$script:contains`）
        "muylinux.com$$script:contains(isAmpDevMode)",
        // 单 `$` 的 AdGuard 扩展修饰符（`$jsinject`）
        "||example.org^$jsinject",
    ];
    for rule in cases {
        let before = net.inert_count();
        net.parse_rule(rule, Some("test"))
            .unwrap_or_else(|e| panic!("{rule} 不得报解析错误，实际: {e:?}"));
        assert!(
            net.inert_count() > before,
            "{rule} 应计入惰性规则（inert），实际计数未增加"
        );
    }
}

/// C-08（2026-12-09 语料审计）：uBO 的 `$3p` / `$~3p` / `$1p` 是 `$third-party` 的**别名**，
/// 必须映射成同一条件，而不是报未知修饰符把整条规则丢掉。
///
/// 语料实测（`examples/list_audit` 跑本机 29 个缓存列表 / 299 万行）：472 条 `$3p`、
/// 51 条 `$~3p`，EasyList / EasyPrivacy 已大量使用该写法。
#[test]
fn ubo_3p_1p_aliases_map_to_third_party_condition() {
    // ① `$3p`：只命中第三方（跨站）请求。
    let third_party_only = NetworkRules::new();
    third_party_only
        .parse_rule("||ads.test^$3p", Some("test"))
        .expect("$3p 必须能解析");
    let mut cross = ReqInfo::get("https://ads.test/x.js");
    cross.set_header("sec-fetch-site", "cross-site");
    assert!(
        third_party_only.modify_req(&mut cross).should_block,
        "$3p 应命中 cross-site 请求"
    );
    let mut same = ReqInfo::get("https://ads.test/x.js");
    same.set_header("sec-fetch-site", "same-origin");
    assert!(
        !third_party_only.modify_req(&mut same).should_block,
        "$3p 不应命中 same-origin 请求"
    );

    // ② `$~3p`：只命中第一方（同站）请求。
    let first_party_only = NetworkRules::new();
    first_party_only
        .parse_rule("||own.test^$~3p", Some("test"))
        .expect("$~3p 必须能解析");
    let mut same2 = ReqInfo::get("https://own.test/x.js");
    same2.set_header("sec-fetch-site", "same-origin");
    assert!(
        first_party_only.modify_req(&mut same2).should_block,
        "$~3p 应命中 same-origin 请求"
    );
    let mut cross2 = ReqInfo::get("https://own.test/x.js");
    cross2.set_header("sec-fetch-site", "cross-site");
    assert!(
        !first_party_only.modify_req(&mut cross2).should_block,
        "$~3p 不应命中 cross-site 请求"
    );

    // ③ `$1p`：与 `$~3p` 等价（第一方）。
    let one_party = NetworkRules::new();
    one_party
        .parse_rule("||mine.test^$1p", Some("test"))
        .expect("$1p 必须能解析");
    let mut same3 = ReqInfo::get("https://mine.test/x.js");
    same3.set_header("sec-fetch-site", "same-site");
    assert!(
        one_party.modify_req(&mut same3).should_block,
        "$1p 应命中 same-site 请求"
    );
}
