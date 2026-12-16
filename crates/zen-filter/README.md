# zen-filter

过滤列表获取/缓存/解析、`!#include` 展开、元素隐藏（`##`/`#@#`/`#?#`）与 scriptlet（`##+js`）注入。
Go 侧对应 `zen-desktop/internal/{filter,filterliststore,asset,httprewrite,fetchmeta,hostmatch}`（只读参考，不修改）。

## 模块地图

| 模块 | 职责 | Go 来源 |
|---|---|---|
| `directives` | `!#include` 递归展开（去重/深度 20）、`!#if/!#else/!#endif` 条件块 | `internal/filter/filter.go`、`include.go`、`directives.go` |
| `list_store` | 列表磁盘缓存（sha256 键、`! Expires` 天/小时、stale、force 刷新、大小/空体/门户页拒绝） | `internal/filterliststore/*`、`diskcache/cache.go`、`parseexpires.go` |
| `engine` | `FilterEngine`：加载列表、请求三路径（block/redirect/modify）、响应注入、finalize | `internal/filter/filter.go` |
| `injector` | 元素隐藏 CSS 生成、scriptlet JS 生成、HTML 注入点（`</head>`→`<html>`→`<body>`→prepend） | `internal/asset/**`、`internal/httprewrite/html.go` |
| `scriptlets` | scriptlet 解析（uBO/canonical 两套参数语法）与 10 个内置实现 | `internal/asset/scriptlet/*` |
| `hostmatch` | 域名 trie（generic/例外/`*.` 通配/`~domain`） | `internal/hostmatch/*` |
| `httprewrite` | 头部/身体注入字节级实现、gzip 等压缩体拒绝 | `internal/httprewrite/{html,rawbody}.go` |
| `rules_backend` | `RulesBackend` trait + 真实 `ZenRulesBackend` 适配器（`real-rules` feature） | `internal/networkrules`（由 zen-rules 提供） |

## 构建与测试

```powershell
# 在仓库根执行；工作区路径含非 ASCII 时先设 $env:CARGO_TARGET_DIR 指向纯 ASCII 目录
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 check -p zen-filter
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 test  -p zen-filter
# 真实 zen-rules 后端冒烟测试（5 条：block/例外/redirect/解析失败/finalize）
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 test -p zen-filter --features real-rules
```

测试分布：directives 18、list_store 13、injector 21、engine 14（mock `RulesBackend`）、real_rules 5（`--features real-rules`）。

## 已知差异 / 未实现

1. `FilterEngine::new(Arc<dyn RulesBackend>)`（契约写 `Arc<NetworkRules>`）；生产用 `Arc::new(ZenRulesBackend::new(nr))` 接线（`real-rules` feature）。
2. P1 `rawbody`：只处理 identity 编码 + UTF-8 charset；gzip/deflate/br/zstd 与其它 charset 跳过注入（`InjectionReport.skipped_reason` 说明原因），**不引入新依赖**。
3. `#?#` 扩展选择器只解析计数、不注入；`#$#` 与非 scriptlet 的 `#%#` 记为不支持并跳过。
4. scriptlet 未内嵌 uBO bundle，只实现 10 个自写版本：`abort-on-property-read`、`abort-on-property-write`、`abort-current-inline-script`、`set-constant`、`remove-class`、`remove-attr`、`nowebrtc`、`noeval`、`no-window-open-if`、`no-fetch-if`；未知/受信列表专用（`trusted-`）scriptlet 跳过并计数。
5. Go 侧缺陷的修正见各模块 `防御:` 注释（`filter.go` 解析错误静默丢弃、`directives.go` 死代码、cosmetic 例外正则切分错误、`parseexpires.go` 恒真判定、`~domain` 只进例外表、`ModeForceFetch` 未定义）。
