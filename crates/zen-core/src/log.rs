//! 日志：文件 + 内存环形缓冲。对应 Go 侧 `internal/logger`。
//!
//! 与 Go `lumberjack`（`internal/logger/setuplogger_prod.go:22-28`：5MB × 5 份、
//! 保留 1 天、压缩）对齐的部分：**按大小轮转、保留多份、按天清理**。
//! 2026-12-09 起补齐压缩：轮转时把旧文件 gzip 压缩成
//! `<stem>.<UTC 时间戳>.log.gz`（与 lumberjack 的 `name-<时间戳>.log.gz` 同形），
//! 时间戳精确到毫秒且带冲突序号，连续轮转不会覆盖已有归档；清理时把过期 `.log.gz`
//! 与旧版本遗留的 `.log.N` 一并统计。磁盘上界 ≈(MAX_BACKUPS+1)×5MB（压缩后通常更小）。
//!
//! 另外两件与性能直接相关的事（长跑实测：默认 DEBUG 时 841KB/10min）：
//! 1. 级别门在**格式化之前**判（[`enabled`]）——被过滤的 DEBUG 不再付出 `format!` 与写盘成本；
//! 2. 写盘走 `BufWriter`，按时间批量 flush，避免每行一次系统调用。

use once_cell::sync::Lazy;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// 单文件大小上限；超过后轮转（Go `lumberjack` MaxSize=5MB）。
const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
/// 保留的 gzip 归档份数（Go MaxBackups=5）。磁盘上界≈(MAX_BACKUPS+1)×5MB=30MB（压缩后更小）。
const MAX_BACKUPS: usize = 5;
/// 归档保留时长（Go MaxAge=1 天）；启动与每次轮转后都会清理。
const MAX_BACKUP_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// 归档后缀：`<stem>.<UTC 时间戳>.log.gz`（lumberjack `Compress: true` 同形）。
const ARCHIVE_SUFFIX: &str = ".log.gz";
/// 内存环形缓冲保留条数（GUI 日志页展示）。
const RING_CAPACITY: usize = 2000;
/// 批量 flush 间隔：正常负载下每秒最多 5 次写盘系统调用。
const FLUSH_INTERVAL: Duration = Duration::from_millis(200);

/// 日志文件基名。
const LOG_FILE_NAME: &str = "zen-plus-rs.log";

/// 级别序号（越大越啰嗦）。`OFF` 表示全部关掉。
const LVL_ERROR: u8 = 1;
const LVL_WARN: u8 = 2;
const LVL_INFO: u8 = 3;
const LVL_DEBUG: u8 = 4;
const LVL_OFF: u8 = 0;

/// 当前生效的最高级别。默认 INFO：DEBUG 逐请求打点在生产默认值下太重
/// （长跑实测 841KB/10min、71.2B/请求），需要时用 `ZEN_LOG_LEVEL=debug` 打开。
static MAX_LEVEL: AtomicU8 = AtomicU8::new(LVL_INFO);

struct Writer {
    file: BufWriter<File>,
    /// 当前文件已写字节数（BufWriter 内部计数不可见，自己记）。
    written: u64,
}

static WRITER: Lazy<Mutex<Option<Writer>>> = Lazy::new(|| Mutex::new(None));
static LOG_PATH: Lazy<Mutex<Option<PathBuf>>> = Lazy::new(|| Mutex::new(None));
static LAST_FLUSH: Lazy<Mutex<Instant>> = Lazy::new(|| Mutex::new(Instant::now()));
/// 缓冲区里是否还有未落盘的日志（供后台 flush 线程判断，避免空转写盘）。
static DIRTY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static RING: Lazy<Mutex<VecDeque<String>>> =
    Lazy::new(|| Mutex::new(VecDeque::with_capacity(RING_CAPACITY)));
static DROPPED: AtomicU64 = AtomicU64::new(0);

/// 级别名 → 序号；未知级别按 INFO 处理（不静默关掉日志）。
fn level_rank(level: &str) -> u8 {
    match level {
        "ERROR" => LVL_ERROR,
        "WARN" => LVL_WARN,
        "INFO" => LVL_INFO,
        "DEBUG" => LVL_DEBUG,
        "OFF" => LVL_OFF,
        _ => LVL_INFO,
    }
}

/// 设置最高输出级别（`"error"/"warn"/"info"/"debug"/"off"`，大小写不敏感）。
///
/// 无效值不改变现状并返回 false——配置写错时不该把日志整体关掉。
pub fn set_max_level(level: &str) -> bool {
    let rank = match level.to_ascii_lowercase().as_str() {
        "error" => LVL_ERROR,
        "warn" => LVL_WARN,
        "info" => LVL_INFO,
        "debug" => LVL_DEBUG,
        "off" => LVL_OFF,
        _ => return false,
    };
    MAX_LEVEL.store(rank, Ordering::Relaxed);
    true
}

/// 当前最高级别名（启动自报用）。
pub fn max_level_name() -> &'static str {
    match MAX_LEVEL.load(Ordering::Relaxed) {
        LVL_OFF => "off",
        LVL_ERROR => "error",
        LVL_WARN => "warn",
        LVL_DEBUG => "debug",
        _ => "info",
    }
}

/// 该级别是否会被写出。宏在**格式化之前**用它短路。
pub fn enabled(level: &str) -> bool {
    let max = MAX_LEVEL.load(Ordering::Relaxed);
    if max == LVL_OFF {
        return false;
    }
    level_rank(level) <= max
}

/// 初始化日志文件。多次调用只有第一次生效。
pub fn init(dir: &Path) -> std::io::Result<()> {
    let mut guard = WRITER.lock();
    if guard.is_some() {
        return Ok(());
    }
    std::fs::create_dir_all(dir)?;
    let path = dir.join(LOG_FILE_NAME);
    // 环境变量覆盖（运维/排障用）：只在启动时读一次。
    if let Ok(raw) = std::env::var("ZEN_LOG_LEVEL") {
        set_max_level(&raw);
    }
    if let Err(e) = rotate_if_needed(&path) {
        // 防御: 轮转失败（磁盘满/文件被独占）不得阻断日志初始化，退化为继续追加原文件。
        // | 依据: crates/zen-core/src/log.rs:166（旧实现轮转内部全部 `let _`，失败仍照常启动）
        // | 移除: 轮转失败有独立可见通道且可在不重启的情况下自动恢复后。
        eprintln!("[zen-log] 启动轮转失败（继续追加原文件）：{e}");
    }
    prune_archives(&path);
    let file = OpenOptions::new().create(true).append(true).open(&path)?;
    let written = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    *guard = Some(Writer {
        file: BufWriter::with_capacity(64 * 1024, file),
        written,
    });
    *LOG_PATH.lock() = Some(path);
    spawn_flusher();
    Ok(())
}

/// 后台落盘线程：每 `FLUSH_INTERVAL` 检查一次脏标记，有内容才 flush。
///
/// 为什么必须有它：`write()` 里的批量 flush 只在"又写下一行且距上次已过 200ms"时触发。
/// 空闲进程（界面挂托盘、无请求）写完启动日志后可能几小时不再写——日志文件会一直是 0 字节，
/// 用户排障时看到空日志、外部验证脚本等不到日志行（2026-12-09 实测：
/// 新数据目录下进程已监听端口，日志 12 秒仍为 0 字节）。
/// 代价：一个休眠线程每 250ms 醒一次，无脏数据时不碰文件，实测 CPU 增量在 0.01% 量级。
fn spawn_flusher() {
    let spawned = std::thread::Builder::new()
        .name("zen-log-flush".to_string())
        .spawn(|| loop {
            std::thread::sleep(FLUSH_INTERVAL);
            if DIRTY.swap(false, Ordering::Relaxed) {
                flush();
            }
        });
    if spawned.is_err() {
        // 防御: 线程创建失败时退化为 write() 内的批量 flush｜依据: crates/zen-core/src/log.rs:222-226
        // （那是最初的落盘路径，仍能工作，只是空闲时会滞后）｜移除: 线程创建不再可能失败时
        // 这里留空：日志本身会丢，但不能因为日志线程失败而让进程起不来。
    }
}

/// 日志文件名去扩展名（`zen-plus-rs.log` → `zen-plus-rs`），归档名与其同 stem。
fn log_stem(path: &Path) -> String {
    path.file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "zen-plus-rs".to_string())
}

/// 归档文件名：`<stem>.<UTC 时间戳>[-序号].log.gz`。
fn archive_path(path: &Path, seq: usize) -> PathBuf {
    let now = OffsetDateTime::now_utc();
    let stamp = format!(
        "{:04}-{:02}-{:02}T{:02}-{:02}-{:02}-{:03}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.millisecond(),
    );
    let suffix = if seq == 0 {
        String::new()
    } else {
        format!("-{seq}")
    };
    path.with_file_name(format!("{}.{stamp}{suffix}{ARCHIVE_SUFFIX}", log_stem(path)))
}

/// 取一个当前不存在的归档路径（同一毫秒内多次轮转用序号区分，保证不覆盖）。
fn next_archive_path(path: &Path) -> PathBuf {
    for seq in 0..10_000 {
        let candidate = archive_path(path, seq);
        if !candidate.exists() {
            return candidate;
        }
    }
    // 防御: 同一毫秒 1 万次轮转现实中不可能出现，兜底仍保证文件名唯一、不覆盖已有归档。
    // | 依据: crates/zen-core/src/log.rs:22（MAX_LOG_BYTES 5MB，压缩一次不可能 <0.1ms）
    // | 移除: 归档命名改用系统级唯一 ID（GUID/纳秒+进程号）后。
    path.with_file_name(format!(
        "{}.{}.{}{ARCHIVE_SUFFIX}",
        log_stem(path),
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    ))
}

/// 是否为本模块管理的归档或旧版备份：
/// - 新归档：`<stem>.<...>.log.gz`
/// - 旧版本遗留：`<stem>.log.N`（N 为数字，升级后被清理统计纳入）
fn is_archive_name(name: &str, stem: &str) -> bool {
    let Some(rest) = name
        .strip_prefix(stem)
        .and_then(|r| r.strip_prefix('.'))
    else {
        return false;
    };
    if rest.len() > ARCHIVE_SUFFIX.len() && rest.ends_with(ARCHIVE_SUFFIX) {
        return true;
    }
    match rest.strip_prefix("log.") {
        Some(n) => !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

/// 列出归档（`.log.gz`）与旧版 `.log.N`，返回（路径, 修改时间）。
fn list_archives(path: &Path) -> Vec<(PathBuf, std::time::SystemTime)> {
    let Some(dir) = path.parent() else {
        return Vec::new();
    };
    let stem = log_stem(path);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !is_archive_name(&name, &stem) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let modified = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        out.push((entry.path(), modified));
    }
    out
}

/// gzip 压缩 `src` 到 `dst`（流式，单文件 5MB 量级）。
fn compress_to_gz(src: &Path, dst: &Path) -> std::io::Result<()> {
    let mut input = File::open(src)?;
    let output = File::create(dst)?;
    let mut encoder =
        flate2::write::GzEncoder::new(BufWriter::new(output), flate2::Compression::default());
    std::io::copy(&mut input, &mut encoder)?;
    encoder.finish()?.flush()?;
    Ok(())
}

/// 清理过期/超份数归档：`.log.gz` 与旧版 `.log.N` 一并纳入统计（新→旧排序，前 MAX_BACKUPS 份保留）。
fn prune_archives(path: &Path) {
    let now = std::time::SystemTime::now();
    let mut archives = list_archives(path);
    archives.sort_by(|a, b| b.1.cmp(&a.1));
    for (index, (file, modified)) in archives.iter().enumerate() {
        let too_old = now
            .duration_since(*modified)
            .map(|age| age > MAX_BACKUP_AGE)
            .unwrap_or(false);
        if too_old || index >= MAX_BACKUPS {
            // 日志归档轮转属于规则 26 允许的可恢复通道：范围有界（固定份数/1 天），
            // 且压缩归档本身可回溯，不涉及用户资产。
            let _ = std::fs::remove_file(file);
        }
    }
}

/// 超过大小上限则轮转：当前文件 gzip 压缩成唯一 `.log.gz` 归档后删除原文件。
///
/// 返回是否真的发生了轮转；压缩或删除失败时保留原文件并返回 `Err`，
/// 调用方继续追加原文件（下次写入再试），不会因日志压缩失败而丢数据。
fn rotate_if_needed(path: &Path) -> std::io::Result<bool> {
    let too_big = std::fs::metadata(path)
        .map(|m| m.len() >= MAX_LOG_BYTES)
        .unwrap_or(false);
    if !too_big {
        return Ok(false);
    }
    let archive = next_archive_path(path);
    if let Err(e) = compress_to_gz(path, &archive) {
        let _ = std::fs::remove_file(&archive); // 半截归档不留下
        return Err(e);
    }
    if let Err(e) = std::fs::remove_file(path) {
        // 压缩成功但原文件删不掉：撤销归档，保持“原文件还在”的一致状态。
        let _ = std::fs::remove_file(&archive);
        return Err(e);
    }
    prune_archives(path);
    Ok(true)
}

/// 当前日志文件路径（GUI 展示"导出日志"用）。
pub fn log_path() -> Option<PathBuf> {
    LOG_PATH.lock().clone()
}

/// 立即把缓冲刷到磁盘（退出前、以及需要外部读到最新日志时调用）。
pub fn flush() {
    if let Some(writer) = WRITER.lock().as_mut() {
        let _ = writer.file.flush();
    }
}

/// 写一条日志。级别用于过滤，格式：`2026-12-09T00:10:00+08:00 [INFO] msg`。
pub fn write(level: &str, msg: &str) {
    if !enabled(level) {
        return;
    }
    let ts = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "unknown-time".to_string());
    let line = format!("{ts} [{level}] {msg}");
    {
        let mut ring = RING.lock();
        if ring.len() == RING_CAPACITY {
            ring.pop_front();
            DROPPED.fetch_add(1, Ordering::Relaxed);
        }
        ring.push_back(line.clone());
    }
    let mut guard = WRITER.lock();
    let Some(writer) = guard.as_mut() else {
        return;
    };
    if writeln!(writer.file, "{line}").is_err() {
        return;
    }
    DIRTY.store(true, Ordering::Relaxed);
    writer.written += line.len() as u64 + 1;
    let now = Instant::now();
    let mut last = LAST_FLUSH.lock();
    if now.duration_since(*last) >= FLUSH_INTERVAL {
        let _ = writer.file.flush();
        DIRTY.store(false, Ordering::Relaxed);
        *last = now;
    }
    // 轮转检查只在真正越过阈值时做一次（避免每行 stat 一次）。
    if writer.written >= MAX_LOG_BYTES {
        let _ = writer.file.flush();
        if let Some(path) = LOG_PATH.lock().clone() {
            if let Err(e) = rotate_if_needed(&path) {
                // 防御: 轮转失败不能让日志线程 panic；继续追加原文件，下次写入再试。
                // | 依据: crates/zen-core/src/log.rs:256（旧实现同样忽略轮转错误并重置输出计数）
                // | 移除: 轮转失败有独立可见通道且可自动恢复后。
                eprintln!("[zen-log] 轮转压缩失败（继续追加原文件）：{e}");
            }
            if let Ok(file) = OpenOptions::new().create(true).append(true).open(&path) {
                // 以磁盘实际大小为准：轮转成功=0；轮转失败但原文件还在=原大小（不能误判成已清空）。
                let written = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                *writer = Writer {
                    file: BufWriter::with_capacity(64 * 1024, file),
                    written,
                };
            }
        }
    }
}

/// 取最近 `n` 条内存日志（GUI）。
pub fn recent(n: usize) -> Vec<String> {
    let ring = RING.lock();
    let skip = ring.len().saturating_sub(n);
    ring.iter().skip(skip).cloned().collect()
}

/// 因环形缓冲满而被丢弃的条数（诊断用，避免"日志静默丢"）。
pub fn dropped_count() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}

#[macro_export]
macro_rules! zlog_info {
    ($($arg:tt)*) => {{
        if $crate::log::enabled("INFO") {
            $crate::log::write("INFO", &format!($($arg)*));
        }
    }};
}

#[macro_export]
macro_rules! zlog_warn {
    ($($arg:tt)*) => {{
        if $crate::log::enabled("WARN") {
            $crate::log::write("WARN", &format!($($arg)*));
        }
    }};
}

#[macro_export]
macro_rules! zlog_error {
    ($($arg:tt)*) => {{
        if $crate::log::enabled("ERROR") {
            $crate::log::write("ERROR", &format!($($arg)*));
        }
    }};
}

#[macro_export]
macro_rules! zlog_debug {
    ($($arg:tt)*) => {{
        if $crate::log::enabled("DEBUG") {
            $crate::log::write("DEBUG", &format!($($arg)*));
        }
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_caps_and_counts_drops() {
        // 直接写内存环形缓冲，不依文件。
        for i in 0..(RING_CAPACITY + 10) {
            write("INFO", &format!("entry {i}"));
        }
        let recent = recent(10_000);
        assert!(recent.len() <= RING_CAPACITY);
        assert!(dropped_count() >= 10);
        assert!(recent.last().unwrap().contains("entry"));
    }

    #[test]
    fn level_gate_filters_before_formatting() {
        // 默认 INFO：DEBUG 被门挡掉，format! 不会执行（用带副作用的表达式验证）。
        assert!(enabled("ERROR"));
        assert!(enabled("INFO"));
        assert!(!enabled("DEBUG"));
        let mut formatted = false;
        let call = |f: &mut bool| {
            *f = true;
            format!("x{}", 1)
        };
        if enabled("DEBUG") {
            let _ = call(&mut formatted);
        }
        assert!(!formatted, "被过滤的级别不得付出格式化成本");

        assert!(set_max_level("debug"));
        assert!(enabled("DEBUG"));
        assert!(set_max_level("off"));
        assert!(!enabled("ERROR"));
        // 复位，避免影响同进程其它测试。
        assert!(set_max_level("info"));
        assert!(!set_max_level("verbose"), "无效级别不应改变现状");
    }

    fn temp_log(tag: &str) -> (PathBuf, PathBuf) {
        let dir = crate::test_support::unique_dir(tag);
        let path = dir.join(LOG_FILE_NAME);
        (dir, path)
    }

    fn archive_files(path: &Path) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = list_archives(path).into_iter().map(|(p, _)| p).collect();
        files.sort();
        files
    }

    fn gunzip(path: &Path) -> Vec<u8> {
        use std::io::Read;
        let mut decoder = flate2::read::GzDecoder::new(File::open(path).unwrap());
        let mut out = Vec::new();
        decoder.read_to_end(&mut out).unwrap();
        out
    }

    #[test]
    fn archive_name_keeps_log_gz_suffix() {
        let (dir, path) = temp_log("log-name");
        let archive = next_archive_path(&path);
        let name = archive.file_name().unwrap().to_string_lossy().to_string();
        assert!(name.starts_with("zen-plus-rs."), "{name}");
        assert!(name.ends_with(".log.gz"), "{name}");
        assert!(is_archive_name(&name, "zen-plus-rs"));
        assert!(is_archive_name("zen-plus-rs.log.3", "zen-plus-rs"));
        assert!(!is_archive_name("zen-plus-rs.log", "zen-plus-rs"));
        assert!(!is_archive_name("other.log.gz", "zen-plus-rs"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 轮转：原文件压缩成 `.log.gz` 后消失，gz 解出原文逐字节一致。
    #[test]
    fn rotation_compresses_and_removes_original() {
        let (dir, path) = temp_log("log-rotate-gz");
        let content: Vec<u8> = (0..MAX_LOG_BYTES as usize)
            .map(|i| (i % 251) as u8)
            .collect();
        std::fs::write(&path, &content).unwrap();
        assert!(rotate_if_needed(&path).unwrap());
        assert!(!path.exists(), "压缩后原日志文件应消失");
        let archives = archive_files(&path);
        assert_eq!(archives.len(), 1, "{archives:?}");
        assert!(archives[0].to_string_lossy().ends_with(".log.gz"));
        assert_eq!(gunzip(&archives[0]), content, "gz 必须解出原文");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 连续轮转：两个归档都存在且各自可解，不覆盖已有 gz。
    #[test]
    fn consecutive_rotations_keep_distinct_archives() {
        let (dir, path) = temp_log("log-rotate-twice");
        let first = vec![b'a'; MAX_LOG_BYTES as usize];
        std::fs::write(&path, &first).unwrap();
        assert!(rotate_if_needed(&path).unwrap());
        let second = vec![b'b'; MAX_LOG_BYTES as usize];
        std::fs::write(&path, &second).unwrap();
        assert!(rotate_if_needed(&path).unwrap());
        let archives = archive_files(&path);
        assert_eq!(archives.len(), 2, "{archives:?}");
        let contents: Vec<Vec<u8>> = archives.iter().map(|p| gunzip(p)).collect();
        assert!(contents
            .iter()
            .any(|c| c.len() == first.len() && c.iter().all(|&b| b == b'a')));
        assert!(contents
            .iter()
            .any(|c| c.len() == second.len() && c.iter().all(|&b| b == b'b')));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 清理：份数超过 MAX_BACKUPS 或超过 1 天的归档都会被删；旧版 `.log.N` 一并统计。
    #[test]
    fn prune_counts_gz_and_legacy_archives() {
        let (dir, path) = temp_log("log-prune");
        for i in 0..9 {
            let p = path.with_file_name(format!("zen-plus-rs.2026-01-0{i}.log.gz"));
            std::fs::write(&p, b"x").unwrap();
            // 拉开 mtime，保证“按新→旧保留”的排序稳定。
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        for i in 1..=2 {
            std::fs::write(path.with_file_name(format!("zen-plus-rs.log.{i}")), b"y").unwrap();
        }
        prune_archives(&path);
        assert_eq!(archive_files(&path).len(), MAX_BACKUPS, "归档总数必须收敛到 MAX_BACKUPS");

        // 过期归档（2 天前）即使份数没超也要删。
        let old = path.with_file_name("zen-plus-rs.2026-01-09.log.gz");
        std::fs::write(&old, b"old").unwrap();
        let old_time =
            std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 24 * 60 * 60);
        let file = OpenOptions::new().write(true).open(&old).unwrap();
        file.set_modified(old_time).unwrap();
        drop(file);
        prune_archives(&path);
        assert!(!old.exists(), "超过 1 天的归档必须删除");
        assert_eq!(archive_files(&path).len(), MAX_BACKUPS);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
