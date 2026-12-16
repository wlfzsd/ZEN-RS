//! memcycle_start_stop：启停循环内存取证装置（#[ignore]，默认测试集不跑）。
//!
//! 由 `测试临时\memcycle_20261213\sample.ps1` 启动：脚本先把
//! `ZEN_PLUS_CONFIG_DIR` / `ZEN_PLUS_DATA_DIR` / `ZEN_PLUS_CA_DIR` 指到本次臂的隔离目录，
//! 再执行
//!   `.\build.ps1 test -p zen-net --test memcycle_start_stop -- --ignored --nocapture`
//! 用例每轮打印一行 `CYCLE n <stage> t=<unix_ms>`；脚本按同一时钟每 400ms 采样进程内存。
//!
//! 环境变量（全部由脚本注入；手工跑时必须先设隔离目录，见 `sample.ps1` 顶部注释）：
//! - `MEMCYCLE_ARM`：A（只启停）| B（每轮再经代理发 1 次真实请求），默认 A
//! - `MEMCYCLE_CYCLES`：循环轮数，默认 12
//! - `MEMCYCLE_SETTLE_MS`：停止后等待回落，默认 2500
//! - `MEMCYCLE_STABLE_MS`：稳定窗（采样取点用），默认 1500
//! - `MEMCYCLE_IDLE_MS`：就绪后到停止前，默认 300
//! - `MEMCYCLE_PORT`：断言监听端口，默认 17973
//! - `MEMCYCLE_ISO_TAG`：隔离目录必须包含的标记，默认 memcycle_20261213
//!
//! 判定口径见 `测试临时\memcycle_20261213\evidence.md`：
//! MONOTONIC = 逐点增量全正 ∧ 斜率 > 1 MB/轮 ∧ R² > 0.8。

use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("系统时间早于 Unix 纪元")
        .as_millis()
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .unwrap_or(default)
}

fn env_str(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "内存循环取证装置：必须由 sample.ps1 注入隔离目录后手动运行，默认测试集不跑"]
async fn memcycle_start_stop() {
    // 第一行必须是 PID：外部采样脚本靠它拿到本次测试进程号。
    eprintln!("MEMCYCLE_PID {} t={}", std::process::id(), now_ms());

    let arm = env_str("MEMCYCLE_ARM", "A");
    let arm_b = arm.eq_ignore_ascii_case("B");
    let cycles = env_u64("MEMCYCLE_CYCLES", 12) as u32;
    let settle_ms = env_u64("MEMCYCLE_SETTLE_MS", 2_500);
    let stable_ms = env_u64("MEMCYCLE_STABLE_MS", 1_500);
    let idle_ms = env_u64("MEMCYCLE_IDLE_MS", 300);
    let expect_port = env_u64("MEMCYCLE_PORT", 17_973) as u16;
    let iso_tag = env_str("MEMCYCLE_ISO_TAG", "memcycle_20261213");

    let config_dir = zen_core::paths::config_dir_path().expect("解析配置目录");
    let data_dir = zen_core::paths::data_dir_path().expect("解析数据目录");
    let ca_dir = zen_core::paths::ca_dir_path().expect("解析 CA 目录");
    for (label, dir) in [("config", &config_dir), ("data", &data_dir), ("ca", &ca_dir)] {
        assert!(
            dir.to_string_lossy().contains(&iso_tag),
            "隔离目录未生效（会碰用户目录，拒绝运行）：{label}={}",
            dir.display()
        );
    }

    eprintln!(
        "MEMCYCLE_CFG arm={arm} cycles={cycles} settle_ms={settle_ms} stable_ms={stable_ms} idle_ms={idle_ms} expect_port={expect_port}"
    );
    eprintln!(
        "MEMCYCLE_ENV config_dir={} data_dir={} ca_dir={}",
        config_dir.display(),
        data_dir.display(),
        ca_dir.display()
    );

    let app = zen_net::App::new().expect("App::new 失败（检查隔离配置/CA 目录）");
    eprintln!("MEMCYCLE_APP_NEW t={}", now_ms());
    tokio::time::sleep(Duration::from_millis(settle_ms)).await;
    eprintln!("MEMCYCLE_BASELINE t={}", now_ms());
    tokio::time::sleep(Duration::from_millis(stable_ms)).await;

    for n in 1..=cycles {
        eprintln!("CYCLE {n} START_BEGIN t={}", now_ms());
        let t_start = std::time::Instant::now();
        let port = app.start().await.expect("app.start 失败");
        eprintln!(
            "CYCLE {n} READY port={} build_ms={} t={}",
            port,
            t_start.elapsed().as_millis(),
            now_ms()
        );
        assert_eq!(
            port, expect_port,
            "监听端口与隔离配置不一致（禁止使用用户端口）"
        );

        // 端口已监听后，再确认 TCP 可连（避免拿"刚 bind 未 accept"当就绪）。
        let mut tcp_ok = false;
        for _ in 0..60 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                tcp_ok = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        eprintln!("CYCLE {n} TCP_READY ok={tcp_ok} t={}", now_ms());
        assert!(tcp_ok, "第 {n} 轮 127.0.0.1:{port} 在 3s 内连不上");

        if arm_b {
            let proxy_arg = format!("http://127.0.0.1:{port}");
            let out = std::process::Command::new("curl.exe")
                .arg("-x")
                .arg(&proxy_arg)
                .arg("-k")
                .arg("-sS")
                .arg("--max-time")
                .arg("60")
                .arg("-o")
                .arg("NUL")
                .arg("-w")
                .arg("%{http_code}")
                .arg("https://www.youtube.com/watch?v=V6TlwhFQxk8")
                .output();
            match out {
                Ok(out) => {
                    let code = String::from_utf8_lossy(&out.stdout);
                    let err = String::from_utf8_lossy(&out.stderr);
                    let err_tail = err.lines().last().unwrap_or("").trim().to_string();
                    eprintln!(
                        "CYCLE {n} REQ code={} curl_exit={} stderr={} t={}",
                        code.trim(),
                        out.status.code().unwrap_or(-1),
                        err_tail,
                        now_ms()
                    );
                }
                Err(e) => eprintln!("CYCLE {n} REQ_FAILED err={e} t={}", now_ms()),
            }
        }

        tokio::time::sleep(Duration::from_millis(idle_ms)).await;
        eprintln!("CYCLE {n} STOP_BEGIN t={}", now_ms());
        app.stop().await.expect("app.stop 失败");
        eprintln!("CYCLE {n} STOPPED t={}", now_ms());
        // 停止后等旧引擎后台释放（release_deferred）完成，再进入稳定窗。
        tokio::time::sleep(Duration::from_millis(settle_ms)).await;
        eprintln!("CYCLE {n} SETTLED t={}", now_ms());
        // 稳定窗：外部采样器在这里取"停止后的稳定点"。
        tokio::time::sleep(Duration::from_millis(stable_ms)).await;
    }

    eprintln!("MEMCYCLE_DONE t={}", now_ms());
    drop(app);
    eprintln!("MEMCYCLE_APP_DROPPED t={}", now_ms());
}
