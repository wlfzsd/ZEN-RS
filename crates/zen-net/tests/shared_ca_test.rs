//! 全机共享单 CA（2026-12-11 用户铁则）行为契约测试。
//!
//! 铁则原文（用户）：“全机只保留一张 Zen Personal CA，永不复用‘每个数据目录各生成一张’”。
//! 共享落点＝`%LocalAppData%\Zen\ca`（可用 `--ca-dir` / `ZEN_PLUS_CA_DIR` 覆盖）。
//!
//! 覆盖四条：
//! 1) 同进程切换数据目录两次 ⇒ CA 目录与指纹不变（复用同一张，不在数据目录里生成 `ca/`）；
//! 2) 删掉共享目录后再解析 ⇒ 生成新的一张，且日志明确写“生成新 CA”；
//! 3) `--ca-dir` 显式覆盖生效，数据目录里残留的 `ca/` 不优先；
//! 4) 共享目录缺 CA、旧数据目录有完整 CA ⇒ 拷贝复用（不重新生成）。
//!
//! 环境变量是进程级全局状态：全部用例放进**一个**测试函数串行执行，避免并行互踩。

use std::path::Path;

use zen_net::cert::{
    prepare_shared_ca_dir, sha256_hex, CertAuthority, CA_CERT_FILENAME, CA_KEY_FILENAME,
};

fn fingerprint(dir: &Path) -> String {
    let ca = CertAuthority::load_or_create(dir).expect("load CA");
    sha256_hex(&ca.ca_der())
}

#[test]
fn shared_ca_contract() {
    let root = tempfile::tempdir().expect("tempdir");
    let shared = root.path().join("shared-ca");
    let data_a = root.path().join("data-a");
    let data_b = root.path().join("data-b");

    // 1) 同进程换数据目录两次：CA 目录与指纹都必须不变，数据目录里不得生成 ca/。
    std::env::set_var("ZEN_PLUS_CA_DIR", &shared);
    std::env::set_var("ZEN_PLUS_DATA_DIR", &data_a);
    let dir_a = prepare_shared_ca_dir().expect("prepare A");
    assert_eq!(dir_a, shared, "共享 CA 目录必须固定为显式覆盖路径");
    let fp_a = fingerprint(&dir_a);
    assert_eq!(fp_a.len(), 64, "SHA-256 指纹必须 64 位十六进制：{fp_a}");
    assert!(shared.join(CA_CERT_FILENAME).is_file());
    assert!(shared.join(CA_KEY_FILENAME).is_file());

    std::env::set_var("ZEN_PLUS_DATA_DIR", &data_b);
    let dir_b = prepare_shared_ca_dir().expect("prepare B");
    let fp_b = fingerprint(&dir_b);
    assert_eq!(dir_a, dir_b, "换数据目录不得改变共享 CA 目录");
    assert_eq!(fp_a, fp_b, "换数据目录不得换 CA（指纹必须相同）");
    assert!(
        !data_a.join("ca").exists() && !data_b.join("ca").exists(),
        "数据目录里不得再生成 ca/"
    );

    // 2) 删除共享目录后再解析：必须生成新的一张，并在日志里明确写“生成新 CA”。
    std::fs::remove_dir_all(&shared).expect("remove shared ca dir");
    let dir_c = prepare_shared_ca_dir().expect("prepare after delete");
    let fp_c = fingerprint(&dir_c);
    assert_ne!(fp_c, fp_a, "共享目录被删后必须生成新 CA");
    let recent = zen_core::log::recent(400);
    assert!(
        recent.iter().any(|line| line.contains("生成新 CA")),
        "日志必须明确写“生成新 CA”：{recent:?}"
    );
    assert!(
        recent
            .iter()
            .any(|line| line.contains("ca_dir=") && line.contains("sha256=")),
        "启动日志必须自报 ca_dir= 与 sha256=：{recent:?}"
    );

    // 3) --ca-dir 显式覆盖生效；数据目录里残留的 ca/ 不优先。
    let override_dir = root.path().join("override-ca");
    std::env::set_var("ZEN_PLUS_CA_DIR", &override_dir);
    let dir_o = prepare_shared_ca_dir().expect("prepare override");
    let fp_o = fingerprint(&dir_o);
    assert_eq!(dir_o, override_dir, "--ca-dir 覆盖必须生效");
    assert_eq!(
        zen_core::paths::ca_dir_path().expect("ca_dir_path"),
        override_dir,
        "解析路径与 --ca-dir 一致"
    );

    // 在数据目录里另造一张“旧 CA”，确认它不会被优先使用。
    let data_c = root.path().join("data-c");
    std::env::set_var("ZEN_PLUS_DATA_DIR", &data_c);
    let legacy_dir = data_c.join("ca");
    let legacy_ca = CertAuthority::load_or_create(&legacy_dir).expect("legacy CA");
    let legacy_fp = sha256_hex(&legacy_ca.ca_der());
    assert_ne!(legacy_fp, fp_o, "测试前提：两张 CA 指纹不同");

    let dir_o2 = prepare_shared_ca_dir().expect("prepare override again");
    assert_eq!(dir_o2, override_dir, "数据目录残留 ca/ 不得成为生效路径");
    let fp_o2 = fingerprint(&dir_o2);
    assert_eq!(fp_o2, fp_o, "数据目录残留 ca/ 不得替换共享 CA");

    // 4) 共享目录缺 CA、旧数据目录有完整 CA ⇒ 拷贝复用（不重新生成）。
    let shared2 = root.path().join("shared2-ca");
    std::env::set_var("ZEN_PLUS_CA_DIR", &shared2);
    let dir_m = prepare_shared_ca_dir().expect("prepare migration");
    assert_eq!(dir_m, shared2);
    assert!(shared2.join(CA_CERT_FILENAME).is_file());
    assert!(shared2.join(CA_KEY_FILENAME).is_file());
    let legacy_bytes = std::fs::read(legacy_dir.join(CA_CERT_FILENAME)).expect("read legacy pem");
    let migrated_bytes =
        std::fs::read(shared2.join(CA_CERT_FILENAME)).expect("read migrated pem");
    assert_eq!(legacy_bytes, migrated_bytes, "迁移必须是原样拷贝");
    let fp_m = fingerprint(&dir_m);
    assert_eq!(fp_m, legacy_fp, "迁移必须复用旧 CA，不得重新生成");
    let recent = zen_core::log::recent(400);
    assert!(
        recent.iter().any(|line| line.contains("迁移复用")),
        "日志必须说明迁移来源：{recent:?}"
    );

    // 收尾：清掉进程环境，避免影响同进程其它用例。
    std::env::remove_var("ZEN_PLUS_CA_DIR");
    std::env::remove_var("ZEN_PLUS_DATA_DIR");
}
