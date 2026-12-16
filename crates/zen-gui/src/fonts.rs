//! 中文字体加载。
//!
//! egui 默认字体（Ubuntu-Light / Hack / NotoEmoji / egui 图标）不含 CJK 字形，
//! 不装字体的话界面中文全是方块。这里从系统字体目录加载一份中文字体，
//! 挂到 `FontDefinitions` 的 Proportional / Monospace 家族**末尾**（兜底层），
//! 让拉丁字符仍用 egui 自带字体、中文回落到系统字体。
//!
//! 回退链：`msyh.ttc`（微软雅黑）→ `simhei.ttf`（黑体）→ `simsun.ttc`（宋体）。
//! `.ttc` 是字体集合，epaint 通过 `FontData.index` 取第 0 张字面
//! （`epaint-0.38.0/src/text/font_data.rs:15-40`，`from_owned` 内部 `from_blob(_, 0)`）。
//!
//! 判断"是否装上"不看文件名：每装一个候选都实测 `FontsView::has_glyph('中')`
//! （`epaint-0.38.0/src/text/fonts.rs:370-377`），解析失败或字体没有中文字形就换下一个。

use std::path::{Path, PathBuf};
use std::sync::Arc;

/// 候选字体文件名（按优先级）。
pub const CJK_FONT_FILES: &[&str] = &["msyh.ttc", "simhei.ttf", "simsun.ttc"];

/// 字体注册进 egui 用的内部名称。
const FONT_KEY: &str = "cjk";

/// Windows 只读文件映射：字体不整份读进堆，页按需从磁盘换入。
///
/// 改动前 `std::fs::read` 把 18.79MiB 的 `msyh.ttc` 整份复制进私有提交；
/// 改为 `FontData::from_blob` + 只读映射后，同样内容只占文件后备页。
#[cfg(windows)]
mod mmap {
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, FILE_MAP_READ,
        MEMORY_MAPPED_VIEW_ADDRESS, PAGE_READONLY,
    };

    /// 只读映射的字体文件；`AsRef<[u8]>` 直接暴露映射视图，供 `egui::FontData::from_blob` 零拷贝使用。
    pub struct MappedFont {
        /// 保活：映射存活期间文件句柄必须有效（映射句柄不持有文件句柄）。
        _file: std::fs::File,
        mapping: HANDLE,
        view: MEMORY_MAPPED_VIEW_ADDRESS,
        len: usize,
    }

    // 防御: 视图只读且由本结构独占，所有权语义与原来的 Vec<u8> 等价（egui 只读消费）
    // 依据: epaint-0.38.0/src/text/font_data.rs:10（Blob = Arc<dyn AsRef<[u8]> + Send + Sync>）
    // 移除: 若改为可写映射或与其它进程共享写入
    unsafe impl Send for MappedFont {}
    unsafe impl Sync for MappedFont {}

    impl AsRef<[u8]> for MappedFont {
        fn as_ref(&self) -> &[u8] {
            // 防御: 视图由 MapViewOfFile 返回、长度取自文件元数据，Drop 前一直有效
            // 依据: windows-sys-0.101.0/src/Windows/Win32/System/Memory/mod.rs:103
            // 移除: 无（只读映射；写侧越界由 Windows 拒绝）
            // 边界: 读侧不是"静默越界"——持有文件句柄不保证阻止删除/截断；外部 Truncate/SetEndOfFile
            //       可把文件截短，此时读到未缓存页会触发 in-page error（STATUS_IN_PAGE_ERROR），
            //       表现为进程异常终止，而非返回短数据。
            unsafe { std::slice::from_raw_parts(self.view.Value as *const u8, self.len) }
        }
    }

    impl Drop for MappedFont {
        fn drop(&mut self) {
            if !self.view.Value.is_null() {
                // 防御: Drop 必须收尾，避免映射泄漏
                // 依据: windows-sys-0.101.0/src/Windows/Win32/System/Memory/mod.rs:148
                // 移除: 无
                unsafe { UnmapViewOfFile(self.view) };
            }
            if !self.mapping.is_null() {
                // 防御: Drop 必须释放映射句柄，否则每次启动泄漏一个内核句柄
                // 依据: windows-sys-0.101.0/src/Windows/Win32/Foundation/mod.rs:1
                // 移除: 无
                unsafe { CloseHandle(self.mapping) };
            }
        }
    }

    /// 打开文件并建立只读映射；失败由调用方回退整份读入。
    pub fn map_readonly(path: &Path) -> std::io::Result<MappedFont> {
        let file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        if len == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "字体文件为空",
            ));
        }
        let len_usize = usize::try_from(len)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "字体文件过大"))?;
        // 防御: 句柄/参数由系统校验，这里只保证非空文件；名字留空 = 匿名映射
        // 依据: windows-sys-0.101.0/src/Windows/Win32/System/Memory/mod.rs:21
        // 移除: 无
        let mapping = unsafe {
            CreateFileMappingW(
                file.as_raw_handle() as HANDLE,
                ptr::null(),
                PAGE_READONLY,
                0,
                0,
                ptr::null(),
            )
        };
        if mapping.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        // 防御: 映射失败时先关映射句柄再返回错误，避免句柄泄漏
        // 依据: windows-sys-0.101.0/src/Windows/Win32/System/Memory/mod.rs:103
        // 移除: 无
        let view = unsafe { MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0) };
        if view.Value.is_null() {
            let err = std::io::Error::last_os_error();
            // 防御: 建视图失败就要立刻关掉映射句柄，否则走"回退整份读入"路径时泄漏句柄
            // 依据: windows-sys-0.101.0/src/Windows/Win32/Foundation/mod.rs:1
            // 移除: 无
            unsafe { CloseHandle(mapping) };
            return Err(err);
        }
        Ok(MappedFont {
            _file: file,
            mapping,
            view,
            len: len_usize,
        })
    }
}

/// 系统字体目录：优先 `%SystemRoot%\Fonts`，取不到时回落到 `C:\Windows\Fonts`。
pub fn fonts_dir() -> PathBuf {
    match std::env::var_os("SystemRoot") {
        Some(root) if !root.is_empty() => PathBuf::from(root).join("Fonts"),
        // 防御: %SystemRoot% 在极简环境下可能缺失 | 依据: crates/zen-gui/src/fonts.rs:26-31 | 移除: 改为读注册表 Fonts 键时
        _ => PathBuf::from(r"C:\Windows").join("Fonts"),
    }
}

/// 把中文字体装进 egui 上下文。
///
/// 返回实际生效的字体文件路径；全部候选都不可用时返回 `None`，
/// 并恢复 egui 默认字体（避免留下半初始化状态）。
pub fn install_cjk_fonts(ctx: &egui::Context) -> Option<PathBuf> {
    let dir = fonts_dir();
    for name in CJK_FONT_FILES {
        let path = dir.join(name);
        // 优先零拷贝只读内存映射；不可用时回退整份读入（保持原有可用性）。
        let font = match load_font_data(&path) {
            Ok(font) => font,
            Err(err) => {
                zen_core::log::write(
                    "WARN",
                    &format!("字体不可用，跳过：{}（{err}）", path.display()),
                );
                continue;
            }
        };
        ctx.set_fonts(build_font_definitions_with(font));
        // 实测：ttc/ttf 解析失败或字体缺中文字形时 has_glyph 返回 false。
        let ok = ctx.fonts_mut(|fonts| fonts.has_glyph(&egui::FontId::proportional(14.0), '中'));
        if ok {
            zen_core::log::write(
                "INFO",
                &format!("中文字体已加载：{}", path.display()),
            );
            return Some(path);
        }
        zen_core::log::write(
            "WARN",
            &format!("字体无中文字形（或解析失败），继续回退：{}", path.display()),
        );
    }

    // 全部候选不可用：恢复默认字体，界面中文会显示为方块，由调用方给出界面提示。
    ctx.set_fonts(egui::FontDefinitions::default());
    zen_core::log::write(
        "ERROR",
        "未找到可用的中文字体（msyh.ttc/simhei.ttf/simsun.ttc），界面中文可能显示为方块",
    );
    None
}

/// 构造字体定义：默认字体 + 中文字体作为兜底。
///
/// 接受已构造好的 `FontData`（而非 `Vec<u8>`），使内存映射的字体可以走
/// `FontData::from_blob` 零拷贝装载，不必先复制一份字节。
pub fn build_font_definitions_with(font: egui::FontData) -> egui::FontDefinitions {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(FONT_KEY.to_owned(), Arc::new(font));
    for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
        fonts
            .families
            .entry(family)
            .or_default()
            .push(FONT_KEY.to_owned());
    }
    fonts
}

/// 装载字体字节：Windows 上优先只读内存映射（不占私有提交），失败才整份读入。
fn load_font_data(path: &Path) -> Result<egui::FontData, String> {
    #[cfg(windows)]
    {
        match mmap::map_readonly(path) {
            Ok(mapped) => {
                if !looks_like_sfnt(mapped.as_ref()) {
                    return Err("字体文件头不合法".to_owned());
                }
                return Ok(egui::FontData::from_blob(Arc::new(mapped), 0));
            }
            Err(err) => {
                // 防御: 只读映射在部分文件系统/权限下会失败，回退整份读入保持原有可用性
                // 依据: crates/zen-gui/src/fonts.rs:41（改动前的 std::fs::read 路径）
                // 移除: 确认目标环境全部支持只读映射后
                zen_core::log::write(
                    "WARN",
                    &format!("字体内存映射失败，回退整份读入：{}（{err}）", path.display()),
                );
            }
        }
    }
    let bytes = std::fs::read(path).map_err(|err| format!("读取失败：{err}"))?;
    if !looks_like_sfnt(&bytes) {
        return Err("字体文件头不合法".to_owned());
    }
    Ok(egui::FontData::from_owned(bytes))
}

/// 校验 sfnt 文件头（ttf/otf/ttc）。只做便宜的魔数检查，真正的可解析性由 egui 实测。
pub fn looks_like_sfnt(bytes: &[u8]) -> bool {
    if bytes.len() < 12 {
        return false;
    }
    let tag = &bytes[0..4];
    tag == b"ttcf" || tag == b"OTTO" || tag == b"true" || bytes[0..4] == [0x00, 0x01, 0x00, 0x00]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sfnt_magic_detection() {
        assert!(looks_like_sfnt(&[0x00, 0x01, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0]));
        assert!(looks_like_sfnt(b"ttcf\x00\x01\x00\x00\x00\x00\x00\x00"));
        assert!(looks_like_sfnt(b"OTTO\x00\x00\x00\x00\x00\x00\x00\x00"));
        assert!(!looks_like_sfnt(b"not a font"));
        assert!(!looks_like_sfnt(b"abc"));
        assert!(!looks_like_sfnt(&[]));
    }

    #[test]
    fn font_definitions_register_cjk_as_fallback() {
        let defs = build_font_definitions_with(egui::FontData::from_owned(vec![0u8; 16]));
        assert!(defs.font_data.contains_key(FONT_KEY));
        for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
            let list = defs.families.get(&family).expect("family registered");
            // 中文字体追加在最后（兜底），不抢占拉丁字形
            assert_eq!(list.last().map(String::as_str), Some(FONT_KEY), "{family:?}");
            assert!(list.len() >= 2, "默认字体应仍在列表里: {family:?}");
        }
    }

    #[test]
    fn default_fonts_have_no_cjk_and_system_font_does() {
        let ctx = egui::Context::default();
        let before = ctx.fonts_mut(|f| f.has_glyph(&egui::FontId::proportional(14.0), '中'));
        let loaded = install_cjk_fonts(&ctx);
        let after = ctx.fonts_mut(|f| f.has_glyph(&egui::FontId::proportional(14.0), '中'));
        match loaded {
            Some(path) => {
                assert!(
                    after,
                    "已加载 {} 但仍无中文字形（has_glyph=false）",
                    path.display()
                );
                let text_ok = ctx.fonts_mut(|f| f.has_glyphs(&egui::FontId::proportional(14.0), "中文测试"));
                assert!(text_ok, "中文字形覆盖不全：中文测试");
                eprintln!("中文字体实测通过：{}（默认字体 before={before}）", path.display());
            }
            None => {
                // 非 Windows 或极简环境可能没有任何候选字体；不 panic，但要留下证据
                eprintln!("跳过：系统无 msyh.ttc/simhei.ttf/simsun.ttc（before={before}, after={after}）");
            }
        }
    }

    #[test]
    fn layout_chinese_text_has_width() {
        let ctx = egui::Context::default();
        if install_cjk_fonts(&ctx).is_none() {
            eprintln!("跳过：无中文字体");
            return;
        }
        let galley = ctx.fonts_mut(|f| {
            f.layout_no_wrap(
                "中文".to_owned(),
                egui::FontId::proportional(16.0),
                egui::Color32::PLACEHOLDER,
            )
        });
        assert!(galley.size().x > 0.0, "中文字形宽度为 0：{}", galley.size().x);
        eprintln!("中文排版宽度 = {} px", galley.size().x);
    }
}
