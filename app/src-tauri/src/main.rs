//! receiptvet desktop app — 回执查看器/验证器。
//!
//! Thin shell around the bundled `receiptvet` CLI sidecar:
//! drop/pick a receipt.json, the GUI runs `receiptvet verify <file> --json`
//! and renders the receipt itself (status derived from accounts,
//! uncovered[], claims) next to the verifier's verdict. Read-only:
//! the receipt file is never modified, nothing is uploaded.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Serialize;
use tauri::{DragDropEvent, Emitter, WindowEvent};
use tauri_plugin_dialog::DialogExt;

fn sidecar_file_name() -> &'static str {
    if cfg!(windows) {
        "receiptvet.exe"
    } else {
        "receiptvet"
    }
}

/// RECEIPTVET_BIN override, then next to this executable (where Tauri's
/// externalBin sidecar lands in every bundle), then dev fallbacks.
fn sidecar_candidates() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("RECEIPTVET_BIN") {
        let p = p.trim();
        if !p.is_empty() {
            out.push(PathBuf::from(p));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join(sidecar_file_name()));
            out.push(dir.join("binaries").join(sidecar_file_name()));
        }
        for ancestor in exe.ancestors() {
            out.push(
                ancestor
                    .join("target")
                    .join("release")
                    .join(sidecar_file_name()),
            );
        }
    }
    out.push(Path::new("../../target/release").join(sidecar_file_name()));
    out.push(Path::new("../target/release").join(sidecar_file_name()));
    out
}

fn resolve_sidecar() -> Result<PathBuf, String> {
    let me = std::env::current_exe().ok();
    for cand in sidecar_candidates() {
        if !cand.is_file() {
            continue;
        }
        if let (Some(me), Ok(canon)) = (&me, cand.canonicalize()) {
            if let Ok(me_canon) = me.canonicalize() {
                if canon == me_canon {
                    continue;
                }
            }
        }
        return Ok(cand);
    }
    Err("找不到打包的 receiptvet 程序（sidecar）。如果你是自己从源码构建的，先在仓库根目录 cargo build --release，再按 app/README.md 把 CLI 复制成 src-tauri/binaries/receiptvet-<target-triple>。".to_string())
}

#[derive(Serialize)]
struct VerifyResult {
    path: String,
    stdout: String,
    stderr: String,
    exit_code: Option<i32>,
    verify: Option<serde_json::Value>,
    receipt: Option<serde_json::Value>,
}

fn verify_blocking(path: String) -> Result<VerifyResult, String> {
    let meta = std::fs::metadata(&path)
        .map_err(|e| format!("读不到这个文件，可能它已经被移动或删除了：{path}\n（{e}）"))?;
    if !meta.is_file() {
        return Err(format!("这不是一个文件，没法验证：{path}"));
    }
    if meta.len() > 16 * 1024 * 1024 {
        return Err(format!(
            "回执文件超过 16 MiB，桌面版不直接读它展示；请用命令行 receiptvet verify {path}"
        ));
    }
    let bin = resolve_sidecar()?;
    let output = Command::new(&bin)
        .arg("verify")
        .arg(&path)
        .arg("--json")
        .output()
        .map_err(|e| format!("启动 receiptvet 验证程序失败：{}（{e}）", bin.display()))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let verify = serde_json::from_str::<serde_json::Value>(stdout.trim()).ok();
    // For display only; the verdict above comes from the CLI, never
    // from this parse. A receipt that does not parse still shows the
    // verifier's answer.
    let receipt = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
    Ok(VerifyResult {
        path,
        stdout,
        stderr,
        exit_code: output.status.code(),
        verify,
        receipt,
    })
}

#[tauri::command]
async fn verify_receipt(path: String) -> Result<VerifyResult, String> {
    tauri::async_runtime::spawn_blocking(move || verify_blocking(path))
        .await
        .map_err(|e| format!("验证任务意外中断：{e}"))?
}

/// Generate the built-in sample receipt (sidecar `demo`) into a temp
/// dir and verify it, so first-time users see a real receipt at once.
#[tauri::command]
async fn demo_receipt() -> Result<VerifyResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let bin = resolve_sidecar()?;
        let dir = std::env::temp_dir().join(format!("receiptvet-app-demo-{}", std::process::id()));
        let out = Command::new(&bin)
            .arg("demo")
            .arg("--out")
            .arg(&dir)
            .arg("--force")
            .arg("--json")
            .output()
            .map_err(|e| format!("生成样例回执失败：{e}"))?;
        if !out.status.success() {
            return Err(format!(
                "生成样例回执失败：{}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        verify_blocking(dir.join("receipt.json").to_string_lossy().into_owned())
    })
    .await
    .map_err(|e| format!("样例任务意外中断：{e}"))?
}

#[tauri::command]
async fn pick_file(app: tauri::AppHandle) -> Result<Option<String>, String> {
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app.dialog()
            .file()
            .set_title("选一张回执 receipt.json")
            .add_filter("回执 JSON", &["json"])
            .blocking_pick_file()
    })
    .await
    .map_err(|e| format!("打开选文件窗口失败：{e}"))?;
    match picked {
        Some(tauri_plugin_dialog::FilePath::Path(p)) => Ok(Some(p.to_string_lossy().into_owned())),
        Some(tauri_plugin_dialog::FilePath::Url(u)) => {
            Err(format!("选到的是链接而不是本地文件：{u}"))
        }
        None => Ok(None),
    }
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            verify_receipt,
            demo_receipt,
            pick_file
        ])
        .on_window_event(|window, event| {
            if let WindowEvent::DragDrop(drag) = event {
                match drag {
                    DragDropEvent::Enter { .. } | DragDropEvent::Over { .. } => {
                        let _ = window.emit("receiptvet://drag-state", true);
                    }
                    DragDropEvent::Leave => {
                        let _ = window.emit("receiptvet://drag-state", false);
                    }
                    DragDropEvent::Drop { paths, .. } => {
                        let _ = window.emit("receiptvet://drag-state", false);
                        let paths: Vec<String> = paths
                            .iter()
                            .map(|p| p.to_string_lossy().into_owned())
                            .collect();
                        if !paths.is_empty() {
                            let _ = window.emit("receiptvet://file-dropped", paths);
                        }
                    }
                    _ => {}
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running receiptvet app");
}
