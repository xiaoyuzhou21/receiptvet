use std::io::Write;
use std::process::{Command, Stdio};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_receiptvet"))
}

fn scratch(tag: &str) -> std::path::PathBuf {
    let dir = std::env::current_dir()
        .unwrap()
        .join(format!("target/receiptvet-it-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn demo_then_verify_and_tamper_is_caught() {
    let dir = scratch("demo");
    let out = dir.join("demo");
    let status = bin()
        .args(["demo", "--out", out.to_str().unwrap(), "--json"])
        .status()
        .unwrap();
    assert!(status.success());
    let receipt = out.join("receipt.json");
    // Status is complete_with_warnings (semantic_unverified), so verify
    // passes the ledger but exits 1: read the receipt first.
    let status = bin()
        .args(["verify", receipt.to_str().unwrap(), "--json"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));
    // Tamper with coverage: digest + status derivation must catch it.
    let text = std::fs::read_to_string(&receipt).unwrap();
    let tampered = text.replace("\"examined\": 5", "\"examined\": 4");
    assert_ne!(text, tampered);
    std::fs::write(&receipt, tampered).unwrap();
    let status = bin()
        .args(["verify", receipt.to_str().unwrap(), "--json"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(4));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn seal_refuses_declared_complete_over_partial_ledger() {
    let dir = scratch("seal");
    let draft = dir.join("draft.json");
    std::fs::write(
        &draft,
        r#"{"schema_version":"receipt/1","producer":{"name":"t","version":"1"},
            "operation":"check","status":"complete","inputs":[],"options":{},
            "coverage":{"scope":{"unit":"entries","examined":4,"total":10},
              "checks_run":[],"checks_skipped":[]},
            "uncovered":[{"area":"rest","reason":"sampled","risk":"high","next_step":"check all"}],
            "findings":[],"losses":[],
            "outputs":[{"name":"o.json","bytes":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}],
            "reconciliation":[{"equation":"in = out + excluded + errored","in":10,"out":4,"excluded":6,"errored":0}]}"#,
    )
    .unwrap();
    let status = bin()
        .args(["seal", draft.to_str().unwrap(), "--json"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(4));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn run_streams_and_chains() {
    let mut child = bin()
        .args(["run", "--no-cache"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(
            b"{\"id\":\"a\",\"tool\":\"echo\",\"args\":{\"text\":\"hi\"}}\n{\"id\":\"b\",\"tool\":\"sum\",\"args\":{\"numbers\":[1,2]},\"depends_on\":\"a\"}\n",
        )
        .unwrap();
    let out = child.wait_with_output().unwrap();
    // complete_with_warnings: semantic_unverified is always registered.
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("\"type\":\"run_start\""));
    assert!(stdout.contains("\"type\":\"run_receipt\""));
    assert!(stdout.contains("receipt_chain_head"));
}

#[test]
fn mcp_roundtrip() {
    let mut child = bin()
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let requests = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\"}}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"receipt_tools\",\"arguments\":{}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"ping\"}\n"
    );
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(requests.as_bytes())
        .unwrap();
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("receipt_seal"));
    assert!(stdout.contains("analyze_file"));
    assert_eq!(stdout.lines().count(), 4);
}

#[test]
fn chinese_default_and_english_switch() {
    // Default (no flag, no locale) is Chinese, whatever the CI locale is.
    let out = bin()
        .arg("--help")
        .env_remove("LANG")
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("RECEIPTVET_LANG")
        .output()
        .unwrap();
    assert!(String::from_utf8(out.stdout).unwrap().contains("用法"));
    let out = bin().args(["--lang", "en", "--help"]).output().unwrap();
    assert!(String::from_utf8(out.stdout).unwrap().contains("USAGE"));
    let out = bin()
        .arg("--help")
        .env("LANG", "en_US.UTF-8")
        .env_remove("LC_ALL")
        .env_remove("RECEIPTVET_LANG")
        .output()
        .unwrap();
    assert!(String::from_utf8(out.stdout).unwrap().contains("USAGE"));
}
