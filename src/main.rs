//! receiptvet CLI. Chinese by default, `--lang en` for English,
//! locale (LC_ALL/LANG) honored in between. Exit codes:
//! 0 complete · 1 read-the-receipt-first (warnings/partial/triaged) ·
//! 2 usage/IO · 3 failed · 4 verification or ledger invalid.

#![forbid(unsafe_code)]

use receiptvet::cache::Cache;
use receiptvet::i18n::{detect, parse_lang, Lang};
use receiptvet::json::{parse, Value};
use receiptvet::receipt::{exit_code_for, seal_receipt, verify_receipt};
use receiptvet::run::{run_calls, RunConfig};
use receiptvet::sha256::sha256_file;
use receiptvet::taint::{authorization_receipt, authorize, parse_args, Policy, Verdict};
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

struct Global {
    lang: Lang,
    json: bool,
    rest: Vec<String>,
}

fn extract_global(argv: &[String]) -> Result<Global, String> {
    let mut lang_flag: Option<Lang> = None;
    let mut json = false;
    let mut rest = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--lang" {
            i += 1;
            let v = argv.get(i).ok_or("--lang needs a value (zh|en)")?;
            lang_flag =
                Some(parse_lang(v).ok_or_else(|| format!("unsupported --lang '{v}' (zh|en)"))?);
        } else if let Some(v) = a.strip_prefix("--lang=") {
            lang_flag =
                Some(parse_lang(v).ok_or_else(|| format!("unsupported --lang '{v}' (zh|en)"))?);
        } else if a == "--json" {
            json = true;
        } else {
            rest.push(a.clone());
        }
        i += 1;
    }
    Ok(Global {
        lang: detect(lang_flag),
        json,
        rest,
    })
}

fn help(lang: Lang) -> String {
    match lang {
        Lang::Zh => format!(
            "receiptvet {v} — 确定性回执层：状态由账目推导、未覆盖必填、结论可机读；污点来源决定工具参数能否执行\n\n\
             用法:\n  \
             receiptvet seal <draft.json|-> [--out FILE]        封印回执草稿（推导状态+claims+摘要）\n  \
             receiptvet verify <receipt.json> [--check-files DIR] [--prev FILE]\n  \
             receiptvet run [--input FILE] [--cache-dir DIR] [--no-cache] [--receipt FILE]\n  \
             receiptvet authorize <call.json|-> [--policy FILE] [--receipt FILE]  污点来源授权（taint/1）\n  \
             receiptvet demo [--out DIR] [--force]              生成样例并冷/热各跑一遍+校验\n  \
             receiptvet view <receipt.json> [--out FILE.html]   生成单文件 HTML 回执查看页\n  \
             receiptvet tools                                   列出内置确定性工具\n  \
             receiptvet cache stats|prune [--cache-dir DIR] [--max-entries N]\n  \
             receiptvet schema [taint]                          打印 receipt/1 / taint/1 结构说明\n  \
             receiptvet mcp                                     MCP 服务（stdio）\n\n\
             全局: --lang zh|en（默认中文，跟随 locale）  --json  --version  --help\n\
             退出码: 0 完整 · 1 先读回执（警告/部分/仅分诊）· 2 用法/IO · 3 失败 · 4 校验不通过\n\
             run 从 stdin 或 --input 读 JSONL 工具调用，逐行流式输出事件；\n\
             内容寻址缓存让重复调用跳过执行但不跳过账本。\n\
             run --require-labels 或 --policy FILE 开启 taint/1 事前授权：\n\
             每参数带来源标签（labels 字段），敏感参数须 trusted/user，\n\
             不可信派生直接拒绝、llm/tool 派生需背书，判定入账并入哈希链。\n\
             authorize 退出码: 0 放行 · 1 需背书 · 3 拒绝 · 4 输入/策略不合法。",
            v = receiptvet::VERSION
        ),
        Lang::En => format!(
            "receiptvet {v} — deterministic receipt layer: status derived from accounts, mandatory uncovered, machine-readable claims; provenance decides whether tool args may execute\n\n\
             USAGE:\n  \
             receiptvet seal <draft.json|-> [--out FILE]        Seal a draft ledger (derive status + claims + digest)\n  \
             receiptvet verify <receipt.json> [--check-files DIR] [--prev FILE]\n  \
             receiptvet run [--input FILE] [--cache-dir DIR] [--no-cache] [--receipt FILE]\n  \
             receiptvet authorize <call.json|-> [--policy FILE] [--receipt FILE]  污点来源授权（taint/1）\n  \
             receiptvet demo [--out DIR] [--force]              Sample workload, cold+hot run, verify\n  \
             receiptvet view <receipt.json> [--out FILE.html]   Standalone HTML receipt viewer\n  \
             receiptvet tools                                   List built-in deterministic tools\n  \
             receiptvet cache stats|prune [--cache-dir DIR] [--max-entries N]\n  \
             receiptvet schema [taint]                          Print the receipt/1 / taint/1 structure\n  \
             receiptvet mcp                                     MCP server (stdio)\n\n\
             Global: --lang zh|en (Chinese default, locale honored)  --json  --version  --help\n\
             Exit codes: 0 complete · 1 read the receipt first · 2 usage/IO · 3 failed · 4 verification failed\n\
             run reads JSONL tool calls from stdin or --input and streams events;\n\
             the content-addressed cache skips execution, never the ledger.\n\
             run --require-labels or --policy FILE enables taint/1 pre-authorization:\n\
             each arg carries a provenance label (labels field), sensitive args\n\
             require trusted/user, untrusted-derived denies, llm/tool asks;\n\
             decisions enter the ledger and the hash chain.\n\
             authorize exit codes: 0 allow, 1 ask, 3 deny, 4 invalid input/policy.",
            v = receiptvet::VERSION
        ),
    }
}

fn read_input(path: &str) -> Result<String, String> {
    if path == "-" {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| e.to_string())?;
        Ok(s)
    } else {
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
    }
}

fn opt_value(args: &[String], name: &str) -> Result<Option<String>, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            return args
                .get(i + 1)
                .cloned()
                .map(Some)
                .ok_or_else(|| format!("{name} needs a value"));
        }
        if let Some(v) = args[i].strip_prefix(&format!("{name}=")) {
            return Ok(Some(v.to_string()));
        }
        i += 1;
    }
    Ok(None)
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn positional(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.starts_with("--") {
            if !a.contains('=')
                && matches!(
                    a.as_str(),
                    "--out"
                        | "--input"
                        | "--cache-dir"
                        | "--receipt"
                        | "--check-files"
                        | "--prev"
                        | "--max-entries"
                        | "--prev-digest"
                        | "--policy"
                )
            {
                i += 1; // skip its value too
            }
        } else {
            out.push(a.clone());
        }
        i += 1;
    }
    out
}

fn print_problems(lang: Lang, problems: &[String], json: bool) {
    if json {
        let v = Value::obj(vec![
            ("ok", Value::Bool(false)),
            (
                "problems",
                Value::Arr(problems.iter().map(|p| Value::s(p)).collect()),
            ),
        ]);
        println!("{}", v.to_canonical());
    } else {
        eprintln!("{}", lang.pick("校验不通过：", "Verification failed:"));
        for p in problems {
            eprintln!("  - {p}");
        }
    }
}

fn cmd_seal(g: &Global, args: &[String]) -> i32 {
    let pos = positional(args);
    let Some(input) = pos.first() else {
        eprintln!(
            "{}",
            g.lang.pick(
                "用法: receiptvet seal <draft.json|-> [--out FILE]",
                "Usage: receiptvet seal <draft.json|-> [--out FILE]"
            )
        );
        return 2;
    };
    let text = match read_input(input) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let draft = match parse(&text) {
        Ok(v) => v,
        Err(e) => {
            print_problems(g.lang, &[format!("invalid JSON: {e}")], g.json);
            return 4;
        }
    };
    match seal_receipt(&draft) {
        Ok(sealed) => {
            let status = sealed
                .get("status")
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .to_string();
            match opt_value(args, "--out") {
                Ok(Some(out)) => {
                    if let Err(e) = std::fs::write(&out, sealed.to_pretty()) {
                        eprintln!("{out}: {e}");
                        return 2;
                    }
                    if g.json {
                        println!(
                            "{}",
                            Value::obj(vec![
                                ("ok", Value::Bool(true)),
                                ("status", Value::s(&status)),
                                ("out", Value::s(&out)),
                                (
                                    "receipt_digest",
                                    sealed
                                        .get("integrity")
                                        .and_then(|i| i.get("receipt_digest"))
                                        .cloned()
                                        .unwrap_or(Value::Null),
                                ),
                            ])
                            .to_canonical()
                        );
                    } else {
                        println!(
                            "{}",
                            match g.lang {
                                Lang::Zh => format!("已封印：状态 {status}（由账目推导）→ {out}"),
                                Lang::En => format!(
                                    "Sealed: status {status} (derived from the ledger) -> {out}"
                                ),
                            }
                        );
                    }
                }
                Ok(None) => print!("{}", sealed.to_pretty()),
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            }
            exit_code_for(&status)
        }
        Err(problems) => {
            print_problems(g.lang, &problems, g.json);
            4
        }
    }
}

fn cmd_verify(g: &Global, args: &[String]) -> i32 {
    let pos = positional(args);
    let Some(input) = pos.first() else {
        eprintln!(
            "{}",
            g.lang.pick(
                "用法: receiptvet verify <receipt.json> [--check-files DIR] [--prev FILE]",
                "Usage: receiptvet verify <receipt.json> [--check-files DIR] [--prev FILE]"
            )
        );
        return 2;
    };
    let text = match read_input(input) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let receipt = match parse(&text) {
        Ok(v) => v,
        Err(e) => {
            print_problems(g.lang, &[format!("invalid JSON: {e}")], g.json);
            return 4;
        }
    };
    let (mut problems, derived) = verify_receipt(&receipt);

    if let Ok(Some(dir)) = opt_value(args, "--check-files") {
        for section in ["inputs", "outputs"] {
            if let Some(items) = receipt.get(section).and_then(|v| v.as_arr()) {
                for item in items {
                    let name = item.get("name").and_then(|n| n.as_str()).unwrap_or("");
                    let path = Path::new(&dir).join(name);
                    match sha256_file(&path) {
                        Ok((digest, bytes)) => {
                            if item.get("sha256").and_then(|s| s.as_str()) != Some(digest.as_str())
                            {
                                problems.push(format!(
                                    "{section} {name}: sha256 mismatch (file changed since the receipt was sealed)"
                                ));
                            }
                            if item.get("bytes").and_then(|b| b.as_u64()) != Some(bytes) {
                                problems.push(format!("{section} {name}: byte count mismatch"));
                            }
                        }
                        Err(e) => problems.push(format!(
                            "{section} {name}: cannot read {}: {e}",
                            path.display()
                        )),
                    }
                }
            }
        }
    }
    if let Ok(Some(prev_path)) = opt_value(args, "--prev") {
        match read_input(&prev_path).and_then(|t| parse(&t)) {
            Ok(prev) => {
                let prev_digest = prev
                    .get("integrity")
                    .and_then(|i| i.get("receipt_digest"))
                    .and_then(|d| d.as_str())
                    .unwrap_or("");
                let declared = receipt
                    .get("integrity")
                    .and_then(|i| i.get("prev_receipt_digest"))
                    .and_then(|d| d.as_str())
                    .unwrap_or("");
                if declared != prev_digest {
                    problems.push(
                        "integrity.prev_receipt_digest does not match the previous receipt (chain broken)"
                            .into(),
                    );
                }
                let (prev_problems, _) = verify_receipt(&prev);
                if !prev_problems.is_empty() {
                    problems.push(format!(
                        "previous receipt itself fails verification: {}",
                        prev_problems.join("; ")
                    ));
                }
            }
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        }
    }

    if problems.is_empty() {
        if g.json {
            println!(
                "{}",
                Value::obj(vec![
                    ("ok", Value::Bool(true)),
                    ("status", Value::s(&derived)),
                    (
                        "receipt_digest",
                        receipt
                            .get("integrity")
                            .and_then(|i| i.get("receipt_digest"))
                            .cloned()
                            .unwrap_or(Value::Null),
                    ),
                ])
                .to_canonical()
            );
        } else {
            println!(
                "{}",
                match g.lang {
                    Lang::Zh => format!("校验通过：状态 {derived} 与账目推导一致，摘要可复算。"),
                    Lang::En => format!("Verified: status {derived} matches the ledger derivation; digest recomputes."),
                }
            );
            if derived != "complete" {
                println!(
                    "{}",
                    g.lang.pick(
                        "注意：状态不是 complete，使用产物前先读 uncovered 与 claims.forbidden。",
                        "Note: status is not complete; read uncovered and claims.forbidden before using outputs."
                    )
                );
            }
        }
        exit_code_for(&derived)
    } else {
        print_problems(g.lang, &problems, g.json);
        4
    }
}

fn cmd_run(g: &Global, args: &[String]) -> i32 {
    let input = match opt_value(args, "--input") {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let lines: Vec<String> = match &input {
        Some(path) => match std::fs::read_to_string(path) {
            Ok(text) => text.lines().map(|l| l.to_string()).collect(),
            Err(e) => {
                eprintln!("{path}: {e}");
                return 2;
            }
        },
        None => {
            let stdin = std::io::stdin();
            let mut out = Vec::new();
            for line in stdin.lock().lines() {
                match line {
                    Ok(l) => out.push(l),
                    Err(e) => {
                        eprintln!("stdin: {e}");
                        return 2;
                    }
                }
            }
            out
        }
    };
    let mut requests: Vec<Value> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match parse(line) {
            Ok(v) => requests.push(v),
            Err(e) => {
                // A malformed line becomes an error call in the ledger,
                // not a silent skip.
                requests.push(Value::obj(vec![
                    ("id", Value::s(&format!("line{}", i + 1))),
                    ("tool", Value::s("__bad_json__")),
                    ("args", Value::obj(vec![("error", Value::s(&e))])),
                ]));
            }
        }
    }
    let no_cache = has_flag(args, "--no-cache");
    let cache_dir = if no_cache {
        None
    } else {
        Some(
            opt_value(args, "--cache-dir")
                .ok()
                .flatten()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(".receiptvet-cache")),
        )
    };
    let prev = opt_value(args, "--prev-digest").ok().flatten();
    let policy = match load_policy(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return 4;
        }
    };
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let outcome = run_calls(
        &requests,
        &RunConfig {
            cache_dir,
            prev_receipt_digest: prev,
            policy,
        },
        &mut |event| {
            let _ = writeln!(lock, "{}", event.to_canonical());
            let _ = lock.flush();
        },
    );
    if let Ok(Some(receipt_path)) = opt_value(args, "--receipt") {
        if let Err(e) = std::fs::write(&receipt_path, outcome.receipt.to_pretty()) {
            eprintln!("{receipt_path}: {e}");
            return 2;
        }
    }
    eprintln!(
        "{}",
        match g.lang {
            Lang::Zh => format!(
                "完成：{} 次调用，成功 {}，错误 {}，跳过 {}，授权拒绝 {}，需背书 {}；缓存命中 {} / 未命中 {}；状态 {}（由账目推导）",
                outcome.total, outcome.ok, outcome.errors, outcome.skipped, outcome.denied,
                outcome.ask, outcome.hits, outcome.misses, outcome.status
            ),
            Lang::En => format!(
                "Done: {} calls, {} ok, {} errors, {} skipped, {} denied, {} ask; cache {} hits / {} misses; status {} (derived)",
                outcome.total, outcome.ok, outcome.errors, outcome.skipped, outcome.denied,
                outcome.ask, outcome.hits, outcome.misses, outcome.status
            ),
        }
    );
    outcome.exit_code
}

/// --policy FILE merges over the built-in taint policy;
/// --require-labels alone enables the built-in policy.
fn load_policy(args: &[String]) -> Result<Option<Policy>, String> {
    match opt_value(args, "--policy")? {
        Some(path) => {
            let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
            let doc = parse(&text).map_err(|e| format!("{path}: invalid JSON: {e}"))?;
            Ok(Some(Policy::from_json(&doc)?))
        }
        None => Ok(if has_flag(args, "--require-labels") {
            Some(Policy::builtin())
        } else {
            None
        }),
    }
}

fn cmd_authorize(g: &Global, args: &[String]) -> i32 {
    let pos = positional(args);
    let Some(input) = pos.first() else {
        eprintln!(
            "{}",
            g.lang.pick(
                "用法: receiptvet authorize <call.json|-> [--policy FILE] [--receipt FILE] [--prev-digest HEX]",
                "Usage: receiptvet authorize <call.json|-> [--policy FILE] [--receipt FILE] [--prev-digest HEX]"
            )
        );
        return 2;
    };
    let text = match read_input(input) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let doc = match parse(&text) {
        Ok(v) => v,
        Err(e) => {
            print_problems(g.lang, &[format!("invalid JSON: {e}")], g.json);
            return 4;
        }
    };
    let policy = match load_policy(args) {
        Ok(Some(p)) => p,
        Ok(None) => Policy::builtin(),
        Err(e) => {
            print_problems(g.lang, &[e], g.json);
            return 4;
        }
    };
    // Single call {"tool":..,"args":{..}} or batch {"calls":[...]}.
    let calls: Vec<Value> = match doc.get("calls").and_then(|c| c.as_arr()) {
        Some(list) => list.clone(),
        None => vec![doc.clone()],
    };
    if calls.is_empty() {
        print_problems(g.lang, &["no calls to authorize".to_string()], g.json);
        return 4;
    }
    let mut decisions = Vec::new();
    for call in &calls {
        if let Value::Obj(map) = call {
            if let Some(bad) = map
                .keys()
                .find(|k| !matches!(k.as_str(), "tool" | "args" | "labels" | "id"))
            {
                print_problems(
                    g.lang,
                    &[format!("call: unknown field '{bad}' (fail closed)")],
                    g.json,
                );
                return 4;
            }
        }
        let Some(tool) = call.get("tool").and_then(|t| t.as_str()) else {
            print_problems(g.lang, &["call.tool: missing string".to_string()], g.json);
            return 4;
        };
        let empty = Value::obj(vec![]);
        let call_args = call.get("args").unwrap_or(&empty);
        // args may carry $label wrappers, or plain args + labels map.
        let labeled = if call.get("labels").is_some() {
            receiptvet::taint::parse_label_map(call.get("labels").unwrap(), call_args)
        } else {
            parse_args(call_args)
        };
        match labeled {
            Ok(labeled) => decisions.push(authorize(&policy, tool, &labeled)),
            Err(e) => {
                print_problems(g.lang, &[e], g.json);
                return 4;
            }
        }
    }
    let worst = if decisions.iter().any(|d| d.verdict == Verdict::Deny) {
        Verdict::Deny
    } else if decisions.iter().any(|d| d.verdict == Verdict::Ask) {
        Verdict::Ask
    } else {
        Verdict::Allow
    };
    let mut receipt_json: Option<Value> = None;
    if let Ok(Some(receipt_path)) = opt_value(args, "--receipt") {
        let prev = opt_value(args, "--prev-digest").ok().flatten();
        let input_name = if input == "-" {
            "call.json".to_string()
        } else {
            Path::new(input)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("call.json")
                .to_string()
        };
        match authorization_receipt(
            &decisions,
            &policy,
            &input_name,
            text.as_bytes(),
            prev.as_deref(),
        ) {
            Ok(receipt) => {
                if let Err(e) = std::fs::write(&receipt_path, receipt.to_pretty()) {
                    eprintln!("{receipt_path}: {e}");
                    return 2;
                }
                receipt_json = Some(receipt);
            }
            Err(problems) => {
                print_problems(g.lang, &problems, g.json);
                return 4;
            }
        }
    }
    if g.json {
        let mut pairs: Vec<(&str, Value)> = vec![
            ("ok", Value::Bool(worst == Verdict::Allow)),
            ("verdict", Value::s(worst.name())),
            (
                "decisions",
                Value::Arr(decisions.iter().map(|d| d.to_record()).collect()),
            ),
            ("policy_sha256", Value::s(&policy.digest())),
        ];
        if let Some(receipt) = &receipt_json {
            pairs.push((
                "receipt_status",
                receipt.get("status").cloned().unwrap_or(Value::Null),
            ));
            pairs.push((
                "receipt_digest",
                receipt
                    .get("integrity")
                    .and_then(|i| i.get("receipt_digest"))
                    .cloned()
                    .unwrap_or(Value::Null),
            ));
        }
        println!("{}", Value::obj(pairs).to_canonical());
    } else {
        for d in &decisions {
            println!("{}", d.explain(g.lang == Lang::Zh));
        }
        if receipt_json.is_some() {
            println!(
                "{}",
                g.lang.pick(
                    "授权判定已入账 receipt/1（detail.authorization，值只记摘要）。",
                    "Decisions recorded in receipt/1 (detail.authorization; values as digests only)."
                )
            );
        }
    }
    match worst {
        Verdict::Allow => 0,
        Verdict::Ask => 1,
        Verdict::Deny => 3,
    }
}

fn cmd_demo(g: &Global, args: &[String]) -> i32 {
    let out_dir = opt_value(args, "--out")
        .ok()
        .flatten()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("receiptvet-demo"));
    if out_dir.exists() && !has_flag(args, "--force") {
        let non_empty = std::fs::read_dir(&out_dir)
            .map(|mut d| d.next().is_some())
            .unwrap_or(false);
        if non_empty {
            eprintln!(
                "{}",
                match g.lang {
                    Lang::Zh => format!(
                        "{} 已存在且非空；换个 --out 或加 --force",
                        out_dir.display()
                    ),
                    Lang::En => format!(
                        "{} exists and is not empty; pick another --out or pass --force",
                        out_dir.display()
                    ),
                }
            );
            return 2;
        }
    }
    let sample_dir = out_dir.join("samples");
    if let Err(e) = std::fs::create_dir_all(&sample_dir) {
        eprintln!("{}: {e}", sample_dir.display());
        return 2;
    }
    // Deterministic sample corpus (LCG, same bytes on any machine).
    let mut state: u64 = 0x853c49e6748fea9b;
    let mut next = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as u32
    };
    let mut requests: Vec<Value> = Vec::new();
    for f in 0..4 {
        let mut text = String::new();
        while text.len() < 32768 {
            let words = 6 + (next() % 10) as usize;
            for w in 0..words {
                if w > 0 {
                    text.push(' ');
                }
                text.push_str(&format!("w{:04}", next() % 512));
            }
            text.push('\n');
        }
        let path = sample_dir.join(format!("corpus-{f:02}.txt"));
        if let Err(e) = std::fs::write(&path, &text) {
            eprintln!("{}: {e}", path.display());
            return 2;
        }
        requests.push(Value::obj(vec![
            ("id", Value::s(&format!("a{f}"))),
            ("tool", Value::s("analyze_file")),
            (
                "args",
                Value::obj(vec![("path", Value::s(&path.display().to_string()))]),
            ),
        ]));
    }
    requests.push(Value::obj(vec![
        ("id", Value::s("total")),
        ("tool", Value::s("sum")),
        (
            "args",
            Value::obj(vec![(
                "numbers",
                Value::Arr(vec![Value::i(1), Value::i(2), Value::i(3)]),
            )]),
        ),
        ("depends_on", Value::s("a0")),
    ]));
    let cache_dir = out_dir.join("cache");
    let cold = run_calls(
        &requests,
        &RunConfig {
            cache_dir: Some(cache_dir.clone()),
            prev_receipt_digest: None,
            policy: None,
        },
        &mut |_| {},
    );
    let hot = run_calls(
        &requests,
        &RunConfig {
            cache_dir: Some(cache_dir),
            prev_receipt_digest: None,
            policy: None,
        },
        &mut |_| {},
    );
    let receipt_path = out_dir.join("receipt.json");
    let html_path = out_dir.join("receipt.html");
    if let Err(e) = std::fs::write(&receipt_path, hot.receipt.to_pretty()) {
        eprintln!("{}: {e}", receipt_path.display());
        return 2;
    }
    let _ = std::fs::write(
        &html_path,
        receiptvet::view::render_html(&hot.receipt, g.lang),
    );
    let (problems, _) = verify_receipt(&hot.receipt);
    // Outputs + chain head must agree cold vs hot; the sealed receipts
    // legitimately differ in cache accounting (hit vs miss is ledger).
    let identical = cold.chain_head == hot.chain_head
        && cold.receipt.get("outputs") == hot.receipt.get("outputs")
        && cold.status == hot.status;
    if g.json {
        println!(
            "{}",
            Value::obj(vec![
                ("ok", Value::Bool(problems.is_empty() && identical)),
                ("status", Value::s(&hot.status)),
                ("cold_misses", Value::u(cold.misses)),
                ("hot_hits", Value::u(hot.hits)),
                (
                    "outputs_and_chain_identical_cold_hot",
                    Value::Bool(identical)
                ),
                ("receipt", Value::s(&receipt_path.display().to_string())),
                ("html", Value::s(&html_path.display().to_string())),
            ])
            .to_canonical()
        );
    } else {
        match g.lang {
            Lang::Zh => {
                println!("演示完成 → {}", out_dir.display());
                println!("  冷跑：{} 次未命中（真执行扫描）", cold.misses);
                println!("  热跑：{} 次命中（跳过扫描，只付读文件+哈希）", hot.hits);
                println!(
                    "  冷/热输出与回执链头一致：{}；回执校验：{}（回执本体因缓存账目不同而不同，这是账本的一部分）",
                    if identical { "是" } else { "否" },
                    if problems.is_empty() {
                        "通过"
                    } else {
                        "不通过"
                    }
                );
                println!(
                    "  状态 {}（semantic_unverified 已登记，所以不是 complete）",
                    hot.status
                );
                println!(
                    "  回执：{}；查看页：{}",
                    receipt_path.display(),
                    html_path.display()
                );
            }
            Lang::En => {
                println!("Demo done -> {}", out_dir.display());
                println!("  Cold: {} misses (real scans executed)", cold.misses);
                println!("  Hot:  {} hits (scans skipped; read+hash only)", hot.hits);
                println!(
                    "  Cold/hot outputs and chain head identical: {}; verification: {} (receipts differ in cache accounting, which is part of the ledger)",
                    if identical { "yes" } else { "no" },
                    if problems.is_empty() {
                        "passed"
                    } else {
                        "FAILED"
                    }
                );
                println!(
                    "  Status {} (semantic_unverified is registered, so not complete)",
                    hot.status
                );
                println!(
                    "  Receipt: {}; viewer: {}",
                    receipt_path.display(),
                    html_path.display()
                );
            }
        }
    }
    if problems.is_empty() && identical {
        0
    } else {
        4
    }
}

fn cmd_view(g: &Global, args: &[String]) -> i32 {
    let pos = positional(args);
    let Some(input) = pos.first() else {
        eprintln!(
            "{}",
            g.lang.pick(
                "用法: receiptvet view <receipt.json> [--out FILE.html]",
                "Usage: receiptvet view <receipt.json> [--out FILE.html]"
            )
        );
        return 2;
    };
    let text = match read_input(input) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let receipt = match parse(&text) {
        Ok(v) => v,
        Err(e) => {
            print_problems(g.lang, &[format!("invalid JSON: {e}")], g.json);
            return 4;
        }
    };
    let (problems, _) = verify_receipt(&receipt);
    let html = receiptvet::view::render_html(&receipt, g.lang);
    match opt_value(args, "--out") {
        Ok(Some(out)) => {
            if let Err(e) = std::fs::write(&out, html) {
                eprintln!("{out}: {e}");
                return 2;
            }
            if !problems.is_empty() {
                eprintln!(
                    "{}",
                    g.lang.pick(
                        "警告：这张回执校验不通过，查看页照常生成但不要信任其结论。",
                        "Warning: this receipt fails verification; viewer generated, do not trust its claims."
                    )
                );
            }
            println!(
                "{}",
                match g.lang {
                    Lang::Zh => format!("已生成查看页 → {out}"),
                    Lang::En => format!("Viewer written -> {out}"),
                }
            );
        }
        _ => print!("{html}"),
    }
    if problems.is_empty() {
        0
    } else {
        4
    }
}

fn cmd_tools(g: &Global) -> i32 {
    if g.json {
        let v = Value::obj(vec![(
            "tools",
            Value::Arr(
                receiptvet::tools::TOOLS
                    .iter()
                    .map(|t| {
                        Value::obj(vec![
                            ("name", Value::s(t.name)),
                            ("version", Value::s(t.version)),
                            ("file_arg", Value::Bool(t.file_arg)),
                            ("effect", Value::s("read_only")),
                            ("cacheable", Value::Bool(true)),
                            (
                                "description",
                                Value::s(match g.lang {
                                    Lang::Zh => t.description_zh,
                                    Lang::En => t.description_en,
                                }),
                            ),
                        ])
                    })
                    .collect(),
            ),
        )]);
        println!("{}", v.to_canonical());
    } else {
        for t in receiptvet::tools::TOOLS {
            println!(
                "{:<16} v{}  {}",
                t.name,
                t.version,
                match g.lang {
                    Lang::Zh => t.description_zh,
                    Lang::En => t.description_en,
                }
            );
        }
    }
    0
}

fn cmd_cache(g: &Global, args: &[String]) -> i32 {
    let pos = positional(args);
    let action = pos.first().map(|s| s.as_str()).unwrap_or("stats");
    let dir = opt_value(args, "--cache-dir")
        .ok()
        .flatten()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(".receiptvet-cache"));
    let cache = Cache::new(Some(dir.clone()));
    match action {
        "stats" => {
            let s = cache.stats();
            if g.json {
                println!(
                    "{}",
                    Value::obj(vec![
                        ("cache_dir", Value::s(&dir.display().to_string())),
                        ("entries", Value::u(s.entries)),
                        ("bytes", Value::u(s.bytes)),
                        ("corrupt", Value::u(s.corrupt)),
                    ])
                    .to_canonical()
                );
            } else {
                println!(
                    "{}",
                    match g.lang {
                        Lang::Zh => format!(
                            "缓存 {}：{} 条目，{} 字节，损坏 {}（损坏条目会被当作未命中重算自愈）",
                            dir.display(), s.entries, s.bytes, s.corrupt
                        ),
                        Lang::En => format!(
                            "Cache {}: {} entries, {} bytes, {} corrupt (corrupt entries self-heal as misses)",
                            dir.display(), s.entries, s.bytes, s.corrupt
                        ),
                    }
                );
            }
            0
        }
        "prune" => {
            let max = opt_value(args, "--max-entries")
                .ok()
                .flatten()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(10000);
            match cache.prune(max) {
                Ok(removed) => {
                    println!(
                        "{}",
                        match g.lang {
                            Lang::Zh => format!("已淘汰 {removed} 条最旧缓存（上限 {max}）"),
                            Lang::En => format!("Pruned {removed} oldest entries (cap {max})"),
                        }
                    );
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    2
                }
            }
        }
        other => {
            eprintln!(
                "{}",
                match g.lang {
                    Lang::Zh => format!("未知 cache 子命令 '{other}'（stats|prune）"),
                    Lang::En => format!("Unknown cache subcommand '{other}' (stats|prune)"),
                }
            );
            2
        }
    }
}

fn cmd_schema(args: &[String]) -> i32 {
    if args.first().map(|s| s.as_str()) == Some("taint") {
        let schema = parse(
            r#"{
          "schema": "taint/1",
          "trust_order": ["untrusted-web", "llm", "tool", "trusted", "user"],
          "labelled_arg": {"value": "any JSON", "$label": {"trust": "one of trust_order", "origin": "string?", "origins": ["trust:detail?"], "via": ["propagation steps?"], "endorsed_by": "user|trusted?", "endorse_note": "string?"}},
          "bare_arg": "unlabelled values are rejected fail-closed when authorization is on",
          "propagation": "weakest input wins; llm derivation caps at llm and never above its input; extraction inherits the container label",
          "endorsement": "only user/trusted may raise trust, recorded in via; allowlist exact match raises to trusted",
          "policy": {"schema": "taint-policy/1", "tools": {"<tool>": {"<arg>": "min trust | {min, optional}"}}},
          "decision": {"schema": "taint/1", "tool": "string", "verdict": "allow|ask|deny", "args": [{"arg": "string", "verdict": "allow|ask|deny", "code": "stable reason code", "required": "trust|null", "actual": "trust|null", "label": {"trust": "trust", "value_sha256": "hex64 (raw values never enter the ledger)", "origins": ["trust:detail"], "via": ["steps"]}}]},
          "verdicts": {"allow": "every arg meets its minimum", "ask": "llm/tool-derived below requirement; user endorsement can upgrade", "deny": "untrusted-derived below requirement, unknown tool/arg, unlabelled, or missing required arg (fail closed)"},
          "receipt_bite": "decisions land in receipt/1 detail.authorization, bind into the run hash chain, and drive findings/uncovered/reconciliation"
        }"#,
        )
        .expect("built-in taint schema parses");
        print!("{}", schema.to_pretty());
        return 0;
    }
    let schema = parse(
        r#"{
          "schema_version": "receipt/1",
          "producer": {"name": "string", "version": "string", "check_registry_version": "string?"},
          "operation": "check|transform|generate|execute|<domain-verb>",
          "status": "DERIVED: complete|complete_with_warnings|partial|triaged_only|failed",
          "inputs": [{"role": "string?", "name": "basename", "bytes": "int", "sha256": "hex64"}],
          "options": {"effective options, including inferred values": "..."},
          "coverage": {
            "scope": {"unit": "string", "examined": "int", "total": "int|null", "total_unknown_reason": "string if total null"},
            "checks_run": [{"id": "string", "result": "pass|warn|fail", "count": "int?"}],
            "checks_skipped": [{"id": "string", "reason": "not_applicable|disabled_by_option|input_inaccessible"}]
          },
          "uncovered": [{"area": "string", "reason": "not_implemented|out_of_scope|input_inaccessible|truncated_by_limit|sampled|heuristic_only|external_unchecked|semantic_unverified", "risk": "info|warn|high|blocker", "next_step": "string"}],
          "findings": [{"id": "string", "severity": "info|warn|high|blocker", "count": "int?", "message": "string?"}],
          "losses": [{"kind": "excluded|truncated|transformed|errored", "detail": "string", "count": "int?", "recoverable_by": "string?"}],
          "outputs": [{"name": "basename", "bytes": "int", "sha256": "hex64", "count": "int?"}],
          "reconciliation": [{"equation": "string", "in": "int", "out": "int", "excluded": "int", "errored": "int", "holds": "bool (recomputed)"}],
          "claims": {"allowed": ["scoped claims only"], "forbidden": ["universal claims the ledger does not support"]},
          "integrity": {"canonicalization": "json-sorted-keys/1", "receipt_digest": "hex64", "prev_receipt_digest": "hex64|null"}
        }"#,
    )
    .expect("built-in schema parses");
    print!("{}", schema.to_pretty());
    0
}

/// Deterministic benchmark fixture (same corpus on any machine).
fn cmd_gen_fixture(args: &[String]) -> i32 {
    let pos = positional(args);
    let (Some(dir), Some(count), Some(bytes_each)) = (pos.first(), pos.get(1), pos.get(2)) else {
        eprintln!("gen-fixture <dir> <file_count> <bytes_each>");
        return 2;
    };
    let (Ok(count), Ok(bytes_each)) = (count.parse::<usize>(), bytes_each.parse::<usize>()) else {
        eprintln!("gen-fixture <dir> <file_count> <bytes_each>");
        return 2;
    };
    let dir = PathBuf::from(dir);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("{}: {e}", dir.display());
        return 2;
    }
    let mut state: u64 = 0x853c49e6748fea9b;
    let mut next = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as u32
    };
    let mut workload = String::new();
    for f in 0..count {
        let mut text = String::with_capacity(bytes_each + 64);
        while text.len() < bytes_each {
            let words = 6 + (next() % 10) as usize;
            for w in 0..words {
                if w > 0 {
                    text.push(' ');
                }
                text.push_str(&format!("w{:04}", next() % 512));
            }
            text.push('\n');
        }
        let path = dir.join(format!("corpus-{f:02}.txt"));
        if let Err(e) = std::fs::write(&path, &text) {
            eprintln!("{}: {e}", path.display());
            return 2;
        }
        let req = Value::obj(vec![
            ("id", Value::s(&format!("a{f}"))),
            ("tool", Value::s("analyze_file")),
            (
                "args",
                Value::obj(vec![("path", Value::s(&path.display().to_string()))]),
            ),
        ]);
        workload.push_str(&req.to_canonical());
        workload.push('\n');
    }
    let wl = dir.join("workload.jsonl");
    if let Err(e) = std::fs::write(&wl, workload) {
        eprintln!("{}: {e}", wl.display());
        return 2;
    }
    println!(
        "generated {count} files x ~{bytes_each} bytes + {}",
        wl.display()
    );
    0
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let g = match extract_global(&argv) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let code = match g.rest.first().map(|s| s.as_str()) {
        Some("--version") | Some("-V") | Some("version") => {
            println!("receiptvet {}", receiptvet::VERSION);
            0
        }
        Some("--help") | Some("-h") | Some("help") | None => {
            println!("{}", help(g.lang));
            0
        }
        Some("seal") => cmd_seal(&g, &g.rest[1..]),
        Some("verify") => cmd_verify(&g, &g.rest[1..]),
        Some("run") => cmd_run(&g, &g.rest[1..]),
        Some("authorize") => cmd_authorize(&g, &g.rest[1..]),
        Some("demo") => cmd_demo(&g, &g.rest[1..]),
        Some("view") => cmd_view(&g, &g.rest[1..]),
        Some("tools") => cmd_tools(&g),
        Some("cache") => cmd_cache(&g, &g.rest[1..]),
        Some("schema") => cmd_schema(&g.rest[1..]),
        Some("mcp") => receiptvet::mcp::serve(),
        Some("gen-fixture") => cmd_gen_fixture(&g.rest[1..]),
        Some(other) => {
            eprintln!(
                "{}",
                match g.lang {
                    Lang::Zh => format!("未知命令 '{other}'，试试 --help"),
                    Lang::En => format!("Unknown command '{other}', try --help"),
                }
            );
            2
        }
    };
    std::process::exit(code);
}
