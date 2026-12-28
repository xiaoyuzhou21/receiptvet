//! MCP server over stdio (JSON-RPC 2.0, newline-delimited).
//! Tools: receipt_seal, receipt_verify, receipt_run, receipt_tools,
//! receipt_authorize (taint/1 provenance authorization).
//! Paths must be absolute; there is no force/overwrite parameter anywhere.

use crate::json::{parse, Value};
use crate::receipt::{seal_receipt, verify_receipt};
use crate::run::{run_calls, RunConfig};
use crate::taint::{
    authorization_receipt, authorize, parse_args, parse_label_map, Policy, Verdict,
};
use std::io::{BufRead, Write};
use std::path::PathBuf;

fn tool_defs() -> Value {
    let obj = |props: Vec<(&str, Value)>, required: Vec<&str>| {
        Value::obj(vec![
            ("type", Value::s("object")),
            ("properties", Value::obj(props)),
            (
                "required",
                Value::Arr(required.into_iter().map(Value::s).collect()),
            ),
            ("additionalProperties", Value::Bool(false)),
        ])
    };
    let string = || Value::obj(vec![("type", Value::s("string"))]);
    Value::Arr(vec![
        Value::obj(vec![
            ("name", Value::s("receipt_seal")),
            (
                "description",
                Value::s(
                    "Seal a receipt/1 draft ledger: validates it, derives status from the accounts (never trusts a declared status), fills machine-readable claims, stamps the digest. uncovered[] is mandatory. Returns the sealed receipt or the list of ledger problems.",
                ),
            ),
            (
                "inputSchema",
                obj(
                    vec![(
                        "draft",
                        Value::obj(vec![
                            ("type", Value::s("object")),
                            ("description", Value::s("receipt/1 draft ledger object")),
                        ]),
                    )],
                    vec!["draft"],
                ),
            ),
            (
                "annotations",
                Value::obj(vec![
                    ("readOnlyHint", Value::Bool(true)),
                    ("destructiveHint", Value::Bool(false)),
                ]),
            ),
        ]),
        Value::obj(vec![
            ("name", Value::s("receipt_verify")),
            (
                "description",
                Value::s(
                    "Verify a sealed receipt/1 without re-running the producer: digest recomputation, status re-derivation, reconciliation, uncovered self-consistency, claims bounds. Read the result before trusting any claim about the run.",
                ),
            ),
            (
                "inputSchema",
                obj(
                    vec![(
                        "receipt",
                        Value::obj(vec![
                            ("type", Value::s("object")),
                            ("description", Value::s("sealed receipt/1 object")),
                        ]),
                    )],
                    vec!["receipt"],
                ),
            ),
            (
                "annotations",
                Value::obj(vec![
                    ("readOnlyHint", Value::Bool(true)),
                    ("destructiveHint", Value::Bool(false)),
                ]),
            ),
        ]),
        Value::obj(vec![
            ("name", Value::s("receipt_run")),
            (
                "description",
                Value::s(
                    "Run deterministic read-only tool calls (echo/upper/hash_text/sum/analyze_file/count_pattern/hash_file) with a content-addressed cache and hash-chained per-call receipts. File paths must be absolute. Set require_labels=true or pass a taint-policy/1 policy to gate every call by provenance (calls carry labels:{arg:{trust,origin,via}}; deny/ask never execute and are recorded in the ledger). Returns results plus the sealed receipt/1; status complete_with_warnings means read uncovered/claims before reporting success.",
                ),
            ),
            (
                "inputSchema",
                obj(
                    vec![
                        (
                            "calls",
                            Value::obj(vec![
                                ("type", Value::s("array")),
                                (
                                    "description",
                                    Value::s("calls: [{id, tool, args, depends_on?, cache?, labels?}]"),
                                ),
                            ]),
                        ),
                        ("cache_dir", string()),
                        (
                            "no_cache",
                            Value::obj(vec![("type", Value::s("boolean"))]),
                        ),
                        (
                            "require_labels",
                            Value::obj(vec![("type", Value::s("boolean"))]),
                        ),
                        (
                            "policy",
                            Value::obj(vec![
                                ("type", Value::s("object")),
                                (
                                    "description",
                                    Value::s("taint-policy/1 document; implies require_labels"),
                                ),
                            ]),
                        ),
                    ],
                    vec!["calls"],
                ),
            ),
            (
                "annotations",
                Value::obj(vec![
                    ("readOnlyHint", Value::Bool(true)),
                    ("destructiveHint", Value::Bool(false)),
                ]),
            ),
        ]),
        Value::obj(vec![
            ("name", Value::s("receipt_authorize")),
            (
                "description",
                Value::s(
                    "taint/1 provenance authorization BEFORE executing a tool call: each arg carries a source label {value, $label:{trust: untrusted-web|llm|tool|trusted|user, origin, via, endorsed_by?}} (or plain args + labels map). Sensitive args (payee/amount/delete path/shell/email recipient/POST url) require trusted/user; untrusted-derived denies, llm/tool-derived asks for user endorsement, unlabelled/unknown fails closed. Returns allow|ask|deny per arg with reason codes plus a sealed receipt/1 recording the decisions (values as digests only). Optional policy {schema:taint-policy/1, tools:{tool:{arg:min-trust}}} merges over the built-in table.",
                ),
            ),
            (
                "inputSchema",
                obj(
                    vec![
                        ("tool", string()),
                        (
                            "args",
                            Value::obj(vec![
                                ("type", Value::s("object")),
                                (
                                    "description",
                                    Value::s("labelled args: {arg: {value, $label:{trust, origin?, via?, endorsed_by?}}}"),
                                ),
                            ]),
                        ),
                        (
                            "labels",
                            Value::obj(vec![
                                ("type", Value::s("object")),
                                (
                                    "description",
                                    Value::s("alternative: plain args + {arg: {trust, origin?, via?}}"),
                                ),
                            ]),
                        ),
                        (
                            "policy",
                            Value::obj(vec![
                                ("type", Value::s("object")),
                                (
                                    "description",
                                    Value::s("taint-policy/1 document merged over built-in policy"),
                                ),
                            ]),
                        ),
                    ],
                    vec!["tool", "args"],
                ),
            ),
            (
                "annotations",
                Value::obj(vec![
                    ("readOnlyHint", Value::Bool(true)),
                    ("destructiveHint", Value::Bool(false)),
                ]),
            ),
        ]),
        Value::obj(vec![
            ("name", Value::s("receipt_tools")),
            (
                "description",
                Value::s("List the built-in deterministic tools receipt_run can execute."),
            ),
            ("inputSchema", obj(vec![], vec![])),
            (
                "annotations",
                Value::obj(vec![
                    ("readOnlyHint", Value::Bool(true)),
                    ("destructiveHint", Value::Bool(false)),
                ]),
            ),
        ]),
    ])
}

fn result(id: Value, value: Value) -> Value {
    Value::obj(vec![
        ("jsonrpc", Value::s("2.0")),
        ("id", id),
        ("result", value),
    ])
}

fn error(id: Value, code: i64, message: &str) -> Value {
    Value::obj(vec![
        ("jsonrpc", Value::s("2.0")),
        ("id", id),
        (
            "error",
            Value::obj(vec![
                ("code", Value::i(code)),
                ("message", Value::s(message)),
            ]),
        ),
    ])
}

fn tool_result(structured: Value, is_error: bool) -> Value {
    Value::obj(vec![
        (
            "content",
            Value::Arr(vec![Value::obj(vec![
                ("type", Value::s("text")),
                ("text", Value::s(&structured.to_canonical())),
            ])]),
        ),
        ("structuredContent", structured),
        ("isError", Value::Bool(is_error)),
    ])
}

fn call_tool(name: &str, args: &Value) -> Value {
    match name {
        "receipt_seal" => match args.get("draft") {
            Some(draft) => match seal_receipt(draft) {
                Ok(sealed) => tool_result(
                    Value::obj(vec![("ok", Value::Bool(true)), ("receipt", sealed)]),
                    false,
                ),
                Err(problems) => tool_result(
                    Value::obj(vec![
                        ("ok", Value::Bool(false)),
                        (
                            "problems",
                            Value::Arr(problems.into_iter().map(|p| Value::s(&p)).collect()),
                        ),
                    ]),
                    true,
                ),
            },
            None => tool_result(
                Value::obj(vec![
                    ("ok", Value::Bool(false)),
                    ("problems", Value::Arr(vec![Value::s("missing 'draft'")])),
                ]),
                true,
            ),
        },
        "receipt_verify" => match args.get("receipt") {
            Some(receipt) => {
                let (problems, derived) = verify_receipt(receipt);
                tool_result(
                    Value::obj(vec![
                        ("ok", Value::Bool(problems.is_empty())),
                        ("derived_status", Value::s(&derived)),
                        (
                            "problems",
                            Value::Arr(problems.iter().map(|p| Value::s(p)).collect()),
                        ),
                    ]),
                    !problems.is_empty(),
                )
            }
            None => tool_result(
                Value::obj(vec![
                    ("ok", Value::Bool(false)),
                    ("problems", Value::Arr(vec![Value::s("missing 'receipt'")])),
                ]),
                true,
            ),
        },
        "receipt_run" => {
            let calls = match args.get("calls").and_then(|c| c.as_arr()) {
                Some(c) => c.clone(),
                None => {
                    return tool_result(
                        Value::obj(vec![
                            ("ok", Value::Bool(false)),
                            (
                                "problems",
                                Value::Arr(vec![Value::s("missing array 'calls'")]),
                            ),
                        ]),
                        true,
                    )
                }
            };
            // MCP surface: file paths must be absolute (no cwd guessing).
            for call in &calls {
                if let Some(path) = call
                    .get("args")
                    .and_then(|a| a.get("path"))
                    .and_then(|p| p.as_str())
                {
                    if !std::path::Path::new(path).is_absolute() {
                        return tool_result(
                            Value::obj(vec![
                                ("ok", Value::Bool(false)),
                                (
                                    "problems",
                                    Value::Arr(vec![Value::s(&format!(
                                        "path must be absolute: {path}"
                                    ))]),
                                ),
                            ]),
                            true,
                        );
                    }
                }
            }
            let no_cache = args
                .get("no_cache")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let cache_dir = if no_cache {
                None
            } else {
                Some(
                    args.get("cache_dir")
                        .and_then(|v| v.as_str())
                        .map(PathBuf::from)
                        .unwrap_or_else(|| PathBuf::from(".receiptvet-cache")),
                )
            };
            let policy = match args.get("policy") {
                Some(doc) => match Policy::from_json(doc) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        return tool_result(
                            Value::obj(vec![
                                ("ok", Value::Bool(false)),
                                ("problems", Value::Arr(vec![Value::s(&e)])),
                            ]),
                            true,
                        )
                    }
                },
                None => {
                    if args
                        .get("require_labels")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    {
                        Some(Policy::builtin())
                    } else {
                        None
                    }
                }
            };
            let mut events: Vec<Value> = Vec::new();
            let outcome = run_calls(
                &calls,
                &RunConfig {
                    cache_dir,
                    prev_receipt_digest: None,
                    policy,
                },
                &mut |v| events.push(v.clone()),
            );
            let results: Vec<Value> = events
                .into_iter()
                .filter(|e| e.get("type").and_then(|t| t.as_str()) == Some("tool_result"))
                .collect();
            tool_result(
                Value::obj(vec![
                    (
                        "ok",
                        Value::Bool(outcome.errors == 0 && outcome.skipped == 0),
                    ),
                    ("status", Value::s(&outcome.status)),
                    ("exit_code", Value::i(outcome.exit_code as i64)),
                    ("results", Value::Arr(results)),
                    ("authorization_denied", Value::u(outcome.denied)),
                    ("authorization_ask", Value::u(outcome.ask)),
                    ("receipt", outcome.receipt),
                ]),
                outcome.status == "failed",
            )
        }
        "receipt_authorize" => {
            let (Some(tool), Some(call_args)) =
                (args.get("tool").and_then(|t| t.as_str()), args.get("args"))
            else {
                return tool_result(
                    Value::obj(vec![
                        ("ok", Value::Bool(false)),
                        (
                            "problems",
                            Value::Arr(vec![Value::s("missing 'tool' or 'args'")]),
                        ),
                    ]),
                    true,
                );
            };
            let policy = match args.get("policy") {
                Some(doc) => match Policy::from_json(doc) {
                    Ok(p) => p,
                    Err(e) => {
                        return tool_result(
                            Value::obj(vec![
                                ("ok", Value::Bool(false)),
                                ("problems", Value::Arr(vec![Value::s(&e)])),
                            ]),
                            true,
                        )
                    }
                },
                None => Policy::builtin(),
            };
            let labeled = match args.get("labels") {
                Some(labels) => parse_label_map(labels, call_args),
                None => parse_args(call_args),
            };
            match labeled {
                Ok(labeled) => {
                    let decision = authorize(&policy, tool, &labeled);
                    let input =
                        Value::obj(vec![("tool", Value::s(tool)), ("args", call_args.clone())])
                            .to_canonical();
                    let receipt = match authorization_receipt(
                        std::slice::from_ref(&decision),
                        &policy,
                        "call.json",
                        input.as_bytes(),
                        None,
                    ) {
                        Ok(r) => r,
                        Err(problems) => {
                            return tool_result(
                                Value::obj(vec![
                                    ("ok", Value::Bool(false)),
                                    (
                                        "problems",
                                        Value::Arr(
                                            problems.into_iter().map(|p| Value::s(&p)).collect(),
                                        ),
                                    ),
                                ]),
                                true,
                            )
                        }
                    };
                    tool_result(
                        Value::obj(vec![
                            ("ok", Value::Bool(decision.verdict == Verdict::Allow)),
                            ("verdict", Value::s(decision.verdict.name())),
                            ("decision", decision.to_record()),
                            ("policy_sha256", Value::s(&policy.digest())),
                            ("receipt", receipt),
                        ]),
                        decision.verdict == Verdict::Deny,
                    )
                }
                Err(e) => tool_result(
                    Value::obj(vec![
                        ("ok", Value::Bool(false)),
                        ("problems", Value::Arr(vec![Value::s(&e)])),
                    ]),
                    true,
                ),
            }
        }
        "receipt_tools" => tool_result(
            Value::obj(vec![(
                "tools",
                Value::Arr(
                    crate::tools::TOOLS
                        .iter()
                        .map(|t| {
                            Value::obj(vec![
                                ("name", Value::s(t.name)),
                                ("version", Value::s(t.version)),
                                ("file_arg", Value::Bool(t.file_arg)),
                                ("description", Value::s(t.description_en)),
                            ])
                        })
                        .collect(),
                ),
            )]),
            false,
        ),
        other => tool_result(
            Value::obj(vec![
                ("ok", Value::Bool(false)),
                (
                    "problems",
                    Value::Arr(vec![Value::s(&format!("unknown tool '{other}'"))]),
                ),
            ]),
            true,
        ),
    }
}

pub fn serve() -> i32 {
    let stdin = std::io::stdin();
    let mut reader = std::io::BufReader::new(stdin.lock());
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => return 0,
            Ok(_) => {}
            Err(_) => return 1,
        }
        if line.trim().is_empty() {
            continue;
        }
        let req = match parse(line.trim()) {
            Ok(v) => v,
            Err(e) => {
                let resp = error(Value::Null, -32700, &format!("parse error: {e}"));
                let _ = writeln!(out, "{}", resp.to_canonical());
                let _ = out.flush();
                continue;
            }
        };
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let is_notification = req.get("id").is_none();
        let resp = match method {
            "initialize" => {
                let requested = req
                    .get("params")
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("2025-03-26")
                    .to_string();
                result(
                    id,
                    Value::obj(vec![
                        ("protocolVersion", Value::s(&requested)),
                        (
                            "capabilities",
                            Value::obj(vec![("tools", Value::obj(vec![]))]),
                        ),
                        (
                            "serverInfo",
                            Value::obj(vec![
                                ("name", Value::s("receiptvet")),
                                ("version", Value::s(crate::VERSION)),
                            ]),
                        ),
                    ]),
                )
            }
            "ping" => result(id, Value::obj(vec![])),
            "tools/list" => result(id, Value::obj(vec![("tools", tool_defs())])),
            "tools/call" => {
                let params = req.get("params").cloned().unwrap_or(Value::Null);
                let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or(Value::obj(vec![]));
                // Reject unknown argument keys per tool schema strictness.
                result(id, call_tool(name, &args))
            }
            _ if is_notification => continue,
            _ => error(id, -32601, &format!("method not found: {method}")),
        };
        if is_notification {
            continue;
        }
        let _ = writeln!(out, "{}", resp.to_canonical());
        let _ = out.flush();
    }
}
