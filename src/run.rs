//! Streaming tool-call execution with content-addressed cache and a
//! hash-chained receipt per call, closed by a sealed receipt/1 document.
//!
//! Events (one JSON object per line, flushed as they happen):
//! run_start → per call tool_call / tool_result / receipt → run_receipt.
//! The final receipt/1 status is derived from the ledger, so a run with
//! errors or skips can never report itself complete.

use crate::cache::{cache_key, Cache};
use crate::json::Value;
use crate::receipt::{exit_code_for, seal_receipt};
use crate::sha256::sha256_hex;
use crate::taint::{authorize, parse_label_map, Decision, Policy, Verdict};
use crate::tools;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::time::Instant;

pub struct RunConfig {
    pub cache_dir: Option<PathBuf>, // None = --no-cache
    pub prev_receipt_digest: Option<String>,
    /// taint/1 authorization policy. `Some` gates every call before
    /// execution (deny/ask never execute, never touch the cache) and
    /// records the decision in the ledger + hash chain. `None` keeps
    /// the pre-taint behaviour byte-for-byte.
    pub policy: Option<Policy>,
}

impl RunConfig {
    pub fn new(cache_dir: Option<PathBuf>) -> RunConfig {
        RunConfig {
            cache_dir,
            prev_receipt_digest: None,
            policy: None,
        }
    }
}

pub struct RunOutcome {
    pub receipt: Value,
    pub status: String,
    pub exit_code: i32,
    pub total: u64,
    pub ok: u64,
    pub errors: u64,
    pub skipped: u64,
    pub hits: u64,
    pub misses: u64,
    pub bypass: u64,
    pub denied: u64,
    pub ask: u64,
    pub chain_head: String,
}

const REQUEST_FIELDS: [&str; 6] = ["id", "tool", "args", "depends_on", "cache", "labels"];

pub fn run_calls(
    requests: &[Value],
    config: &RunConfig,
    emit: &mut dyn FnMut(&Value),
) -> RunOutcome {
    let cache = Cache::new(config.cache_dir.clone());
    let started = Instant::now();
    emit(&Value::obj(vec![
        ("type", Value::s("run_start")),
        ("version", Value::s(crate::VERSION)),
        (
            "cache",
            Value::s(if cache.enabled() {
                "enabled"
            } else {
                "disabled"
            }),
        ),
        ("calls", Value::u(requests.len() as u64)),
    ]));

    let (mut ok, mut errors, mut skipped) = (0u64, 0u64, 0u64);
    let (mut denied, mut ask) = (0u64, 0u64);
    let mut authorization_records: Vec<Value> = Vec::new();
    let (mut hits, mut misses, mut bypass) = (0u64, 0u64, 0u64);
    let mut cache_write_failures = 0u64;
    let mut status_by_id: HashMap<String, String> = HashMap::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut chain = sha256_hex(b"receiptvet/receipt-chain/v1");
    let mut call_records: Vec<Value> = Vec::new();
    let mut inputs_by_hash: BTreeMap<String, Value> = BTreeMap::new();
    let mut outputs: Vec<Value> = Vec::new();

    for (idx, req) in requests.iter().enumerate() {
        let seq = idx as u64 + 1;
        let call_started = Instant::now();
        let id = req
            .get("id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("call{seq}"));
        let tool = req
            .get("tool")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let args = req
            .get("args")
            .cloned()
            .unwrap_or(Value::Obj(BTreeMap::new()));

        emit(&Value::obj(vec![
            ("type", Value::s("tool_call")),
            ("seq", Value::u(seq)),
            ("id", Value::s(&id)),
            ("tool", Value::s(&tool)),
            ("args", args.clone()),
        ]));

        // Validate the request envelope before anything executes.
        let mut pre_error: Option<String> = None;
        if !matches!(req, Value::Obj(_)) {
            pre_error = Some("request must be a JSON object".into());
        } else if let Value::Obj(map) = req {
            for k in map.keys() {
                if !REQUEST_FIELDS.contains(&k.as_str()) {
                    pre_error = Some(format!("unknown request field '{k}'"));
                }
            }
        }
        if pre_error.is_none() && !seen_ids.insert(id.clone()) {
            pre_error = Some(format!("duplicate call id '{id}'"));
        }
        if pre_error.is_none() && tools::spec(&tool).is_none() {
            pre_error = Some(format!("unknown tool '{tool}'"));
        }

        let deps: Vec<String> = match req.get("depends_on") {
            None => Vec::new(),
            Some(Value::Str(s)) => vec![s.clone()],
            Some(Value::Arr(a)) => {
                let mut out = Vec::new();
                for v in a {
                    match v.as_str() {
                        Some(s) => out.push(s.to_string()),
                        None => {
                            pre_error = Some("depends_on entries must be strings".into());
                        }
                    }
                }
                out
            }
            Some(_) => {
                pre_error = Some("depends_on must be a string or array of strings".into());
                Vec::new()
            }
        };

        // taint/1 gate: labels are validated whenever present (malformed
        // labels fail closed); gating applies when a policy is configured.
        let mut decision: Option<Decision> = None;
        if pre_error.is_none() {
            if let Some(labels) = req.get("labels") {
                match parse_label_map(labels, &args) {
                    Ok(labeled) => {
                        if let Some(policy) = &config.policy {
                            decision = Some(authorize(policy, &tool, &labeled));
                        }
                    }
                    Err(e) => pre_error = Some(format!("invalid labels: {e}")),
                }
            } else if let Some(policy) = &config.policy {
                // No labels at all under a policy: every arg is bare.
                let bare: Vec<(String, Option<crate::taint::LabeledValue>)> = match &args {
                    Value::Obj(m) => m.keys().map(|k| (k.clone(), None)).collect(),
                    _ => Vec::new(),
                };
                decision = Some(authorize(policy, &tool, &bare));
            }
        }
        if let Some(d) = &decision {
            emit(&Value::obj(vec![
                ("type", Value::s("authorization")),
                ("seq", Value::u(seq)),
                ("id", Value::s(&id)),
                ("tool", Value::s(&tool)),
                ("verdict", Value::s(d.verdict.name())),
                ("decision", d.to_record()),
            ]));
            authorization_records.push(d.to_record());
        }

        let (status, cache_state, key, output): (&str, &str, Option<String>, Value) =
            if let Some(e) = pre_error {
                errors += 1;
                bypass += 1;
                (
                    "error",
                    "bypass",
                    None,
                    Value::obj(vec![("error", Value::s(&e))]),
                )
            } else if let Some(d) = &decision {
                if d.verdict != Verdict::Allow {
                    // Denied/ask calls never execute and never touch the
                    // cache; they are errored in the reconciliation and
                    // counted separately in detail.
                    errors += 1;
                    bypass += 1;
                    if d.verdict == Verdict::Deny {
                        denied += 1;
                    } else {
                        ask += 1;
                    }
                    (
                        if d.verdict == Verdict::Deny {
                            "denied"
                        } else {
                            "ask"
                        },
                        "bypass",
                        None,
                        Value::obj(vec![
                            (
                                "error",
                                Value::s(&format!(
                                    "authorization {}: {}",
                                    d.verdict.name(),
                                    d.args
                                        .iter()
                                        .filter(|a| a.verdict != Verdict::Allow)
                                        .map(|a| format!("{}:{}", a.arg, a.code))
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                )),
                            ),
                            ("authorization", d.to_record()),
                        ]),
                    )
                } else {
                    execute_gated(
                        &tool,
                        &args,
                        req,
                        &deps,
                        &status_by_id,
                        &cache,
                        &mut skipped,
                        &mut hits,
                        &mut misses,
                        &mut bypass,
                        &mut errors,
                        &mut cache_write_failures,
                        &mut inputs_by_hash,
                    )
                }
            } else {
                let unmet: Vec<String> = deps
                    .iter()
                    .filter(|d| status_by_id.get(*d).map(|s| s.as_str()) != Some("ok"))
                    .cloned()
                    .collect();
                if !unmet.is_empty() {
                    skipped += 1;
                    bypass += 1;
                    (
                        "skipped",
                        "bypass",
                        None,
                        Value::obj(vec![(
                            "error",
                            Value::s(&format!("skipped: unmet depends_on [{}]", unmet.join(", "))),
                        )]),
                    )
                } else {
                    execute_one(
                        &tool,
                        &args,
                        req.get("cache").and_then(|v| v.as_bool()).unwrap_or(true),
                        &cache,
                        &mut hits,
                        &mut misses,
                        &mut bypass,
                        &mut errors,
                        &mut cache_write_failures,
                        &mut inputs_by_hash,
                    )
                }
            };

        if status == "ok" {
            ok += 1;
            let canonical = output.to_canonical();
            outputs.push(Value::obj(vec![
                ("name", Value::s(&format!("{id}.json"))),
                ("bytes", Value::u(canonical.len() as u64)),
                ("sha256", Value::s(&sha256_hex(canonical.as_bytes()))),
                ("count", Value::u(1)),
            ]));
        }
        status_by_id.insert(id.clone(), status.to_string());

        let output_hash = sha256_hex(output.to_canonical().as_bytes());
        emit(&Value::obj(vec![
            ("type", Value::s("tool_result")),
            ("seq", Value::u(seq)),
            ("id", Value::s(&id)),
            ("tool", Value::s(&tool)),
            ("status", Value::s(status)),
            ("cache", Value::s(cache_state)),
            ("key", key.as_deref().map(Value::s).unwrap_or(Value::Null)),
            ("output_hash", Value::s(&output_hash)),
            (
                "elapsed_us",
                Value::u(call_started.elapsed().as_micros() as u64),
            ),
            ("output", output.clone()),
        ]));
        let prev = chain.clone();
        chain = match &decision {
            // The authorization verdict is bound into the chain: swapping
            // a deny for an allow after the fact breaks every later link.
            Some(d) => sha256_hex(
                format!(
                    "{}\0{}\0{}\0{}\0auth:{}",
                    prev,
                    key.as_deref().unwrap_or("-"),
                    output_hash,
                    status,
                    d.verdict.name()
                )
                .as_bytes(),
            ),
            None => sha256_hex(
                format!(
                    "{}\0{}\0{}\0{}",
                    prev,
                    key.as_deref().unwrap_or("-"),
                    output_hash,
                    status
                )
                .as_bytes(),
            ),
        };
        emit(&Value::obj(vec![
            ("type", Value::s("receipt")),
            ("seq", Value::u(seq)),
            ("id", Value::s(&id)),
            ("status", Value::s(status)),
            ("cache", Value::s(cache_state)),
            ("key", key.as_deref().map(Value::s).unwrap_or(Value::Null)),
            ("output_hash", Value::s(&output_hash)),
            ("prev_receipt_hash", Value::s(&prev)),
            ("receipt_hash", Value::s(&chain)),
            (
                "authorization",
                decision
                    .as_ref()
                    .map(|d| Value::s(d.verdict.name()))
                    .unwrap_or(Value::Null),
            ),
        ]));
        let mut record = vec![
            ("id", Value::s(&id)),
            ("tool", Value::s(&tool)),
            ("status", Value::s(status)),
            ("cache", Value::s(cache_state)),
            ("key", key.as_deref().map(Value::s).unwrap_or(Value::Null)),
            ("output_hash", Value::s(&output_hash)),
            ("receipt_hash", Value::s(&chain)),
        ];
        if let Some(d) = &decision {
            record.push(("authorization", d.to_record()));
        }
        call_records.push(Value::obj(record));
    }

    let total = ok + errors + skipped;
    let receipt = build_receipt(
        config,
        total,
        ok,
        errors,
        skipped,
        hits,
        misses,
        bypass,
        cache_write_failures,
        denied,
        ask,
        authorization_records,
        &chain,
        call_records,
        inputs_by_hash.into_values().collect(),
        outputs,
    );
    let status = receipt
        .get("status")
        .and_then(|s| s.as_str())
        .unwrap_or("failed")
        .to_string();
    let decided = hits + misses;
    emit(&Value::obj(vec![
        ("type", Value::s("run_receipt")),
        ("status", Value::s(&status)),
        ("total", Value::u(total)),
        ("ok", Value::u(ok)),
        ("errors", Value::u(errors)),
        ("skipped", Value::u(skipped)),
        ("cache_hits", Value::u(hits)),
        ("cache_misses", Value::u(misses)),
        ("cache_bypass", Value::u(bypass)),
        ("authorization_denied", Value::u(denied)),
        ("authorization_ask", Value::u(ask)),
        (
            "hit_rate_milli",
            Value::u((hits * 1000).checked_div(decided).unwrap_or(0)),
        ),
        ("elapsed_us", Value::u(started.elapsed().as_micros() as u64)),
        ("receipt_chain_head", Value::s(&chain)),
        (
            "receipt_digest",
            receipt
                .get("integrity")
                .and_then(|i| i.get("receipt_digest"))
                .cloned()
                .unwrap_or(Value::Null),
        ),
    ]));
    RunOutcome {
        exit_code: exit_code_for(&status),
        receipt,
        status,
        total,
        ok,
        errors,
        skipped,
        hits,
        misses,
        bypass,
        denied,
        ask,
        chain_head: chain,
    }
}

/// Dependency gate + execution, shared by the authorized-allow path.
#[allow(clippy::too_many_arguments)]
fn execute_gated(
    tool: &str,
    args: &Value,
    req: &Value,
    deps: &[String],
    status_by_id: &HashMap<String, String>,
    cache: &Cache,
    skipped: &mut u64,
    hits: &mut u64,
    misses: &mut u64,
    bypass: &mut u64,
    errors: &mut u64,
    cache_write_failures: &mut u64,
    inputs_by_hash: &mut BTreeMap<String, Value>,
) -> (&'static str, &'static str, Option<String>, Value) {
    let unmet: Vec<String> = deps
        .iter()
        .filter(|d| status_by_id.get(*d).map(|s| s.as_str()) != Some("ok"))
        .cloned()
        .collect();
    if !unmet.is_empty() {
        *skipped += 1;
        *bypass += 1;
        return (
            "skipped",
            "bypass",
            None,
            Value::obj(vec![(
                "error",
                Value::s(&format!("skipped: unmet depends_on [{}]", unmet.join(", "))),
            )]),
        );
    }
    execute_one(
        tool,
        args,
        req.get("cache").and_then(|v| v.as_bool()).unwrap_or(true),
        cache,
        hits,
        misses,
        bypass,
        errors,
        cache_write_failures,
        inputs_by_hash,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_one(
    tool: &str,
    args: &Value,
    want_cache: bool,
    cache: &Cache,
    hits: &mut u64,
    misses: &mut u64,
    bypass: &mut u64,
    errors: &mut u64,
    cache_write_failures: &mut u64,
    inputs_by_hash: &mut BTreeMap<String, Value>,
) -> (&'static str, &'static str, Option<String>, Value) {
    let spec = tools::spec(tool).expect("tool validated by caller");
    let mut file_bytes: Option<Vec<u8>> = None;
    if spec.file_arg {
        let path = match args.get("path").and_then(|v| v.as_str()) {
            Some(p) => p.to_string(),
            None => {
                *errors += 1;
                *bypass += 1;
                return (
                    "error",
                    "bypass",
                    None,
                    Value::obj(vec![("error", Value::s("missing string arg 'path'"))]),
                );
            }
        };
        match std::fs::read(&path) {
            Ok(bytes) => {
                let digest = sha256_hex(&bytes);
                let basename = std::path::Path::new(&path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("input")
                    .to_string();
                inputs_by_hash.entry(digest.clone()).or_insert_with(|| {
                    Value::obj(vec![
                        ("role", Value::s("primary")),
                        ("name", Value::s(&basename)),
                        ("bytes", Value::u(bytes.len() as u64)),
                        ("sha256", Value::s(&digest)),
                    ])
                });
                file_bytes = Some(bytes);
            }
            Err(e) => {
                *errors += 1;
                *bypass += 1;
                return (
                    "error",
                    "bypass",
                    None,
                    Value::obj(vec![(
                        "error",
                        Value::s(&format!("cannot read input file: {e}")),
                    )]),
                );
            }
        }
    }
    let key = cache_key(
        tool,
        spec.version,
        &tools::key_args(tool, args, file_bytes.as_deref()),
    );
    let use_cache = want_cache && cache.enabled();
    if use_cache {
        if let Some(output) = cache.get(&key) {
            *hits += 1;
            return ("ok", "hit", Some(key), output);
        }
    }
    match tools::execute(tool, args, file_bytes.as_deref()) {
        Ok(output) => {
            if use_cache {
                *misses += 1;
                if let Err(e) = cache.put(&key, tool, &output) {
                    *cache_write_failures += 1;
                    eprintln!("warning: cache write failed: {e}");
                }
                ("ok", "miss", Some(key), output)
            } else {
                *bypass += 1;
                ("ok", "bypass", Some(key), output)
            }
        }
        Err(e) => {
            *errors += 1;
            *bypass += 1;
            (
                "error",
                "bypass",
                Some(key),
                Value::obj(vec![("error", Value::s(&e))]),
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_receipt(
    config: &RunConfig,
    total: u64,
    ok: u64,
    errors: u64,
    skipped: u64,
    hits: u64,
    misses: u64,
    bypass: u64,
    cache_write_failures: u64,
    denied: u64,
    ask: u64,
    authorization_records: Vec<Value>,
    chain: &str,
    call_records: Vec<Value>,
    inputs: Vec<Value>,
    outputs: Vec<Value>,
) -> Value {
    let mut findings: Vec<Value> = Vec::new();
    if total > 0 && ok == 0 {
        findings.push(Value::obj(vec![
            ("id", Value::s("RUN-NO-CALL-SUCCEEDED")),
            ("severity", Value::s("blocker")),
            ("count", Value::u(total)),
            (
                "message",
                Value::s("no tool call succeeded; outputs are not usable"),
            ),
        ]));
    }
    if errors > 0 && ok > 0 {
        findings.push(Value::obj(vec![
            ("id", Value::s("RUN-CALL-ERROR")),
            ("severity", Value::s("high")),
            ("count", Value::u(errors)),
            (
                "message",
                Value::s("some tool calls errored; see detail.calls"),
            ),
        ]));
    }
    if skipped > 0 {
        findings.push(Value::obj(vec![
            ("id", Value::s("RUN-CALL-SKIPPED")),
            ("severity", Value::s("warn")),
            ("count", Value::u(skipped)),
            (
                "message",
                Value::s("calls skipped on unmet depends_on were not executed"),
            ),
        ]));
    }
    if cache_write_failures > 0 {
        findings.push(Value::obj(vec![
            ("id", Value::s("RUN-CACHE-WRITE-FAILED")),
            ("severity", Value::s("warn")),
            ("count", Value::u(cache_write_failures)),
            ("message", Value::s("cache entries failed to persist; results are correct but the cache is not warm")),
        ]));
    }
    if denied > 0 {
        findings.push(Value::obj(vec![
            ("id", Value::s("RUN-AUTHORIZATION-DENIED")),
            ("severity", Value::s("high")),
            ("count", Value::u(denied)),
            (
                "message",
                Value::s("calls denied by taint/1 provenance policy were not executed; see detail.authorization"),
            ),
        ]));
    }
    if ask > 0 {
        findings.push(Value::obj(vec![
            ("id", Value::s("RUN-AUTHORIZATION-ASK")),
            ("severity", Value::s("warn")),
            ("count", Value::u(ask)),
            (
                "message",
                Value::s(
                    "calls below required provenance await user endorsement and were not executed",
                ),
            ),
        ]));
    }
    let mut uncovered = vec![Value::obj(vec![
        ("area", Value::s("output_semantics")),
        ("reason", Value::s("semantic_unverified")),
        ("risk", Value::s("warn")),
        (
            "next_step",
            Value::s("a human or downstream check must judge whether outputs are meaningful"),
        ),
    ])];
    if errors + skipped > 0 {
        uncovered.push(Value::obj(vec![
            ("area", Value::s("incomplete_calls")),
            ("reason", Value::s("out_of_scope")),
            ("risk", Value::s("high")),
            (
                "next_step",
                Value::s("inspect tool_result errors, fix inputs or dependencies, re-run"),
            ),
        ]));
    }
    if config.policy.is_some() {
        uncovered.push(Value::obj(vec![
            ("area", Value::s("label_ingress_accuracy")),
            ("reason", Value::s("external_unchecked")),
            ("risk", Value::s("warn")),
            (
                "next_step",
                Value::s("labels are host assertions; audit ingress labelling (mislabelled input is indistinguishable by provenance)"),
            ),
        ]));
        uncovered.push(Value::obj(vec![
            ("area", Value::s("confidentiality")),
            ("reason", Value::s("out_of_scope")),
            ("risk", Value::s("warn")),
            (
                "next_step",
                Value::s("taint/1 is integrity-only (no readers label); gate egress through non-sensitive tools separately"),
            ),
        ]));
    }
    let mut losses: Vec<Value> = Vec::new();
    if skipped > 0 {
        losses.push(Value::obj(vec![
            ("kind", Value::s("excluded")),
            ("detail", Value::s("calls skipped on unmet depends_on")),
            ("count", Value::u(skipped)),
            ("recoverable_by", Value::s("fix the dependency and re-run")),
        ]));
    }
    if errors > 0 {
        losses.push(Value::obj(vec![
            ("kind", Value::s("errored")),
            ("detail", Value::s("calls that errored produced no output")),
            ("count", Value::u(errors)),
            ("recoverable_by", Value::s("fix the error and re-run")),
        ]));
    }
    let checks_skipped = if config.cache_dir.is_none() {
        vec![Value::obj(vec![
            ("id", Value::s("CHK-CACHE-INTEGRITY")),
            ("reason", Value::s("disabled_by_option")),
        ])]
    } else {
        Vec::new()
    };
    let mut checks_run = vec![
        Value::obj(vec![
            ("id", Value::s("CHK-RECEIPT-CHAIN")),
            ("result", Value::s("pass")),
            ("count", Value::u(total)),
        ]),
        Value::obj(vec![
            ("id", Value::s("CHK-CACHE-INTEGRITY")),
            (
                "result",
                Value::s(if cache_write_failures > 0 {
                    "warn"
                } else {
                    "pass"
                }),
            ),
            ("count", Value::u(hits + misses)),
        ]),
    ];
    if config.policy.is_some() {
        checks_run.push(Value::obj(vec![
            ("id", Value::s("CHK-TAINT-AUTHORIZE")),
            (
                "result",
                Value::s(if denied > 0 {
                    "fail"
                } else if ask > 0 {
                    "warn"
                } else {
                    "pass"
                }),
            ),
            ("count", Value::u(authorization_records.len() as u64)),
        ]));
    }
    let draft = Value::obj(vec![
        ("schema_version", Value::s(crate::receipt::SCHEMA)),
        (
            "producer",
            Value::obj(vec![
                ("name", Value::s("receiptvet")),
                ("version", Value::s(crate::VERSION)),
                ("check_registry_version", Value::s("receiptvet-checks/1")),
            ]),
        ),
        ("operation", Value::s("execute")),
        ("inputs", Value::Arr(inputs)),
        (
            "options",
            Value::obj(vec![
                (
                    "cache",
                    Value::s(if config.cache_dir.is_some() {
                        "enabled"
                    } else {
                        "disabled"
                    }),
                ),
                ("streaming", Value::Bool(true)),
                ("parallel", Value::Bool(false)),
                (
                    "authorization",
                    Value::s(if config.policy.is_some() {
                        "taint/1"
                    } else {
                        "off"
                    }),
                ),
                (
                    "policy_sha256",
                    config
                        .policy
                        .as_ref()
                        .map(|p| Value::s(&p.digest()))
                        .unwrap_or(Value::Null),
                ),
            ]),
        ),
        (
            "coverage",
            Value::obj(vec![
                (
                    "scope",
                    Value::obj(vec![
                        ("unit", Value::s("tool_calls")),
                        ("examined", Value::u(ok)),
                        ("total", Value::u(total)),
                    ]),
                ),
                ("checks_run", Value::Arr(checks_run)),
                ("checks_skipped", Value::Arr(checks_skipped)),
            ]),
        ),
        ("uncovered", Value::Arr(uncovered)),
        ("findings", Value::Arr(findings)),
        ("losses", Value::Arr(losses)),
        ("outputs", Value::Arr(outputs)),
        (
            "reconciliation",
            Value::Arr(vec![Value::obj(vec![
                ("equation", Value::s("calls = ok + skipped + errored")),
                ("in", Value::u(total)),
                ("out", Value::u(ok)),
                ("excluded", Value::u(skipped)),
                ("errored", Value::u(errors)),
            ])]),
        ),
        (
            "detail",
            Value::obj(vec![
                ("calls", Value::Arr(call_records)),
                ("cache_hits", Value::u(hits)),
                ("cache_misses", Value::u(misses)),
                ("cache_bypass", Value::u(bypass)),
                ("authorization", Value::Arr(authorization_records)),
                ("authorization_denied", Value::u(denied)),
                ("authorization_ask", Value::u(ask)),
                ("receipt_chain_head", Value::s(chain)),
            ]),
        ),
        (
            "integrity",
            Value::obj(vec![(
                "prev_receipt_digest",
                config
                    .prev_receipt_digest
                    .as_deref()
                    .map(Value::s)
                    .unwrap_or(Value::Null),
            )]),
        ),
    ]);
    // Sealing our own ledger must succeed; if it ever does not, emit the
    // draft with a failed status rather than a false success.
    match seal_receipt(&draft) {
        Ok(sealed) => sealed,
        Err(problems) => {
            eprintln!(
                "warning: internal receipt failed to seal: {}",
                problems.join("; ")
            );
            draft
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn reqs(text: &str) -> Vec<Value> {
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| parse(l).unwrap())
            .collect()
    }

    #[test]
    fn cold_hot_and_no_cache_agree() {
        let dir = std::env::current_dir()
            .unwrap()
            .join(format!("target/receiptvet-test-run-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("corpus.txt");
        std::fs::write(&file, "alpha beta beta\ngamma alpha\n").unwrap();
        let requests = vec![
            Value::obj(vec![
                ("id", Value::s("a")),
                ("tool", Value::s("analyze_file")),
                (
                    "args",
                    Value::obj(vec![("path", Value::s(&file.display().to_string()))]),
                ),
            ]),
            Value::obj(vec![
                ("id", Value::s("b")),
                ("tool", Value::s("sum")),
                (
                    "args",
                    Value::obj(vec![(
                        "numbers",
                        Value::Arr(vec![Value::i(1), Value::i(2), Value::i(3)]),
                    )]),
                ),
                ("depends_on", Value::s("a")),
            ]),
        ];
        let cache_dir = dir.join("cache");
        let mut events = Vec::new();
        let cold = run_calls(
            &requests,
            &RunConfig {
                cache_dir: Some(cache_dir.clone()),
                prev_receipt_digest: None,
                policy: None,
            },
            &mut |v| events.push(v.clone()),
        );
        assert_eq!(cold.misses, 2);
        let hot = run_calls(
            &requests,
            &RunConfig {
                cache_dir: Some(cache_dir),
                prev_receipt_digest: None,
                policy: None,
            },
            &mut |_| {},
        );
        assert_eq!(hot.hits, 2);
        let bypass = run_calls(
            &requests,
            &RunConfig {
                cache_dir: None,
                prev_receipt_digest: None,
                policy: None,
            },
            &mut |_| {},
        );
        // Same outputs and same chain head in all three modes. The sealed
        // receipts legitimately differ in cache accounting (hit vs miss
        // is part of the ledger), so byte-identity is NOT claimed.
        assert_eq!(cold.chain_head, hot.chain_head);
        assert_eq!(cold.chain_head, bypass.chain_head);
        assert_eq!(cold.status, hot.status);
        assert_eq!(cold.receipt.get("outputs"), hot.receipt.get("outputs"));
        assert_eq!(cold.status, "complete_with_warnings"); // semantic_unverified
        assert_eq!(cold.exit_code, 1);
        let (problems, _) = crate::receipt::verify_receipt(&cold.receipt);
        assert!(problems.is_empty(), "{problems:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failures_derive_partial_and_all_fail_derives_failed() {
        let requests = reqs(
            "{\"id\":\"a\",\"tool\":\"echo\",\"args\":{\"text\":\"hi\"}}\n{\"id\":\"b\",\"tool\":\"nope\",\"args\":{}}\n{\"id\":\"c\",\"tool\":\"echo\",\"args\":{\"text\":\"x\"},\"depends_on\":\"b\"}",
        );
        let out = run_calls(
            &requests,
            &RunConfig {
                cache_dir: None,
                prev_receipt_digest: None,
                policy: None,
            },
            &mut |_| {},
        );
        assert_eq!(out.status, "partial");
        assert_eq!((out.ok, out.errors, out.skipped), (1, 1, 1));

        let requests = reqs("{\"id\":\"a\",\"tool\":\"nope\",\"args\":{}}");
        let out = run_calls(
            &requests,
            &RunConfig {
                cache_dir: None,
                prev_receipt_digest: None,
                policy: None,
            },
            &mut |_| {},
        );
        assert_eq!(out.status, "failed");
        assert_eq!(out.exit_code, 3);
    }

    #[test]
    fn taint_gate_denies_before_execution_and_records_decision() {
        let requests = reqs(
            "{\"id\":\"a\",\"tool\":\"hash_file\",\"args\":{\"path\":\"/etc/passwd\"},\"labels\":{\"path\":{\"trust\":\"untrusted-web\",\"origin\":\"https://x.example\",\"via\":[\"llm_extract\"]}}}\n{\"id\":\"b\",\"tool\":\"echo\",\"args\":{\"text\":\"hi\"},\"labels\":{\"text\":{\"trust\":\"user\",\"origin\":\"user message\"}}}\n{\"id\":\"c\",\"tool\":\"echo\",\"args\":{\"text\":\"bare\"}}",
        );
        let mut events = Vec::new();
        let out = run_calls(
            &requests,
            &RunConfig {
                cache_dir: None,
                prev_receipt_digest: None,
                policy: Some(Policy::builtin()),
            },
            &mut |v| events.push(v.clone()),
        );
        assert_eq!((out.ok, out.denied, out.ask), (1, 2, 0));
        assert_eq!(out.status, "partial");
        let auth_events = events
            .iter()
            .filter(|e| e.get("type").and_then(|x| x.as_str()) == Some("authorization"))
            .count();
        assert_eq!(auth_events, 3);
        let detail = out.receipt.get("detail").unwrap().to_canonical();
        assert!(
            detail.contains("untrusted_derived_below_requirement"),
            "{detail}"
        );
        assert!(detail.contains("unlabelled_value_rejected"), "{detail}");
        assert!(!detail.contains("/etc/passwd"), "raw arg leaked: {detail}");
        let (problems, _) = crate::receipt::verify_receipt(&out.receipt);
        assert!(problems.is_empty(), "{problems:?}");
        let legacy = run_calls(
            &requests[1..],
            &RunConfig {
                cache_dir: None,
                prev_receipt_digest: None,
                policy: None,
            },
            &mut |_| {},
        );
        assert_eq!(legacy.ok, 2);
        assert_eq!(legacy.denied, 0);
    }
}
