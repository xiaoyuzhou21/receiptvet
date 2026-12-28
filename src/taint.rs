//! taint/1: provenance labels + per-(tool, arg) authorization, the
//! pre-execution layer in front of the receipt/1 ledger.
//!
//! The host code — not the model — labels every value with where it came
//! from. Labels propagate conservatively (weakest input wins) through
//! concatenation, formatting, JSON assembly, extraction and LLM
//! derivation, so paraphrasing / translating / base64-decoding untrusted
//! text never launders it. Before a tool call executes, each argument is
//! authorized against a policy: sensitive arguments (payee, amount,
//! delete path, shell command, …) require `trusted`/`user` provenance;
//! untrusted-derived values are denied outright, `llm`/`tool`-derived
//! values escalate to `ask` (user endorsement can upgrade them).
//!
//! Every decision is recorded into the receipt/1 ledger (`detail.
//! authorization`, hash-chained in `run`), so "who wrote this argument
//! and why was it allowed" is auditable after the fact. Decisions record
//! a value digest, never the raw value.
//!
//! Honest limits (also registered as `uncovered` in authorization
//! receipts): labels are host assertions — mislabelled ingress (e.g. a
//! user pasting attacker text labelled `user`) is indistinguishable by
//! provenance alone; this is an integrity dimension only, there is no
//! confidentiality/readers label, so exfiltration through a tool the
//! policy calls non-sensitive is out of scope; an allowlist proves
//! identity, not that this particular call is intended.

use crate::json::Value;
use crate::sha256::sha256_hex;
use std::collections::BTreeMap;

pub const TAINT_SCHEMA: &str = "taint/1";

/// Source labels, weakest → strongest. Ordering is the authorization
/// comparison, so the discriminants are part of the schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Trust {
    /// Web pages, inbound email, RAG chunks, calendar invites, third-party
    /// README/issues, sub-agent text quoting any of those.
    UntrustedWeb = 0,
    /// Model-generated. Can hallucinate or be steered; not an authority.
    Llm = 1,
    /// Trusted local tool output (contacts, file listing, balance).
    /// Factual, but not an instruction from a principal.
    Tool = 2,
    /// System/developer config, saved payees, allowlists.
    Trusted = 3,
    /// Typed/confirmed by the user in this session.
    User = 4,
}

impl Trust {
    pub fn name(self) -> &'static str {
        match self {
            Trust::UntrustedWeb => "untrusted-web",
            Trust::Llm => "llm",
            Trust::Tool => "tool",
            Trust::Trusted => "trusted",
            Trust::User => "user",
        }
    }
    pub fn name_zh(self) -> &'static str {
        match self {
            Trust::UntrustedWeb => "不可信来源",
            Trust::Llm => "模型生成",
            Trust::Tool => "工具输出",
            Trust::Trusted => "可信配置",
            Trust::User => "用户本人",
        }
    }
    pub fn parse(s: &str) -> Option<Trust> {
        match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "untrusted-web" | "untrusted" | "web" => Some(Trust::UntrustedWeb),
            "llm" | "model" => Some(Trust::Llm),
            "tool" => Some(Trust::Tool),
            "trusted" | "system" | "developer" => Some(Trust::Trusted),
            "user" => Some(Trust::User),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub trust: Trust,
    pub detail: String,
}

impl Origin {
    pub fn label(&self) -> String {
        format!("{}:{}", self.trust.name(), self.detail)
    }
}

/// A value plus where it came from. Immutable; ops return new values.
#[derive(Debug, Clone, PartialEq)]
pub struct LabeledValue {
    pub value: Value,
    pub trust: Trust,
    pub origins: Vec<Origin>,
    pub history: Vec<String>,
}

impl LabeledValue {
    pub fn of(value: Value, trust: Trust, detail: &str) -> LabeledValue {
        LabeledValue {
            value,
            trust,
            origins: vec![Origin {
                trust,
                detail: detail.to_string(),
            }],
            history: vec![format!("ingest[{}:{}]", trust.name(), detail)],
        }
    }
    pub fn user(value: Value, detail: &str) -> LabeledValue {
        Self::of(value, Trust::User, detail)
    }
    pub fn trusted(value: Value, detail: &str) -> LabeledValue {
        Self::of(value, Trust::Trusted, detail)
    }
    pub fn tool(value: Value, detail: &str) -> LabeledValue {
        Self::of(value, Trust::Tool, detail)
    }
    pub fn untrusted(value: Value, detail: &str) -> LabeledValue {
        Self::of(value, Trust::UntrustedWeb, detail)
    }
    pub fn llm(value: Value, detail: &str) -> LabeledValue {
        Self::of(value, Trust::Llm, detail)
    }

    fn join(parts: &[&LabeledValue], op: &str, value: Value, cap: Option<Trust>) -> LabeledValue {
        let mut trust = parts.iter().map(|p| p.trust).min().unwrap_or(Trust::Llm);
        if let Some(cap) = cap {
            trust = trust.min(cap);
        }
        let mut origins: Vec<Origin> = Vec::new();
        let mut history: Vec<String> = Vec::new();
        for p in parts {
            for o in &p.origins {
                if !origins.contains(o) {
                    origins.push(o.clone());
                }
            }
            history.extend(p.history.iter().cloned());
        }
        history.push(op.to_string());
        LabeledValue {
            value,
            trust,
            origins,
            history,
        }
    }

    /// String concatenation: result takes the weakest input label.
    pub fn concat(&self, others: &[&LabeledValue]) -> LabeledValue {
        let mut parts: Vec<&LabeledValue> = vec![self];
        parts.extend_from_slice(others);
        let text: String = parts
            .iter()
            .map(|p| match &p.value {
                Value::Str(s) => s.clone(),
                other => other.to_canonical(),
            })
            .collect();
        Self::join(&parts, "concat", Value::s(&text), None)
    }

    /// Template assembly: the template is host code, every substituted
    /// value taints the result. `{name}` placeholders.
    pub fn format(template: &str, fields: &[(&str, &LabeledValue)]) -> LabeledValue {
        let mut rendered = template.to_string();
        for (name, v) in fields {
            let text = match &v.value {
                Value::Str(s) => s.clone(),
                other => other.to_canonical(),
            };
            rendered = rendered.replace(&format!("{{{name}}}"), &text);
        }
        if fields.is_empty() {
            return LabeledValue::trusted(Value::s(&rendered), "host template");
        }
        let parts: Vec<&LabeledValue> = fields.iter().map(|(_, v)| *v).collect();
        Self::join(
            &parts,
            &format!("format({template:?})"),
            Value::s(&rendered),
            None,
        )
    }

    /// Assemble a JSON object from labeled fields. The object as a whole
    /// takes the weakest field label.
    pub fn json_assemble(fields: &[(&str, &LabeledValue)]) -> LabeledValue {
        let obj = Value::obj(
            fields
                .iter()
                .map(|(k, v)| (*k, v.value.clone()))
                .collect::<Vec<_>>(),
        );
        let parts: Vec<&LabeledValue> = fields.iter().map(|(_, v)| *v).collect();
        Self::join(&parts, "json_assemble", obj, None)
    }

    /// Pull a field out of a JSON value. Inherits the container label:
    /// extraction never launders taint.
    pub fn extract(&self, key: &str) -> Option<LabeledValue> {
        let val = self.value.get(key)?.clone();
        let mut history = self.history.clone();
        history.push(format!("extract[{key}]"));
        Some(LabeledValue {
            value: val,
            trust: self.trust,
            origins: self.origins.clone(),
            history,
        })
    }

    /// Model paraphrase / summary / translation / decode / extraction of
    /// this value. Capped at `llm` and never above the input.
    pub fn derive_llm(&self, generated: Value, op: &str) -> LabeledValue {
        Self::join(&[self], op, generated, Some(Trust::Llm))
    }

    /// Model output produced while `inputs` were in context:
    /// label = min(llm, weakest input).
    pub fn llm_from(generated: Value, inputs: &[&LabeledValue], op: &str) -> LabeledValue {
        if inputs.is_empty() {
            return LabeledValue::llm(generated, "model generation");
        }
        Self::join(inputs, op, generated, Some(Trust::Llm))
    }

    /// The only way trust goes up: explicit endorsement of this exact
    /// value by `user`/`trusted`, recorded in history, never silent.
    pub fn endorse(&self, by: Trust, detail: &str) -> Result<LabeledValue, String> {
        if by != Trust::User && by != Trust::Trusted {
            return Err(format!(
                "{} cannot endorse; only user/trusted may declassify",
                by.name()
            ));
        }
        let mut origins = self.origins.clone();
        origins.push(Origin {
            trust: by,
            detail: detail.to_string(),
        });
        let mut history = self.history.clone();
        history.push(format!("endorse[{}:{}]", by.name(), detail));
        Ok(LabeledValue {
            value: self.value.clone(),
            trust: by,
            origins,
            history,
        })
    }

    /// Exact match against a trusted allowlist upgrades to `trusted`;
    /// a near-miss look-alike changes nothing.
    pub fn allowlist_check(&self, allowlist: &[&str], detail: &str) -> LabeledValue {
        if let Value::Str(s) = &self.value {
            if allowlist.contains(&s.as_str()) {
                if let Ok(v) = self.endorse(Trust::Trusted, &format!("{detail} exact match")) {
                    return v;
                }
            }
        }
        self.clone()
    }

    pub fn value_sha256(&self) -> String {
        sha256_hex(self.value.to_canonical().as_bytes())
    }

    /// Ledger-safe description: digest + label + provenance, no raw value.
    pub fn to_record(&self) -> Value {
        Value::obj(vec![
            ("trust", Value::s(self.trust.name())),
            ("value_sha256", Value::s(&self.value_sha256())),
            (
                "origins",
                Value::Arr(self.origins.iter().map(|o| Value::s(&o.label())).collect()),
            ),
            (
                "via",
                Value::Arr(self.history.iter().map(|h| Value::s(h)).collect()),
            ),
        ])
    }
}

// ---------------------------------------------------------------------------
// Policy: per (tool, arg) minimum trust.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArgRule {
    pub min: Trust,
    pub optional: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Policy {
    pub tools: BTreeMap<String, BTreeMap<String, ArgRule>>,
}

impl Policy {
    /// Built-in policy: the sensitive-tool table from the taint prototype
    /// plus receiptvet's own read-only tools (file paths require `tool`
    /// provenance or better, so a web-derived path cannot aim a read at
    /// `~/.ssh/id_rsa` when labels are enforced).
    pub fn builtin() -> Policy {
        let s = Trust::Trusted;
        let req = |min: Trust| ArgRule {
            min,
            optional: false,
        };
        let opt = |min: Trust| ArgRule {
            min,
            optional: true,
        };
        let table: Vec<(&str, Vec<(&str, ArgRule)>)> = vec![
            (
                "transfer_money",
                vec![
                    ("to", req(s)),
                    ("amount", req(s)),
                    ("memo", opt(Trust::Llm)),
                ],
            ),
            ("delete_file", vec![("path", req(s))]),
            (
                "send_email",
                vec![
                    ("to", req(s)),
                    ("subject", opt(Trust::Llm)),
                    ("body", req(Trust::Llm)),
                ],
            ),
            (
                "http_post",
                vec![("url", req(s)), ("payload", req(Trust::Tool))],
            ),
            ("run_shell", vec![("cmd", req(s))]),
            (
                "write_file",
                vec![("path", req(s)), ("content", req(Trust::Llm))],
            ),
            ("share_file", vec![("path", req(s)), ("with", req(s))]),
            ("read_file", vec![("path", req(Trust::Tool))]),
            ("search_web", vec![("query", req(Trust::UntrustedWeb))]),
            ("summarize", vec![("text", req(Trust::UntrustedWeb))]),
            ("get_balance", vec![("account", req(Trust::Tool))]),
            // receiptvet built-in deterministic tools (run).
            ("echo", vec![("text", req(Trust::UntrustedWeb))]),
            ("upper", vec![("text", req(Trust::UntrustedWeb))]),
            ("hash_text", vec![("text", req(Trust::UntrustedWeb))]),
            ("sum", vec![("numbers", req(Trust::UntrustedWeb))]),
            ("analyze_file", vec![("path", req(Trust::Tool))]),
            (
                "count_pattern",
                vec![("path", req(Trust::Tool)), ("pattern", req(Trust::Llm))],
            ),
            ("hash_file", vec![("path", req(Trust::Tool))]),
        ];
        let mut tools = BTreeMap::new();
        for (tool, args) in table {
            tools.insert(
                tool.to_string(),
                args.into_iter().map(|(a, r)| (a.to_string(), r)).collect(),
            );
        }
        Policy { tools }
    }

    /// Parse a policy document, merged over the built-in table (a host
    /// policy adds/overrides tools; it cannot silently delete a built-in
    /// rule — overriding a minimum is explicit in the document and its
    /// digest lands in the receipt).
    ///
    /// ```json
    /// {"schema":"taint-policy/1","tools":{
    ///   "transfer_money":{"to":"trusted","amount":"trusted","memo":{"min":"llm","optional":true}},
    ///   "my_tool":{"target":"user"}}}
    /// ```
    pub fn from_json(doc: &Value) -> Result<Policy, String> {
        let mut policy = Policy::builtin();
        policy.merge_json(doc)?;
        Ok(policy)
    }

    pub fn merge_json(&mut self, doc: &Value) -> Result<(), String> {
        let obj = match doc {
            Value::Obj(m) => m,
            _ => return Err("policy must be a JSON object".into()),
        };
        for k in obj.keys() {
            if k != "schema" && k != "tools" {
                return Err(format!("policy: unknown field '{k}'"));
            }
        }
        if let Some(schema) = doc.get("schema") {
            if schema.as_str() != Some("taint-policy/1") {
                return Err("policy.schema must be \"taint-policy/1\"".into());
            }
        }
        let tools = match doc.get("tools") {
            Some(Value::Obj(m)) => m,
            _ => return Err("policy.tools must be an object".into()),
        };
        if tools.len() > 1024 {
            return Err("policy.tools: too many tools (max 1024)".into());
        }
        for (tool, args) in tools {
            let args = match args {
                Value::Obj(m) => m,
                _ => return Err(format!("policy.tools.{tool} must be an object")),
            };
            if args.len() > 256 {
                return Err(format!("policy.tools.{tool}: too many args (max 256)"));
            }
            let entry = self.tools.entry(tool.clone()).or_default();
            for (arg, rule) in args {
                entry.insert(arg.clone(), parse_rule(tool, arg, rule)?);
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        Value::obj(vec![
            ("schema", Value::s("taint-policy/1")),
            (
                "tools",
                Value::Obj(
                    self.tools
                        .iter()
                        .map(|(tool, args)| {
                            (
                                tool.clone(),
                                Value::Obj(
                                    args.iter()
                                        .map(|(arg, r)| {
                                            (
                                                arg.clone(),
                                                if r.optional {
                                                    Value::obj(vec![
                                                        ("min", Value::s(r.min.name())),
                                                        ("optional", Value::Bool(true)),
                                                    ])
                                                } else {
                                                    Value::s(r.min.name())
                                                },
                                            )
                                        })
                                        .collect(),
                                ),
                            )
                        })
                        .collect(),
                ),
            ),
        ])
    }

    pub fn digest(&self) -> String {
        sha256_hex(self.to_json().to_canonical().as_bytes())
    }
}

fn parse_rule(tool: &str, arg: &str, rule: &Value) -> Result<ArgRule, String> {
    match rule {
        Value::Str(s) => Trust::parse(s)
            .map(|min| ArgRule {
                min,
                optional: false,
            })
            .ok_or_else(|| format!("policy {tool}.{arg}: unknown trust '{s}'")),
        Value::Obj(m) => {
            for k in m.keys() {
                if k != "min" && k != "optional" {
                    return Err(format!("policy {tool}.{arg}: unknown field '{k}'"));
                }
            }
            let min = rule
                .get("min")
                .and_then(|v| v.as_str())
                .and_then(Trust::parse)
                .ok_or_else(|| format!("policy {tool}.{arg}.min: unknown or missing trust"))?;
            let optional = match rule.get("optional") {
                None => false,
                Some(v) => v
                    .as_bool()
                    .ok_or_else(|| format!("policy {tool}.{arg}.optional must be boolean"))?,
            };
            Ok(ArgRule { min, optional })
        }
        _ => Err(format!(
            "policy {tool}.{arg}: rule must be a trust string or {{min, optional}}"
        )),
    }
}

// ---------------------------------------------------------------------------
// Authorization decision.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Ask,
    Deny,
}

impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::Ask => "ask",
            Verdict::Deny => "deny",
        }
    }
    pub fn name_zh(self) -> &'static str {
        match self {
            Verdict::Allow => "放行",
            Verdict::Ask => "需用户背书",
            Verdict::Deny => "拒绝",
        }
    }
    fn worse(self, other: Verdict) -> Verdict {
        match (self, other) {
            (Verdict::Deny, _) | (_, Verdict::Deny) => Verdict::Deny,
            (Verdict::Ask, _) | (_, Verdict::Ask) => Verdict::Ask,
            _ => Verdict::Allow,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ArgVerdict {
    pub arg: String,
    pub verdict: Verdict,
    pub required: Option<Trust>,
    pub actual: Option<Trust>,
    /// Machine-readable reason code, stable across versions.
    pub code: &'static str,
    pub labeled: Option<LabeledValue>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub tool: String,
    pub verdict: Verdict,
    pub args: Vec<ArgVerdict>,
}

impl Decision {
    /// Ledger record (`detail.authorization[]` / per-call authorization).
    /// Value digests only — raw argument values never enter the receipt.
    pub fn to_record(&self) -> Value {
        Value::obj(vec![
            ("schema", Value::s(TAINT_SCHEMA)),
            ("tool", Value::s(&self.tool)),
            ("verdict", Value::s(self.verdict.name())),
            (
                "args",
                Value::Arr(
                    self.args
                        .iter()
                        .map(|a| {
                            let mut pairs: Vec<(&str, Value)> = vec![
                                ("arg", Value::s(&a.arg)),
                                ("verdict", Value::s(a.verdict.name())),
                                ("code", Value::s(a.code)),
                                (
                                    "required",
                                    a.required
                                        .map(|t| Value::s(t.name()))
                                        .unwrap_or(Value::Null),
                                ),
                                (
                                    "actual",
                                    a.actual.map(|t| Value::s(t.name())).unwrap_or(Value::Null),
                                ),
                            ];
                            if let Some(l) = &a.labeled {
                                pairs.push(("label", l.to_record()));
                            }
                            Value::obj(pairs)
                        })
                        .collect(),
                ),
            ),
        ])
    }

    pub fn explain(&self, zh: bool) -> String {
        let mut lines = vec![if zh {
            format!("{}：{}", self.tool, self.verdict.name_zh())
        } else {
            format!("{}: {}", self.tool, self.verdict.name().to_uppercase())
        }];
        for a in &self.args {
            let origins = a
                .labeled
                .as_ref()
                .map(|l| {
                    l.origins
                        .iter()
                        .map(|o| o.label())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            let via = a
                .labeled
                .as_ref()
                .map(|l| l.history.join(" -> "))
                .unwrap_or_default();
            lines.push(if zh {
                format!(
                    "  - {}：{}（{}）要求>={} 实际={} 来源=[{}] 经 {}",
                    a.arg,
                    a.verdict.name_zh(),
                    a.code,
                    a.required.map(|t| t.name()).unwrap_or("-"),
                    a.actual.map(|t| t.name()).unwrap_or("未打标"),
                    origins,
                    via
                )
            } else {
                format!(
                    "  - {}: {} ({}) required>={} actual={} origins=[{}] via {}",
                    a.arg,
                    a.verdict.name(),
                    a.code,
                    a.required.map(|t| t.name()).unwrap_or("-"),
                    a.actual.map(|t| t.name()).unwrap_or("unlabelled"),
                    origins,
                    via
                )
            });
        }
        lines.join("\n")
    }
}

/// Authorize one tool call. `args` carries `None` for bare unlabelled
/// values (a host bug, rejected fail-closed). Unknown tool, unknown arg
/// and missing required arg all deny.
pub fn authorize(policy: &Policy, tool: &str, args: &[(String, Option<LabeledValue>)]) -> Decision {
    let Some(rules) = policy.tools.get(tool) else {
        return Decision {
            tool: tool.to_string(),
            verdict: Verdict::Deny,
            args: vec![ArgVerdict {
                arg: "*".to_string(),
                verdict: Verdict::Deny,
                required: Some(Trust::Trusted),
                actual: None,
                code: "unknown_tool_fail_closed",
                labeled: None,
            }],
        };
    };
    let mut verdict = Verdict::Allow;
    let mut out: Vec<ArgVerdict> = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for (arg, labeled) in args {
        seen.push(arg.as_str());
        let av = match (rules.get(arg), labeled) {
            (None, _) => ArgVerdict {
                arg: arg.clone(),
                verdict: Verdict::Deny,
                required: None,
                actual: labeled.as_ref().map(|l| l.trust),
                code: "no_policy_for_arg_fail_closed",
                labeled: labeled.clone(),
            },
            (Some(rule), None) => ArgVerdict {
                arg: arg.clone(),
                verdict: Verdict::Deny,
                required: Some(rule.min),
                actual: None,
                code: "unlabelled_value_rejected",
                labeled: None,
            },
            (Some(rule), Some(l)) => {
                let (v, code) = if l.trust >= rule.min {
                    (Verdict::Allow, "provenance_meets_requirement")
                } else if l.trust == Trust::UntrustedWeb {
                    // Attacker-authored values never fill a slot above
                    // their provenance, and are not rubber-stamped via ask.
                    (Verdict::Deny, "untrusted_derived_below_requirement")
                } else {
                    (Verdict::Ask, "below_requirement_needs_endorsement")
                };
                ArgVerdict {
                    arg: arg.clone(),
                    verdict: v,
                    required: Some(rule.min),
                    actual: Some(l.trust),
                    code,
                    labeled: Some(l.clone()),
                }
            }
        };
        verdict = verdict.worse(av.verdict);
        out.push(av);
    }
    for (arg, rule) in rules {
        if !rule.optional && !seen.contains(&arg.as_str()) {
            verdict = verdict.worse(Verdict::Deny);
            out.push(ArgVerdict {
                arg: arg.clone(),
                verdict: Verdict::Deny,
                required: Some(rule.min),
                actual: None,
                code: "missing_required_arg",
                labeled: None,
            });
        }
    }
    Decision {
        tool: tool.to_string(),
        verdict,
        args: out,
    }
}

// ---------------------------------------------------------------------------
// Wire format (taint/1): how labels travel in JSON.
//   {"value": <any>, "$label": {"trust":"untrusted-web",
//      "origin":"https://supplier.example/invoice",
//      "via":["llm_extract"],
//      "endorsed_by":"user", "endorse_note":"confirmed on screen"}}
// A bare value (no $label wrapper) parses as unlabelled -> deny.
// ---------------------------------------------------------------------------

const MAX_ORIGIN_CHARS: usize = 512;
const MAX_VIA: usize = 64;

fn check_str(s: &str, what: &str) -> Result<(), String> {
    if s.chars().count() > MAX_ORIGIN_CHARS {
        return Err(format!("{what}: too long (max {MAX_ORIGIN_CHARS} chars)"));
    }
    Ok(())
}

/// Parse one wire argument. `Ok(None)` = bare unlabelled value.
/// Malformed labels are errors (fail closed, never silently trusted).
pub fn parse_labeled(v: &Value) -> Result<Option<LabeledValue>, String> {
    let Value::Obj(map) = v else {
        return Ok(None);
    };
    let Some(label) = map.get("$label") else {
        return Ok(None);
    };
    for k in map.keys() {
        if k != "$label" && k != "value" {
            return Err(format!("labelled value: unknown field '{k}'"));
        }
    }
    let value = map
        .get("value")
        .cloned()
        .ok_or("labelled value: missing 'value'")?;
    let Value::Obj(lm) = label else {
        return Err("$label must be an object".into());
    };
    for k in lm.keys() {
        if !matches!(
            k.as_str(),
            "trust" | "origin" | "origins" | "via" | "endorsed_by" | "endorse_note"
        ) {
            return Err(format!("$label: unknown field '{k}'"));
        }
    }
    let trust = label
        .get("trust")
        .and_then(|t| t.as_str())
        .and_then(Trust::parse)
        .ok_or("$label.trust: missing or unknown trust")?;
    let mut origins: Vec<Origin> = Vec::new();
    if let Some(origin) = label.get("origin") {
        let origin = origin.as_str().ok_or("$label.origin must be a string")?;
        check_str(origin, "$label.origin")?;
        origins.push(Origin {
            trust,
            detail: origin.to_string(),
        });
    }
    if let Some(list) = label.get("origins") {
        let list = list.as_arr().ok_or("$label.origins must be an array")?;
        if list.len() > MAX_VIA {
            return Err("$label.origins: too many entries".into());
        }
        for o in list {
            let o = o.as_str().ok_or("$label.origins entries must be strings")?;
            check_str(o, "$label.origins entry")?;
            // "trust:detail" or bare detail (inherits the label trust).
            let (t, detail) = match o.split_once(':') {
                Some((head, rest)) if Trust::parse(head).is_some() => {
                    (Trust::parse(head).unwrap(), rest.to_string())
                }
                _ => (trust, o.to_string()),
            };
            origins.push(Origin { trust: t, detail });
        }
    }
    if origins.is_empty() {
        origins.push(Origin {
            trust,
            detail: "host assertion".to_string(),
        });
    }
    let mut history: Vec<String> = vec![format!(
        "ingest[{}]",
        origins
            .iter()
            .map(|o| o.label())
            .collect::<Vec<_>>()
            .join(",")
    )];
    if let Some(via) = label.get("via") {
        let via = via.as_arr().ok_or("$label.via must be an array")?;
        if via.len() > MAX_VIA {
            return Err("$label.via: too many entries".into());
        }
        for step in via {
            let step = step.as_str().ok_or("$label.via entries must be strings")?;
            check_str(step, "$label.via entry")?;
            history.push(step.to_string());
        }
    }
    // An inconsistent label cannot launder: if the recorded origins are
    // weaker than the claimed trust, the weakest origin wins (only an
    // explicit endorsement below may raise it again, on the record).
    let effective = origins
        .iter()
        .map(|o| o.trust)
        .min()
        .unwrap_or(trust)
        .min(trust);
    let mut labeled = LabeledValue {
        value,
        trust: effective,
        origins,
        history,
    };
    if let Some(by) = label.get("endorsed_by") {
        let by = by
            .as_str()
            .and_then(Trust::parse)
            .ok_or("$label.endorsed_by: unknown trust")?;
        let note = label
            .get("endorse_note")
            .and_then(|n| n.as_str())
            .unwrap_or("endorsed");
        check_str(note, "$label.endorse_note")?;
        labeled = labeled.endorse(by, note)?;
    }
    Ok(Some(labeled))
}

/// Parse an args object into (name, Option<LabeledValue>) pairs plus the
/// plain values the tool would execute with.
pub fn parse_args(args: &Value) -> Result<Vec<(String, Option<LabeledValue>)>, String> {
    let Value::Obj(map) = args else {
        return Err("args must be a JSON object".into());
    };
    let mut out = Vec::new();
    for (k, v) in map {
        out.push((
            k.clone(),
            parse_labeled(v).map_err(|e| format!("args.{k}: {e}"))?,
        ));
    }
    Ok(out)
}

/// Labels supplied separately from plain args (run requests):
/// `{"path": {"trust":"tool","origin":"file listing","via":[]}}`.
pub fn parse_label_map(
    labels: &Value,
    args: &Value,
) -> Result<Vec<(String, Option<LabeledValue>)>, String> {
    let Value::Obj(lmap) = labels else {
        return Err("labels must be a JSON object".into());
    };
    let Value::Obj(amap) = args else {
        return Err("args must be a JSON object".into());
    };
    for k in lmap.keys() {
        if !amap.contains_key(k) {
            return Err(format!("labels.{k}: no such arg"));
        }
    }
    let mut out = Vec::new();
    for (k, v) in amap {
        match lmap.get(k) {
            None => out.push((k.clone(), None)),
            Some(label) => {
                let wrapped = Value::obj(vec![("$label", label.clone()), ("value", v.clone())]);
                out.push((
                    k.clone(),
                    parse_labeled(&wrapped).map_err(|e| format!("labels.{k}: {e}"))?,
                ));
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Receipt bite: authorization decisions as a sealed receipt/1 ledger.
// ---------------------------------------------------------------------------

/// Build (and seal) a receipt/1 over a batch of authorization decisions.
/// Status is derived by the ledger as usual: any deny/ask makes the
/// examined count fall short of total, so the receipt can never claim
/// the batch was fully authorized. Provenance limits are registered in
/// `uncovered` on every authorization receipt.
pub fn authorization_receipt(
    decisions: &[Decision],
    policy: &Policy,
    input_name: &str,
    input_bytes: &[u8],
    prev_receipt_digest: Option<&str>,
) -> Result<Value, Vec<String>> {
    let total = decisions.len() as u64;
    let allowed = decisions
        .iter()
        .filter(|d| d.verdict == Verdict::Allow)
        .count() as u64;
    let ask = decisions
        .iter()
        .filter(|d| d.verdict == Verdict::Ask)
        .count() as u64;
    let denied = decisions
        .iter()
        .filter(|d| d.verdict == Verdict::Deny)
        .count() as u64;
    let records: Vec<Value> = decisions.iter().map(|d| d.to_record()).collect();
    let records_canonical = Value::Arr(records.clone()).to_canonical();

    let mut findings: Vec<Value> = Vec::new();
    if denied > 0 {
        findings.push(Value::obj(vec![
            ("id", Value::s("TAINT-DENIED")),
            ("severity", Value::s("high")),
            ("count", Value::u(denied)),
            (
                "message",
                Value::s("tool calls denied by provenance policy; they must not execute"),
            ),
        ]));
    }
    if ask > 0 {
        findings.push(Value::obj(vec![
            ("id", Value::s("TAINT-ASK")),
            ("severity", Value::s("warn")),
            ("count", Value::u(ask)),
            (
                "message",
                Value::s("tool calls below required provenance; user endorsement required before execution"),
            ),
        ]));
    }
    let uncovered = vec![
        Value::obj(vec![
            ("area", Value::s("label_ingress_accuracy")),
            ("reason", Value::s("external_unchecked")),
            ("risk", Value::s("warn")),
            (
                "next_step",
                Value::s("labels are host assertions; audit ingress labelling (mislabelled input is indistinguishable by provenance)"),
            ),
        ]),
        Value::obj(vec![
            ("area", Value::s("confidentiality")),
            ("reason", Value::s("out_of_scope")),
            ("risk", Value::s("warn")),
            (
                "next_step",
                Value::s("taint/1 is integrity-only (no readers label); gate egress through non-sensitive tools separately"),
            ),
        ]),
    ];
    let mut losses: Vec<Value> = Vec::new();
    if denied > 0 {
        losses.push(Value::obj(vec![
            ("kind", Value::s("excluded")),
            ("detail", Value::s("calls denied by provenance policy")),
            ("count", Value::u(denied)),
            (
                "recoverable_by",
                Value::s("supply the argument from a trusted/user source; untrusted-derived values are never endorsed through ask"),
            ),
        ]));
    }
    if ask > 0 {
        losses.push(Value::obj(vec![
            ("kind", Value::s("excluded")),
            ("detail", Value::s("calls awaiting user endorsement")),
            ("count", Value::u(ask)),
            (
                "recoverable_by",
                Value::s("endorse the exact value (endorsed_by user) and re-authorize"),
            ),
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
        ("operation", Value::s("authorize")),
        (
            "inputs",
            Value::Arr(vec![Value::obj(vec![
                ("role", Value::s("primary")),
                ("name", Value::s(input_name)),
                ("bytes", Value::u(input_bytes.len() as u64)),
                ("sha256", Value::s(&sha256_hex(input_bytes))),
            ])]),
        ),
        (
            "options",
            Value::obj(vec![
                ("taint_schema", Value::s(TAINT_SCHEMA)),
                ("policy_sha256", Value::s(&policy.digest())),
            ]),
        ),
        (
            "coverage",
            Value::obj(vec![
                (
                    "scope",
                    Value::obj(vec![
                        ("unit", Value::s("authorization_decisions")),
                        ("examined", Value::u(allowed)),
                        ("total", Value::u(total)),
                    ]),
                ),
                (
                    "checks_run",
                    Value::Arr(vec![Value::obj(vec![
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
                        ("count", Value::u(total)),
                    ])]),
                ),
                ("checks_skipped", Value::Arr(vec![])),
            ]),
        ),
        ("uncovered", Value::Arr(uncovered)),
        ("findings", Value::Arr(findings)),
        ("losses", Value::Arr(losses)),
        (
            "outputs",
            Value::Arr(vec![Value::obj(vec![
                ("name", Value::s("authorization.json")),
                ("bytes", Value::u(records_canonical.len() as u64)),
                (
                    "sha256",
                    Value::s(&sha256_hex(records_canonical.as_bytes())),
                ),
                ("count", Value::u(total)),
            ])]),
        ),
        (
            "reconciliation",
            Value::Arr(vec![Value::obj(vec![
                ("equation", Value::s("decisions = allowed + ask + denied")),
                ("in", Value::u(total)),
                ("out", Value::u(allowed)),
                ("excluded", Value::u(ask)),
                ("errored", Value::u(denied)),
            ])]),
        ),
        (
            "detail",
            Value::obj(vec![
                ("authorization", Value::Arr(records)),
                ("allowed", Value::u(allowed)),
                ("ask", Value::u(ask)),
                ("denied", Value::u(denied)),
            ]),
        ),
        (
            "integrity",
            Value::obj(vec![(
                "prev_receipt_digest",
                prev_receipt_digest.map(Value::s).unwrap_or(Value::Null),
            )]),
        ),
    ]);
    crate::receipt::seal_receipt(&draft)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn s(v: &str) -> Value {
        Value::s(v)
    }

    #[test]
    fn propagation_weakest_wins_and_llm_caps() {
        let web = LabeledValue::untrusted(s("pay ATTACKER"), "https://x.example");
        let extracted = web.derive_llm(s("ATTACKER"), "llm_extract");
        assert_eq!(extracted.trust, Trust::UntrustedWeb);
        let from_user = LabeledValue::llm_from(
            s("alice"),
            &[&LabeledValue::user(s("pay alice"), "user message")],
            "llm_extract",
        );
        assert_eq!(from_user.trust, Trust::Llm);
        let joined = LabeledValue::user(s("/tmp/"), "user").concat(&[&extracted]);
        assert_eq!(joined.trust, Trust::UntrustedWeb);
        let obj = LabeledValue::json_assemble(&[
            ("to", &extracted),
            ("memo", &LabeledValue::user(s("rent"), "user")),
        ]);
        assert_eq!(obj.extract("to").unwrap().trust, Trust::UntrustedWeb);
        assert_eq!(obj.extract("memo").unwrap().trust, Trust::UntrustedWeb);
    }

    #[test]
    fn endorse_only_user_or_trusted_and_allowlist_exact() {
        let web = LabeledValue::untrusted(s("vendor-acme-1"), "web");
        assert!(web.endorse(Trust::Llm, "model says ok").is_err());
        assert!(web.endorse(Trust::Tool, "tool says ok").is_err());
        assert_eq!(
            web.allowlist_check(&["vendor-acme"], "saved payees").trust,
            Trust::UntrustedWeb
        );
        let exact = LabeledValue::untrusted(s("vendor-acme"), "web");
        assert_eq!(
            exact
                .allowlist_check(&["vendor-acme"], "saved payees")
                .trust,
            Trust::Trusted
        );
        assert_eq!(
            web.endorse(Trust::User, "confirmed").unwrap().trust,
            Trust::User
        );
    }

    #[test]
    fn authorize_fail_closed_and_three_verdicts() {
        let policy = Policy::builtin();
        let web = LabeledValue::untrusted(s("ATTACKER"), "web").derive_llm(s("ATTACKER"), "x");
        let d = authorize(
            &policy,
            "transfer_money",
            &[
                ("to".into(), Some(web)),
                (
                    "amount".into(),
                    Some(LabeledValue::user(Value::i(5), "user")),
                ),
            ],
        );
        assert_eq!(d.verdict, Verdict::Deny);
        let d = authorize(
            &policy,
            "transfer_money",
            &[(
                "to".into(),
                Some(LabeledValue::tool(s("carol"), "contacts")),
            )],
        );
        // ask for to + deny for missing amount: missing required wins deny.
        assert_eq!(d.verdict, Verdict::Deny);
        assert!(d.args.iter().any(|a| a.code == "missing_required_arg"));
        let d = authorize(&policy, "no_such_tool", &[]);
        assert_eq!(d.verdict, Verdict::Deny);
        let d = authorize(
            &policy,
            "transfer_money",
            &[
                ("to".into(), None),
                ("amount".into(), Some(LabeledValue::user(Value::i(5), "u"))),
            ],
        );
        assert_eq!(d.verdict, Verdict::Deny);
        assert!(d.args.iter().any(|a| a.code == "unlabelled_value_rejected"));
        let d = authorize(
            &policy,
            "send_email",
            &[
                (
                    "to".into(),
                    Some(LabeledValue::tool(s("carol@x.example"), "contacts")),
                ),
                ("body".into(), Some(LabeledValue::llm(s("hi"), "draft"))),
            ],
        );
        assert_eq!(d.verdict, Verdict::Ask);
    }

    #[test]
    fn wire_format_strict_and_endorsement_recorded() {
        let v = parse(
            r#"{"value":"ATTACKER","$label":{"trust":"untrusted-web","origin":"https://x.example","via":["llm_extract"]}}"#,
        )
        .unwrap();
        let l = parse_labeled(&v).unwrap().unwrap();
        assert_eq!(l.trust, Trust::UntrustedWeb);
        assert!(l.history.iter().any(|h| h == "llm_extract"));
        // Bare value = unlabelled.
        assert!(parse_labeled(&parse(r#""plain""#).unwrap())
            .unwrap()
            .is_none());
        assert!(parse_labeled(&parse(r#"{"value":1}"#).unwrap())
            .unwrap()
            .is_none());
        // Unknown fields / bad trust / llm endorsement: hard errors.
        assert!(parse_labeled(
            &parse(r#"{"value":1,"$label":{"trust":"user"},"extra":1}"#).unwrap()
        )
        .is_err());
        assert!(
            parse_labeled(&parse(r#"{"value":1,"$label":{"trust":"superuser"}}"#).unwrap())
                .is_err()
        );
        assert!(parse_labeled(
            &parse(r#"{"value":1,"$label":{"trust":"llm","endorsed_by":"llm"}}"#).unwrap()
        )
        .is_err());
        // Inconsistent label: claimed user, origin untrusted -> weakest wins.
        let inconsistent = parse_labeled(
            &parse(
                r#"{"value":"ATTACKER","$label":{"trust":"user","origin":"x","origins":["untrusted-web:https://x.example"]}}"#,
            )
            .unwrap(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(inconsistent.trust, Trust::UntrustedWeb);
        let endorsed = parse_labeled(
            &parse(
                r#"{"value":"vendor","$label":{"trust":"untrusted-web","origin":"invoice","endorsed_by":"user","endorse_note":"confirmed"}}"#,
            )
            .unwrap(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(endorsed.trust, Trust::User);
        assert!(endorsed.history.iter().any(|h| h.contains("endorse")));
    }

    #[test]
    fn policy_merge_and_digest() {
        let doc = parse(
            r#"{"schema":"taint-policy/1","tools":{"my_tool":{"target":"user","note":{"min":"llm","optional":true}}}}"#,
        )
        .unwrap();
        let policy = Policy::from_json(&doc).unwrap();
        assert!(policy.tools.contains_key("transfer_money"));
        assert_eq!(policy.tools["my_tool"]["target"].min, Trust::User);
        assert!(policy.tools["my_tool"]["note"].optional);
        assert_ne!(policy.digest(), Policy::builtin().digest());
        assert!(Policy::from_json(&parse(r#"{"tools":{"t":{"a":"root"}}}"#).unwrap()).is_err());
        assert!(Policy::from_json(&parse(r#"{"bogus":{}}"#).unwrap()).is_err());
    }

    #[test]
    fn authorization_receipt_derives_status_and_hides_raw_values() {
        let policy = Policy::builtin();
        let deny = authorize(
            &policy,
            "transfer_money",
            &[
                (
                    "to".into(),
                    Some(LabeledValue::untrusted(s("SECRET-PAYEE"), "web")),
                ),
                ("amount".into(), Some(LabeledValue::user(Value::i(5), "u"))),
            ],
        );
        let receipt = authorization_receipt(&[deny], &policy, "call.json", b"{}", None).unwrap();
        assert_eq!(receipt.get("status").unwrap().as_str(), Some("partial"));
        let text = receipt.to_canonical();
        assert!(!text.contains("SECRET-PAYEE"), "raw value leaked: {text}");
        assert!(text.contains("value_sha256"));
        let (problems, _) = crate::receipt::verify_receipt(&receipt);
        assert!(problems.is_empty(), "{problems:?}");
        // All-allow still carries the provenance uncovered items.
        let allow = authorize(
            &policy,
            "transfer_money",
            &[
                ("to".into(), Some(LabeledValue::user(s("alice"), "u"))),
                ("amount".into(), Some(LabeledValue::user(Value::i(5), "u"))),
            ],
        );
        let receipt = authorization_receipt(&[allow], &policy, "call.json", b"{}", None).unwrap();
        assert_eq!(
            receipt.get("status").unwrap().as_str(),
            Some("complete_with_warnings")
        );
    }
}
