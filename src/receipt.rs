//! receipt/1: the deterministic receipt ledger.
//!
//! Principles (see docs/receipt-1.md):
//! - Status is *derived* from the accounts, never declared by the producer.
//! - `uncovered[]` is mandatory; "not checked" and "checked, clean" must
//!   be distinguishable in data.
//! - `claims.allowed` / `claims.forbidden` make what may be claimed
//!   machine-readable, so a report cannot outrun its evidence.
//! - No volatile fields (wall clock, hostname, absolute paths) inside the
//!   receipt; no floats (ratios are integer pairs).
//! - `integrity.receipt_digest` = SHA-256 of the canonical receipt with
//!   the digest field itself removed.

use crate::json::Value;
use crate::sha256::sha256_hex;
use std::collections::BTreeMap;

pub const SCHEMA: &str = "receipt/1";
pub const CANONICALIZATION: &str = "json-sorted-keys/1";

pub const STATUSES: [&str; 5] = [
    "complete",
    "complete_with_warnings",
    "partial",
    "triaged_only",
    "failed",
];

pub const UNCOVERED_REASONS: [&str; 8] = [
    "not_implemented",
    "out_of_scope",
    "input_inaccessible",
    "truncated_by_limit",
    "sampled",
    "heuristic_only",
    "external_unchecked",
    "semantic_unverified",
];

const SEVERITIES: [&str; 4] = ["info", "warn", "high", "blocker"];
const SKIP_REASONS: [&str; 3] = ["not_applicable", "disabled_by_option", "input_inaccessible"];
const CHECK_RESULTS: [&str; 3] = ["pass", "warn", "fail"];
const LOSS_KINDS: [&str; 4] = ["excluded", "truncated", "transformed", "errored"];

/// Rank for "take the lowest status" derivation. Lower = worse.
fn rank(status: &str) -> u8 {
    match status {
        "failed" => 0,
        "triaged_only" => 1,
        "partial" => 2,
        "complete_with_warnings" => 3,
        _ => 4, // complete
    }
}

fn worse(a: &str, b: &str) -> String {
    if rank(a) <= rank(b) {
        a.to_string()
    } else {
        b.to_string()
    }
}

fn arr<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(|x| x.as_arr())
        .map(|a| a.as_slice())
        .unwrap_or(&[])
}

fn scope(v: &Value) -> (Option<u64>, Option<u64>) {
    let s = v.get("coverage").and_then(|c| c.get("scope"));
    (
        s.and_then(|s| s.get("examined")).and_then(|x| x.as_u64()),
        s.and_then(|s| s.get("total")).and_then(|x| x.as_u64()),
    )
}

/// Recompute whether one reconciliation equation holds.
pub fn equation_holds(eq: &Value) -> Option<bool> {
    let i = eq.get("in")?.as_u64()?;
    let o = eq.get("out")?.as_u64()?;
    let ex = eq.get("excluded")?.as_u64()?;
    let er = eq.get("errored")?.as_u64()?;
    Some(i == o.saturating_add(ex).saturating_add(er))
}

/// Derive status from the ledger. This is the single rule table shared by
/// sealing and verification; a producer-supplied status is never trusted.
pub fn derive_status(v: &Value) -> String {
    let mut status = "complete".to_string();
    let (examined, total) = scope(v);

    // Reconciliation failure or blocker findings: the accounts do not
    // balance, so nothing may be claimed. Failed.
    for eq in arr(v, "reconciliation") {
        if equation_holds(eq) == Some(false) {
            status = worse(&status, "failed");
        }
    }
    for f in arr(v, "findings") {
        match f.get("severity").and_then(|s| s.as_str()) {
            Some("blocker") => status = worse(&status, "failed"),
            Some("warn") | Some("high") => status = worse(&status, "complete_with_warnings"),
            _ => {}
        }
    }
    for c in arr(v.get("coverage").unwrap_or(&Value::Null), "checks_run") {
        match c.get("result").and_then(|s| s.as_str()) {
            Some("fail") => status = worse(&status, "complete_with_warnings"),
            Some("warn") => status = worse(&status, "complete_with_warnings"),
            _ => {}
        }
    }

    // Coverage denominator: unknown total can never be "complete";
    // examined < total is partial by definition.
    match (examined, total) {
        (Some(e), Some(t)) => {
            if e < t {
                status = worse(&status, "partial");
            }
            if t == 0 && e == 0 {
                // Nothing to examine is not a success to claim.
                status = worse(&status, "triaged_only");
            }
        }
        _ => {
            status = worse(&status, "partial");
        }
    }

    // Uncovered areas: high/blocker risk means partial; lesser risk still
    // forbids a clean "complete".
    for u in arr(v, "uncovered") {
        match u.get("risk").and_then(|s| s.as_str()) {
            Some("high") | Some("blocker") => status = worse(&status, "partial"),
            Some("warn") => status = worse(&status, "complete_with_warnings"),
            _ => {}
        }
    }

    // Registered losses and option-disabled checks must be read first.
    if !arr(v, "losses").is_empty() {
        status = worse(&status, "complete_with_warnings");
    }
    for l in arr(v, "losses") {
        if l.get("kind").and_then(|s| s.as_str()) == Some("truncated") {
            status = worse(&status, "partial");
        }
    }
    let coverage = v.get("coverage").cloned().unwrap_or(Value::Null);
    for c in arr(&coverage, "checks_skipped") {
        match c.get("reason").and_then(|s| s.as_str()) {
            Some("disabled_by_option") => status = worse(&status, "complete_with_warnings"),
            Some("input_inaccessible") => status = worse(&status, "partial"),
            _ => {}
        }
    }

    // No substantive output at all: triage, not completion (unless the
    // ledger already says failed, which is worse and stays).
    if arr(v, "outputs").is_empty() {
        status = worse(&status, "triaged_only");
    }
    status
}

/// Exit code convention shared by producers and consumers.
pub fn exit_code_for(status: &str) -> i32 {
    match status {
        "complete" => 0,
        "failed" => 3,
        _ => 1, // complete_with_warnings / partial / triaged_only: read first
    }
}

/// Generate machine-readable claims from the ledger when the producer did
/// not supply them. Allowed claims are scoped; forbidden claims name the
/// universal statements the evidence does not support.
pub fn generate_claims(v: &Value, status: &str) -> Value {
    let (examined, total) = scope(v);
    let unit = v
        .get("coverage")
        .and_then(|c| c.get("scope"))
        .and_then(|s| s.get("unit"))
        .and_then(|u| u.as_str())
        .unwrap_or("items");
    let mut allowed: Vec<Value> = Vec::new();
    let mut forbidden: Vec<Value> = Vec::new();
    if let (Some(e), Some(t)) = (examined, total) {
        allowed.push(Value::s(&format!("examined {e}/{t} {unit}")));
    }
    allowed.push(Value::s(&format!(
        "status is {status} as derived from the receipt ledger"
    )));
    if !arr(v, "uncovered").is_empty() {
        let areas: Vec<&str> = arr(v, "uncovered")
            .iter()
            .filter_map(|u| u.get("area").and_then(|a| a.as_str()))
            .collect();
        allowed.push(Value::s(&format!(
            "uncovered areas are registered: {}",
            areas.join(", ")
        )));
    }
    if status != "complete" {
        forbidden.push(Value::s("all items are clean"));
        forbidden.push(Value::s("input fully processed"));
        forbidden.push(Value::s("everything was checked"));
    }
    if arr(v, "uncovered")
        .iter()
        .any(|u| u.get("reason").and_then(|r| r.as_str()) == Some("semantic_unverified"))
    {
        forbidden.push(Value::s("output content is factually correct"));
    }
    Value::obj(vec![
        ("allowed", Value::Arr(allowed)),
        ("forbidden", Value::Arr(forbidden)),
    ])
}

/// Digest over the canonical receipt with `integrity.receipt_digest`
/// removed (prev_receipt_digest stays, so chains are bound).
pub fn receipt_digest(v: &Value) -> String {
    let mut clone = v.clone();
    if let Some(Value::Obj(integrity)) = clone.get_mut("integrity") {
        integrity.remove("receipt_digest");
    }
    sha256_hex(clone.to_canonical().as_bytes())
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn non_empty_str(v: &Value, key: &str) -> bool {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
}

fn check_no_floats(v: &Value, path: &str, problems: &mut Vec<String>) {
    match v {
        Value::Num(_) => {
            if !v.is_integer() {
                problems.push(format!(
                    "{path}: non-integer number in receipt (use integer pairs/enums)"
                ));
            }
        }
        Value::Arr(a) => {
            for (i, x) in a.iter().enumerate() {
                check_no_floats(x, &format!("{path}[{i}]"), problems);
            }
        }
        Value::Obj(m) => {
            for (k, x) in m {
                check_no_floats(x, &format!("{path}.{k}"), problems);
            }
        }
        _ => {}
    }
}

const VOLATILE_KEYS: [&str; 8] = [
    "timestamp",
    "created_at",
    "hostname",
    "username",
    "host",
    "user",
    "pid",
    "random_id",
];

fn check_volatile(v: &Value, path: &str, problems: &mut Vec<String>) {
    if let Value::Obj(m) = v {
        for (k, x) in m {
            if VOLATILE_KEYS.contains(&k.as_str()) {
                problems.push(format!(
                    "{path}.{k}: volatile field must not enter the receipt"
                ));
            }
            check_volatile(x, &format!("{path}.{k}"), problems);
        }
    } else if let Value::Arr(a) = v {
        for (i, x) in a.iter().enumerate() {
            check_volatile(x, &format!("{path}[{i}]"), problems);
        }
    }
}

fn check_file_entries(v: &Value, key: &str, problems: &mut Vec<String>) {
    for (i, e) in arr(v, key).iter().enumerate() {
        let at = format!("{key}[{i}]");
        match e.get("name").and_then(|n| n.as_str()) {
            Some(name) if !name.is_empty() => {
                if name.contains('/') || name.contains('\\') || name.contains(':') {
                    problems.push(format!("{at}.name: must be a basename, not a path: {name}"));
                }
            }
            _ => problems.push(format!("{at}.name: missing or empty")),
        }
        match e.get("sha256").and_then(|n| n.as_str()) {
            Some(h) if is_hex64(h) => {}
            _ => problems.push(format!("{at}.sha256: must be 64 lowercase hex chars")),
        }
        match e.get("bytes") {
            Some(b) if b.as_u64().is_some() => {}
            _ => problems.push(format!("{at}.bytes: must be a non-negative integer")),
        }
    }
}

/// Structural validation shared by seal (draft) and verify (sealed).
/// Returns every problem found; empty means the ledger is well-formed.
pub fn validate_ledger(v: &Value) -> Vec<String> {
    let mut p: Vec<String> = Vec::new();
    if !matches!(v, Value::Obj(_)) {
        return vec!["receipt must be a JSON object".to_string()];
    }
    if v.get("schema_version").and_then(|s| s.as_str()) != Some(SCHEMA) {
        p.push(format!("schema_version must be \"{SCHEMA}\""));
    }
    let producer = v.get("producer").cloned().unwrap_or(Value::Null);
    if !non_empty_str(&producer, "name") {
        p.push("producer.name: missing or empty".into());
    }
    if !non_empty_str(&producer, "version") {
        p.push("producer.version: missing or empty".into());
    }
    if !non_empty_str(v, "operation") {
        p.push("operation: missing or empty".into());
    }
    if v.get("options")
        .map(|o| !matches!(o, Value::Obj(_)))
        .unwrap_or(true)
    {
        p.push("options: must be an object recording effective options".into());
    }
    // Coverage with a denominator.
    let coverage = v.get("coverage").cloned().unwrap_or(Value::Null);
    let scope_v = coverage.get("scope").cloned().unwrap_or(Value::Null);
    if !non_empty_str(&scope_v, "unit") {
        p.push("coverage.scope.unit: missing or empty".into());
    }
    if scope_v.get("examined").and_then(|x| x.as_u64()).is_none() {
        p.push("coverage.scope.examined: must be a non-negative integer".into());
    }
    match scope_v.get("total") {
        Some(Value::Null) => {
            if !non_empty_str(&scope_v, "total_unknown_reason") {
                p.push("coverage.scope.total_unknown_reason: required when total is null".into());
            }
        }
        Some(t) if t.as_u64().is_some() => {}
        _ => p.push("coverage.scope.total: must be a non-negative integer or null".into()),
    }
    if let (Some(e), Some(t)) = scope(v) {
        if e > t {
            p.push(format!("coverage.scope: examined {e} exceeds total {t}"));
        }
    }
    for (i, c) in arr(&coverage, "checks_run").iter().enumerate() {
        if !non_empty_str(c, "id") {
            p.push(format!("coverage.checks_run[{i}].id: missing"));
        }
        match c.get("result").and_then(|r| r.as_str()) {
            Some(r) if CHECK_RESULTS.contains(&r) => {}
            _ => p.push(format!(
                "coverage.checks_run[{i}].result: must be pass|warn|fail"
            )),
        }
    }
    for (i, c) in arr(&coverage, "checks_skipped").iter().enumerate() {
        if !non_empty_str(c, "id") {
            p.push(format!("coverage.checks_skipped[{i}].id: missing"));
        }
        match c.get("reason").and_then(|r| r.as_str()) {
            Some(r) if SKIP_REASONS.contains(&r) => {}
            _ => p.push(format!(
                "coverage.checks_skipped[{i}].reason: must be not_applicable|disabled_by_option|input_inaccessible"
            )),
        }
    }
    // uncovered is mandatory: the field must exist even when empty.
    match v.get("uncovered") {
        Some(Value::Arr(items)) => {
            for (i, u) in items.iter().enumerate() {
                if !non_empty_str(u, "area") {
                    p.push(format!("uncovered[{i}].area: missing"));
                }
                match u.get("reason").and_then(|r| r.as_str()) {
                    Some(r) if UNCOVERED_REASONS.contains(&r) => {}
                    _ => p.push(format!("uncovered[{i}].reason: not in the receipt/1 enum")),
                }
                match u.get("risk").and_then(|r| r.as_str()) {
                    Some(r) if SEVERITIES.contains(&r) => {}
                    _ => p.push(format!(
                        "uncovered[{i}].risk: must be info|warn|high|blocker"
                    )),
                }
                if !non_empty_str(u, "next_step") {
                    p.push(format!("uncovered[{i}].next_step: missing (how to cover it, or who accepts the risk)"));
                }
            }
            // Empty uncovered is only self-consistent at full coverage.
            if items.is_empty() {
                let (e, t) = scope(v);
                let skipped_ok = arr(&coverage, "checks_skipped")
                    .iter()
                    .all(|c| c.get("reason").and_then(|r| r.as_str()) == Some("not_applicable"));
                if e != t || !skipped_ok {
                    p.push(
                        "uncovered is empty but coverage is not full: declare what was not covered"
                            .into(),
                    );
                }
            }
        }
        _ => p.push("uncovered: mandatory field missing (use [] only at full coverage)".into()),
    }
    for (i, f) in arr(v, "findings").iter().enumerate() {
        if !non_empty_str(f, "id") {
            p.push(format!("findings[{i}].id: missing"));
        }
        match f.get("severity").and_then(|s| s.as_str()) {
            Some(s) if SEVERITIES.contains(&s) => {}
            _ => p.push(format!(
                "findings[{i}].severity: must be info|warn|high|blocker"
            )),
        }
    }
    for (i, l) in arr(v, "losses").iter().enumerate() {
        match l.get("kind").and_then(|s| s.as_str()) {
            Some(s) if LOSS_KINDS.contains(&s) => {}
            _ => p.push(format!(
                "losses[{i}].kind: must be excluded|truncated|transformed|errored"
            )),
        }
        if !non_empty_str(l, "detail") {
            p.push(format!("losses[{i}].detail: missing"));
        }
    }
    for (i, eq) in arr(v, "reconciliation").iter().enumerate() {
        match equation_holds(eq) {
            Some(holds) => {
                if let Some(declared) = eq.get("holds").and_then(|h| h.as_bool()) {
                    if declared != holds {
                        p.push(format!(
                            "reconciliation[{i}].holds: declared {declared} but the equation {}",
                            if holds { "holds" } else { "does not hold" }
                        ));
                    }
                }
            }
            None => p.push(format!(
                "reconciliation[{i}]: in/out/excluded/errored must be non-negative integers"
            )),
        }
    }
    if v.get("inputs")
        .map(|x| !matches!(x, Value::Arr(_)))
        .unwrap_or(true)
    {
        p.push("inputs: must be an array".into());
    } else {
        check_file_entries(v, "inputs", &mut p);
    }
    if v.get("outputs")
        .map(|x| !matches!(x, Value::Arr(_)))
        .unwrap_or(true)
    {
        p.push("outputs: must be an array".into());
    } else {
        check_file_entries(v, "outputs", &mut p);
    }
    check_no_floats(v, "receipt", &mut p);
    check_volatile(v, "receipt", &mut p);
    p
}

const UNIVERSAL_CLAIMS: [&str; 10] = [
    "all clean",
    "fully processed",
    "everything was checked",
    "all items are clean",
    "no problems",
    "全部通过",
    "全部检查",
    "完整处理",
    "没有问题",
    "无问题",
];

/// Verify a sealed receipt without re-running the producer.
/// Returns (problems, derived_status).
pub fn verify_receipt(v: &Value) -> (Vec<String>, String) {
    let mut p = validate_ledger(v);
    let derived = derive_status(v);
    match v.get("status").and_then(|s| s.as_str()) {
        Some(s) if STATUSES.contains(&s) => {
            if s != derived {
                p.push(format!(
                    "status: declared \"{s}\" but the ledger derives \"{derived}\" (status is derived, not declared)"
                ));
            }
        }
        _ => p.push("status: missing or not in the receipt/1 enum".into()),
    }
    // Claims must exist and must not outrun coverage.
    let claims = v.get("claims").cloned().unwrap_or(Value::Null);
    let allowed = arr(&claims, "allowed");
    let forbidden = arr(&claims, "forbidden");
    if allowed.is_empty() {
        p.push("claims.allowed: must be a non-empty array".into());
    }
    if derived != "complete" && forbidden.is_empty() {
        p.push(
            "claims.forbidden: must name forbidden universal claims when status is not complete"
                .into(),
        );
    }
    if derived != "complete" || !arr(v, "uncovered").is_empty() {
        for a in allowed {
            if let Some(text) = a.as_str() {
                let lower = text.to_lowercase();
                for u in UNIVERSAL_CLAIMS {
                    if lower.contains(u) {
                        p.push(format!(
                            "claims.allowed contains a universal claim the ledger does not support: \"{text}\""
                        ));
                    }
                }
            }
        }
    }
    // Integrity: canonicalization label + recomputed digest.
    let integrity = v.get("integrity").cloned().unwrap_or(Value::Null);
    if integrity.get("canonicalization").and_then(|s| s.as_str()) != Some(CANONICALIZATION) {
        p.push(format!(
            "integrity.canonicalization must be \"{CANONICALIZATION}\""
        ));
    }
    match integrity.get("receipt_digest").and_then(|s| s.as_str()) {
        Some(d) if is_hex64(d) => {
            let recomputed = receipt_digest(v);
            if d != recomputed {
                p.push(
                    "integrity.receipt_digest: mismatch (receipt was altered after sealing)".into(),
                );
            }
        }
        _ => p.push("integrity.receipt_digest: missing or not 64 lowercase hex".into()),
    }
    if let Some(prev) = integrity.get("prev_receipt_digest") {
        match prev {
            Value::Null => {}
            Value::Str(s) if is_hex64(s) => {}
            _ => p.push("integrity.prev_receipt_digest: must be null or 64 lowercase hex".into()),
        }
    }
    (p, derived)
}

/// Seal a draft ledger: validate, derive status, fill claims if absent,
/// normalize reconciliation.holds, stamp integrity. A producer-supplied
/// status that disagrees with the ledger is an error, not an override.
pub fn seal_receipt(draft: &Value) -> Result<Value, Vec<String>> {
    let problems = validate_ledger(draft);
    if !problems.is_empty() {
        return Err(problems);
    }
    let derived = derive_status(draft);
    if let Some(declared) = draft.get("status").and_then(|s| s.as_str()) {
        if declared != derived {
            return Err(vec![format!(
                "status: draft declares \"{declared}\" but the ledger derives \"{derived}\"; fix the ledger or drop the declared status"
            )]);
        }
    }
    let generated_claims = generate_claims(draft, &derived);
    let mut out = draft.clone();
    if let Value::Obj(map) = &mut out {
        map.insert("status".to_string(), Value::s(&derived));
        // Normalize holds to the recomputed truth.
        if let Some(Value::Arr(eqs)) = map.get_mut("reconciliation") {
            for eq in eqs.iter_mut() {
                if let Some(holds) = equation_holds(eq) {
                    if let Value::Obj(m) = eq {
                        m.insert("holds".to_string(), Value::Bool(holds));
                    }
                }
            }
        }
        let claims_missing = match map.get("claims") {
            Some(c) => arr(c, "allowed").is_empty(),
            None => true,
        };
        if claims_missing {
            map.insert("claims".to_string(), generated_claims.clone());
        }
        // Preserve prev_receipt_digest if the draft chained to a parent.
        let prev = map
            .get("integrity")
            .and_then(|i| i.get("prev_receipt_digest"))
            .cloned()
            .unwrap_or(Value::Null);
        let mut integrity = BTreeMap::new();
        integrity.insert("canonicalization".to_string(), Value::s(CANONICALIZATION));
        integrity.insert("prev_receipt_digest".to_string(), prev);
        map.insert("integrity".to_string(), Value::Obj(integrity));
    }
    let digest = receipt_digest(&out);
    if let Some(Value::Obj(integrity)) = out.get_mut("integrity") {
        integrity.insert("receipt_digest".to_string(), Value::s(&digest));
    }
    // A sealed receipt must verify clean; if not, sealing itself failed
    // and we say so instead of emitting a false success.
    let (problems, _) = verify_receipt(&out);
    if !problems.is_empty() {
        return Err(problems);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn draft() -> Value {
        parse(
            r#"{
              "schema_version":"receipt/1",
              "producer":{"name":"demo-tool","version":"1.0.0","check_registry_version":"2026-12-28"},
              "operation":"check",
              "inputs":[{"name":"in.txt","bytes":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}],
              "options":{"strict":true},
              "coverage":{"scope":{"unit":"entries","examined":10,"total":10},
                "checks_run":[{"id":"CHK-A","result":"pass","count":10}],
                "checks_skipped":[]},
              "uncovered":[],
              "findings":[],"losses":[],
              "outputs":[{"name":"out.jsonl","bytes":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","count":10}],
              "reconciliation":[{"equation":"in = out + excluded + errored","in":10,"out":10,"excluded":0,"errored":0}]
            }"#,
        )
        .unwrap()
    }

    #[test]
    fn clean_ledger_seals_complete_and_verifies() {
        let sealed = seal_receipt(&draft()).unwrap();
        assert_eq!(sealed.get("status").unwrap().as_str(), Some("complete"));
        let (problems, derived) = verify_receipt(&sealed);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(derived, "complete");
        // Deterministic: sealing twice is byte-identical.
        assert_eq!(
            sealed.to_canonical(),
            seal_receipt(&draft()).unwrap().to_canonical()
        );
    }

    #[test]
    fn partial_coverage_cannot_claim_complete() {
        let mut d = draft();
        if let Value::Obj(m) = &mut d {
            m.insert("status".to_string(), Value::s("complete"));
        }
        // Shrink examined to 4/10 via JSON round-trip edit.
        let text = d
            .to_canonical()
            .replace("\"examined\":10", "\"examined\":4");
        let d = parse(&text).unwrap();
        assert_eq!(derive_status(&d), "partial");
        assert!(
            seal_receipt(&d).is_err(),
            "declared complete over partial ledger must be refused"
        );
    }

    #[test]
    fn uncovered_is_mandatory_and_empty_needs_full_coverage() {
        let mut d = draft();
        if let Value::Obj(m) = &mut d {
            m.remove("uncovered");
        }
        assert!(validate_ledger(&d).iter().any(|p| p.contains("uncovered")));
        let text = draft()
            .to_canonical()
            .replace("\"examined\":10", "\"examined\":4");
        let d = parse(&text).unwrap();
        assert!(validate_ledger(&d)
            .iter()
            .any(|p| p.contains("uncovered is empty")));
    }

    #[test]
    fn tampering_breaks_digest_and_status_lies_are_caught() {
        let sealed = seal_receipt(&draft()).unwrap();
        let text = sealed
            .to_canonical()
            .replace("\"examined\":10", "\"examined\":9");
        let tampered = parse(&text).unwrap();
        let (problems, _) = verify_receipt(&tampered);
        assert!(
            problems.iter().any(|p| p.contains("receipt_digest")),
            "{problems:?}"
        );
        assert!(
            problems.iter().any(|p| p.contains("status")),
            "{problems:?}"
        );
    }

    #[test]
    fn unbalanced_books_derive_failed() {
        let mut d = draft();
        if let Some(Value::Arr(eqs)) = d.get_mut("reconciliation") {
            if let Value::Obj(m) = &mut eqs[0] {
                m.insert("out".to_string(), Value::u(9));
            }
        }
        assert_eq!(derive_status(&d), "failed");
    }

    #[test]
    fn semantic_unverified_forbids_truth_claims() {
        let text = draft().to_canonical().replace(
            "\"uncovered\":[]",
            r#""uncovered":[{"area":"output_factuality","reason":"semantic_unverified","risk":"warn","next_step":"human review"}]"#,
        );
        let sealed = seal_receipt(&parse(&text).unwrap()).unwrap();
        assert_eq!(
            sealed.get("status").unwrap().as_str(),
            Some("complete_with_warnings")
        );
        let claims = sealed.get("claims").unwrap().to_canonical();
        assert!(claims.contains("factually correct"), "{claims}");
    }
}
