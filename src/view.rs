//! Standalone HTML receipt viewer: one self-contained file, no external
//! requests, works offline. This is the visual surface instead of a GUI
//! shell — a receipt is a document to read, not an app to operate.

use crate::i18n::Lang;
use crate::json::Value;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn text(v: Option<&Value>) -> String {
    match v {
        Some(Value::Str(s)) => esc(s),
        Some(Value::Num(n)) => esc(n),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Null) | None => "—".to_string(),
        Some(other) => esc(&other.to_canonical()),
    }
}

fn rows(items: &[Value], cols: &[&str]) -> String {
    if items.is_empty() {
        return "<tr><td colspan=\"9\" class=\"empty\">—</td></tr>".to_string();
    }
    let mut out = String::new();
    for item in items {
        out.push_str("<tr>");
        for col in cols {
            out.push_str(&format!("<td>{}</td>", text(item.get(col))));
        }
        out.push_str("</tr>");
    }
    out
}

fn arr<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(|x| x.as_arr())
        .map(|a| a.as_slice())
        .unwrap_or(&[])
}

pub fn render_html(receipt: &Value, lang: Lang) -> String {
    let status = receipt
        .get("status")
        .and_then(|s| s.as_str())
        .unwrap_or("unknown");
    let (title, labels) = match lang {
        Lang::Zh => (
            "回执 receipt/1",
            [
                "状态（由账目推导）",
                "生产者",
                "操作",
                "覆盖",
                "未覆盖（必填）",
                "发现",
                "损失账本",
                "对账",
                "可以声称",
                "禁止声称",
                "输入",
                "输出",
                "完整性",
            ],
        ),
        Lang::En => (
            "Receipt receipt/1",
            [
                "Status (derived from the ledger)",
                "Producer",
                "Operation",
                "Coverage",
                "Uncovered (mandatory)",
                "Findings",
                "Losses",
                "Reconciliation",
                "Allowed claims",
                "Forbidden claims",
                "Inputs",
                "Outputs",
                "Integrity",
            ],
        ),
    };
    let producer = receipt.get("producer").cloned().unwrap_or(Value::Null);
    let coverage = receipt.get("coverage").cloned().unwrap_or(Value::Null);
    let scope = coverage.get("scope").cloned().unwrap_or(Value::Null);
    let claims = receipt.get("claims").cloned().unwrap_or(Value::Null);
    let integrity = receipt.get("integrity").cloned().unwrap_or(Value::Null);
    let claim_list = |key: &str| -> String {
        let items = arr(&claims, key);
        if items.is_empty() {
            return "<li>—</li>".to_string();
        }
        items
            .iter()
            .map(|c| format!("<li>{}</li>", text(Some(c))))
            .collect::<Vec<_>>()
            .join("")
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="{html_lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} — receiptvet</title>
<style>
body{{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:2rem auto;max-width:880px;padding:0 1rem;line-height:1.55;color:#1a1a1a;background:#fff}}
@media(prefers-color-scheme:dark){{body{{color:#e8e8e8;background:#16181d}}th,td{{border-color:#333}}th{{background:#22252c}}.card{{border-color:#333}}}}
h1{{font-size:1.4rem}}h2{{font-size:1.05rem;margin-top:1.8rem}}
.status{{display:inline-block;padding:.25rem .8rem;border-radius:999px;font-weight:600;border:1px solid currentColor}}
.complete{{color:#137333}}.complete_with_warnings{{color:#b06000}}.partial,.triaged_only{{color:#c5221f}}.failed{{color:#fff;background:#c5221f}}
table{{border-collapse:collapse;width:100%;font-size:.92rem}}
th,td{{border:1px solid #ddd;padding:.4rem .6rem;text-align:left;vertical-align:top;word-break:break-all}}
th{{background:#f4f4f5}}.empty{{color:#888;text-align:center}}
code{{font-size:.85em;word-break:break-all}}.card{{border:1px solid #ddd;border-radius:12px;padding:1rem 1.2rem}}
</style>
</head>
<body>
<h1>{title}</h1>
<p>{l0}: <span class="status {status}">{status}</span></p>
<div class="card">
<p>{l1}: <b>{pname}</b> {pversion} · {l2}: {operation}<br>
{l3}: {examined}/{total} {unit}</p>
</div>
<h2>{l4}</h2>
<table><tr><th>area</th><th>reason</th><th>risk</th><th>next_step</th></tr>{uncovered}</table>
<h2>{l5}</h2>
<table><tr><th>id</th><th>severity</th><th>count</th><th>message</th></tr>{findings}</table>
<h2>{l6}</h2>
<table><tr><th>kind</th><th>detail</th><th>count</th><th>recoverable_by</th></tr>{losses}</table>
<h2>{l7}</h2>
<table><tr><th>equation</th><th>in</th><th>out</th><th>excluded</th><th>errored</th><th>holds</th></tr>{recon}</table>
<h2>{l8}</h2><ul>{allowed}</ul>
<h2>{l9}</h2><ul>{forbidden}</ul>
<h2>{l10}</h2>
<table><tr><th>name</th><th>bytes</th><th>sha256</th></tr>{inputs}</table>
<h2>{l11}</h2>
<table><tr><th>name</th><th>bytes</th><th>sha256</th></tr>{outputs}</table>
<h2>{l12}</h2>
<p><code>receipt_digest: {digest}</code><br><code>prev_receipt_digest: {prev}</code></p>
</body>
</html>
"#,
        html_lang = match lang {
            Lang::Zh => "zh-CN",
            Lang::En => "en",
        },
        title = title,
        status = esc(status),
        l0 = labels[0],
        l1 = labels[1],
        l2 = labels[2],
        l3 = labels[3],
        l4 = labels[4],
        l5 = labels[5],
        l6 = labels[6],
        l7 = labels[7],
        l8 = labels[8],
        l9 = labels[9],
        l10 = labels[10],
        l11 = labels[11],
        l12 = labels[12],
        pname = text(producer.get("name")),
        pversion = text(producer.get("version")),
        operation = text(receipt.get("operation")),
        examined = text(scope.get("examined")),
        total = text(scope.get("total")),
        unit = text(scope.get("unit")),
        uncovered = rows(
            arr(receipt, "uncovered"),
            &["area", "reason", "risk", "next_step"]
        ),
        findings = rows(
            arr(receipt, "findings"),
            &["id", "severity", "count", "message"]
        ),
        losses = rows(
            arr(receipt, "losses"),
            &["kind", "detail", "count", "recoverable_by"]
        ),
        recon = rows(
            arr(receipt, "reconciliation"),
            &["equation", "in", "out", "excluded", "errored", "holds"]
        ),
        allowed = claim_list("allowed"),
        forbidden = claim_list("forbidden"),
        inputs = rows(arr(receipt, "inputs"), &["name", "bytes", "sha256"]),
        outputs = rows(arr(receipt, "outputs"), &["name", "bytes", "sha256"]),
        digest = text(integrity.get("receipt_digest")),
        prev = text(integrity.get("prev_receipt_digest")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escapes_html() {
        let v = crate::json::parse(
            r#"{"status":"partial","producer":{"name":"<script>","version":"1"},"operation":"x","coverage":{"scope":{"unit":"u","examined":1,"total":2}},"uncovered":[],"findings":[],"losses":[],"reconciliation":[],"claims":{"allowed":[],"forbidden":[]},"inputs":[],"outputs":[],"integrity":{}}"#,
        )
        .unwrap();
        let html = render_html(&v, Lang::Zh);
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
    }
}
