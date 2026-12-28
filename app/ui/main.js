"use strict";
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const STATUS = {
  complete: ["clean", "✓", "完整 complete", "账目全覆盖，结论可以按回执汇报。"],
  complete_with_warnings: ["review", "!", "完整但有警告", "先读下面的「未覆盖」，没查的不能当查过。"],
  partial: ["review", "!", "部分完成 partial", "只覆盖了一部分，全称断言（全部通过之类）不成立。"],
  triaged_only: ["review", "!", "仅分诊 triaged_only", "只做了分诊，没有真正查完。"],
  failed: ["block", "×", "失败 failed", "这张回执的账目是失败状态，别按完成汇报。"],
};

function setBusy(busy, msg) {
  $("pickBtn").disabled = busy; $("demoBtn").disabled = busy;
  $("status").innerHTML = busy ? '<span class="spin"></span>' + esc(msg) : esc(msg || "");
}

function listHtml(title, items, render) {
  if (!items || !items.length) return "";
  return '<h3 style="margin:16px 20px 0;font-size:15px">' + esc(title) + "（" + items.length + '）</h3><ul class="list">' +
    items.map((it) => "<li>" + render(it) + "</li>").join("") + "</ul>";
}

function render(r) {
  const v = r.verify || {};
  const rec = r.receipt || {};
  const status = v.status || rec.status || "";
  let verdict;
  if (r.exit_code === 4 || v.ok === false) {
    verdict = ["block", "×", "校验不通过", "回执与账目对不上（可能被改过、或宣称超出了账本）。不要信它的结论。"];
  } else if (STATUS[status]) {
    verdict = STATUS[status];
  } else {
    verdict = ["error", "?", "没能验证", "验证器没有给出可读结论，看下面的原始输出。"];
  }
  const cov = rec.coverage || {};
  const scope = cov.scope || {};
  const cells = [
    ["状态 status", status || "—"],
    ["覆盖 examined/total", scope.examined != null ? scope.examined + " / " + scope.total + " " + (scope.unit || "") : "—"],
    ["未覆盖 uncovered", Array.isArray(rec.uncovered) ? rec.uncovered.length + " 项" : "—"],
    ["发现 findings", Array.isArray(rec.findings) ? rec.findings.length + " 项" : "—"],
    ["生产者 producer", rec.producer ? rec.producer.name + " " + rec.producer.version : "—"],
    ["回执摘要 digest", (v.receipt_digest || (rec.integrity || {}).receipt_digest || "—").slice(0, 16) + "…"],
  ];
  const claims = rec.claims || {};
  const html =
    '<article class="report"><div class="report-head">' +
    '<p class="report-file">' + esc(r.path.split(/[\\/]/).pop()) + "</p>" +
    '<p class="report-meta">' + esc(r.path) + "</p></div>" +
    '<div class="verdict ' + verdict[0] + '"><div class="v-ico">' + verdict[1] + "</div><div><h3>" +
    esc(verdict[2]) + "</h3><p>" + esc(verdict[3]) + "</p></div></div>" +
    '<div class="kv">' + cells.map((c) => '<div class="cell"><span>' + esc(c[0]) + "</span><b>" + esc(c[1]) + "</b></div>").join("") + "</div>" +
    listHtml("未覆盖（没查什么）", rec.uncovered, (u) =>
      '<span class="tag warn">' + esc(u.risk || "warn") + "</span><b>" + esc(u.area) + "</b> · " + esc(u.reason) +
      (u.next_step ? "<br>下一步：" + esc(u.next_step) : "")) +
    listHtml("可以声称 claims.allowed", claims.allowed, (c) => '<span class="tag ok">可说</span>' + esc(typeof c === "string" ? c : JSON.stringify(c))) +
    listHtml("禁止声称 claims.forbidden", claims.forbidden, (c) => '<span class="tag bad">别说</span>' + esc(typeof c === "string" ? c : JSON.stringify(c))) +
    listHtml("发现 findings", rec.findings, (f) => esc(typeof f === "string" ? f : JSON.stringify(f))) +
    listHtml("损失 losses", rec.losses, (f) => esc(typeof f === "string" ? f : JSON.stringify(f))) +
    (r.stderr ? '<div class="stderr-box">' + esc(r.stderr) + "</div>" : "") +
    '<pre class="raw">' + esc(r.stdout || "") + "</pre>" +
    '<div class="report-foot"><div class="exit-row"><span class="exit-code">exit ' + esc(r.exit_code) +
    "</span><span>0 完整 · 1 先读回执 · 2 用法/IO · 3 失败 · 4 校验不通过</span></div></div></article>";
  $("reports").insertAdjacentHTML("afterbegin", html);
  $("emptyState").hidden = true;
  $("clearBtn").hidden = false;
}

async function runVerify(path) {
  setBusy(true, "正在验证 " + path + " …");
  try { render(await invoke("verify_receipt", { path })); setBusy(false, "验证完成。"); }
  catch (e) { setBusy(false, "出错了：" + e); }
}

$("pickBtn").addEventListener("click", async () => {
  try {
    const p = await invoke("pick_file");
    if (p) runVerify(p);
  } catch (e) { setBusy(false, "出错了：" + e); }
});
$("demoBtn").addEventListener("click", async () => {
  setBusy(true, "正在生成样例回执并验证…");
  try { render(await invoke("demo_receipt")); setBusy(false, "样例回执验证完成。"); }
  catch (e) { setBusy(false, "出错了：" + e); }
});
$("clearBtn").addEventListener("click", () => {
  $("reports").innerHTML = ""; $("emptyState").hidden = false; $("clearBtn").hidden = true; setBusy(false, "");
});
listen("receiptvet://drag-state", (e) => $("dropZone").classList.toggle("dragging", !!e.payload));
listen("receiptvet://file-dropped", (e) => { (e.payload || []).forEach(runVerify); });
