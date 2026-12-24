/* GET, POST /api/audits — stores zero-PII compliance audit summaries (hashes & counts only) */
import { cleanStr, jsonResponse } from "../_lib/waffo.js";
import { getSessionUser, verifyCsrf } from "../_lib/auth.js";
import { appendUserAudit, getKV, getUserAudits } from "../_lib/store.js";

const HEX64_RE = /^[a-f0-9]{16,64}$/i;

export async function onRequestGet(context) {
  const sess = await getSessionUser(context);
  if (!sess) return jsonResponse({ ok: false, error: "unauthorized" }, 401);
  const kv = getKV(context.env);
  const audits = await getUserAudits(kv, sess.user.id);
  return jsonResponse({ ok: true, audits });
}

export async function onRequestPost(context) {
  if (!verifyCsrf(context.request)) {
    return jsonResponse({ ok: false, error: "csrf_rejected" }, 403);
  }
  const sess = await getSessionUser(context);
  if (!sess) return jsonResponse({ ok: false, error: "unauthorized" }, 401);
  const kv = getKV(context.env);

  let body;
  try {
    body = await context.request.json();
  } catch {
    return jsonResponse({ ok: false, error: "invalid_json" }, 400);
  }

  const inputSha256 = cleanStr(body && body.inputSha256, 64);
  const outputSha256 = cleanStr(body && body.outputSha256, 64);
  if (!HEX64_RE.test(inputSha256) || !HEX64_RE.test(outputSha256)) {
    return jsonResponse({ ok: false, error: "invalid_digest" }, 400);
  }

  const auditRecord = {
    certificateId: cleanStr(body && body.certificateId, 40) || `ACSV-AUD-${Date.now()}`,
    generatedAt: cleanStr(body && body.generatedAt, 40) || new Date().toISOString(),
    preset: cleanStr(body && body.preset, 24) || "chatgpt",
    fileName: cleanStr(body && body.fileName, 120) || "dataset.csv",
    rowsProcessed: Math.max(0, Math.min(10000000, parseInt(body && body.rowsProcessed, 10) || 0)),
    columnsInput: Math.max(0, Math.min(500, parseInt(body && body.columnsInput, 10) || 0)),
    columnsDropped: Math.max(0, Math.min(500, parseInt(body && body.columnsDropped, 10) || 0)),
    cellsProtected: Math.max(0, Math.min(100000000, parseInt(body && body.cellsProtected, 10) || 0)),
    inputSha256,
    outputSha256,
    rulesApplied: (Array.isArray(body && body.rulesApplied) ? body.rulesApplied : [])
      .slice(0, 120)
      .map((r) => ({
        column: cleanStr(r && r.column, 80),
        detectedType: cleanStr(r && r.detectedType, 32),
        action: cleanStr(r && r.action, 24)
      }))
  };

  await appendUserAudit(kv, sess.user.id, auditRecord);
  return jsonResponse({ ok: true, audit: auditRecord }, 201);
}
