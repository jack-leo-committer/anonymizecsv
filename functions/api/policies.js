/* GET, POST /api/policies — stores reusable column masking rules ONLY (never raw CSV data) */
import { cleanStr, jsonResponse } from "../_lib/waffo.js";
import { getSessionUser, verifyCsrf } from "../_lib/auth.js";
import { getKV, getUserPolicies, randomId, saveUserPolicies } from "../_lib/store.js";

const FREE_POLICY_LIMIT = 2;
const VALID_ACTIONS = new Set([
  "pseudonymize", "inline_scrub", "generalize", "partial_mask", "hash", "redact", "drop", "keep"
]);

export async function onRequestGet(context) {
  const sess = await getSessionUser(context);
  if (!sess) return jsonResponse({ ok: false, error: "unauthorized" }, 401);
  const kv = getKV(context.env);
  const policies = await getUserPolicies(kv, sess.user.id);
  return jsonResponse({ ok: true, policies });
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

  const name = cleanStr(body && body.name, 80);
  const preset = cleanStr(body && body.preset, 24) || "chatgpt";
  const rawRules = Array.isArray(body && body.rules) ? body.rules : [];

  if (!name || rawRules.length === 0) {
    return jsonResponse({ ok: false, error: "invalid_policy" }, 400);
  }

  // Strictly strip any unexpected fields so no sample values or raw data can ever be persisted
  const rules = rawRules.slice(0, 120).map((r) => ({
    column: cleanStr(r && (r.column || r.name), 80),
    detectedType: cleanStr(r && r.detectedType, 32) || "none",
    action: VALID_ACTIONS.has(String(r && r.action)) ? String(r.action) : "keep"
  })).filter((r) => r.column);

  if (rules.length === 0) {
    return jsonResponse({ ok: false, error: "invalid_policy_rules" }, 400);
  }

  const ent = sess.user.entitlement || {};
  const isPro = Boolean(ent.active && (ent.plan === "pro_monthly" || ent.plan === "pro_annual" || ent.plan === "pro_pass"));
  const policies = await getUserPolicies(kv, sess.user.id);

  if (!isPro && policies.length >= FREE_POLICY_LIMIT) {
    return jsonResponse({ ok: false, error: "policy_limit_reached", limit: FREE_POLICY_LIMIT }, 403);
  }

  const policy = {
    id: randomId("pol"),
    name,
    preset,
    rules,
    createdAt: new Date().toISOString()
  };

  policies.unshift(policy);
  await saveUserPolicies(kv, sess.user.id, policies.slice(0, 100));
  return jsonResponse({ ok: true, policy }, 201);
}
