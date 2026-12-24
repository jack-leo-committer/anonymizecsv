/* POST /api/license/verify — validates license key, checkout ref, or orderId+email */
import { cleanStr, jsonResponse } from "../../_lib/waffo.js";
import { getSessionUser, verifyCsrf } from "../../_lib/auth.js";
import { addUserOrderId, getKV } from "../../_lib/store.js";

export async function onRequestPost(context) {
  if (!verifyCsrf(context.request)) {
    return jsonResponse({ ok: false, active: false, error: "csrf_rejected" }, 403);
  }

  let payload = {};
  try {
    const raw = await context.request.text();
    if (raw) payload = JSON.parse(raw);
  } catch {
    return jsonResponse({ ok: false, active: false, error: "invalid_json" }, 400);
  }

  const kv = getKV(context.env);
  if (!kv) return jsonResponse({ ok: false, active: false, error: "storage_not_bound" }, 503);

  const key = cleanStr(payload && payload.key, 64).toUpperCase();
  const ref = cleanStr(payload && payload.ref, 128).toUpperCase();
  const orderId = cleanStr(payload && payload.orderId, 128);
  const email = cleanStr(payload && payload.email, 160).toLowerCase();
  const attach = Boolean(payload && payload.attach);

  if (!key && !ref && !(orderId && email)) {
    return jsonResponse({ ok: false, active: false, error: "missing_lookup_field" }, 400);
  }

  let rec = null;
  if (key) {
    rec = await kv.get(`license:${key}`, { type: "json" });
    if (!rec) return jsonResponse({ ok: false, active: false, error: "not_found" });
  } else if (ref) {
    const refRec = await kv.get(`ref:${ref}`, { type: "json" });
    if (!refRec) return jsonResponse({ ok: false, active: false, pending: true });
    rec = await kv.get(`order:${refRec.orderId}`, { type: "json" });
    if (!rec) return jsonResponse({ ok: false, active: false, error: "not_found" });
  } else {
    const ordRec = await kv.get(`order:${orderId}`, { type: "json" });
    if (!ordRec || !ordRec.buyerEmail || ordRec.buyerEmail.toLowerCase() !== email) {
      return jsonResponse({ ok: false, active: false, error: "not_found" });
    }
    rec = ordRec;
  }

  if (!rec.active) {
    return jsonResponse({ ok: false, active: false, error: "revoked", status: rec.status });
  }

  // Optionally bind active license to currently logged-in account
  if (attach) {
    const sess = await getSessionUser(context);
    if (sess && sess.user) {
      const nowIso = new Date().toISOString();
      sess.user.entitlement = {
        plan: rec.planId,
        planName: rec.planName,
        billingCycle: rec.billingCycle,
        active: true,
        status: "active",
        orderId: rec.orderId,
        licenseKey: rec.key,
        currentPeriodEnd: rec.currentPeriodEnd || null,
        source: "license_attach",
        updatedAt: nowIso
      };
      sess.user.updatedAt = nowIso;
      await kv.put(`user:${sess.user.id}`, JSON.stringify(sess.user));
      await addUserOrderId(kv, sess.user.id, rec.orderId);
    }
  }

  return jsonResponse({
    ok: true,
    active: true,
    key: rec.key,
    orderId: rec.orderId,
    planId: rec.planId,
    planName: rec.planName,
    billingCycle: rec.billingCycle,
    status: rec.status,
    mode: rec.mode
  });
}
