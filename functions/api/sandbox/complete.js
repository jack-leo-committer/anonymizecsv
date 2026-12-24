/* POST /api/sandbox/complete — ONLY enabled when WAFFO_ENV=local_sandbox.
 * Generates a real RSA-2048 signed Waffo webhook payload and dispatches it through
 * the exact production /api/webhooks/waffo verification handler. Zero real charges.
 */
import {
  PLAN_CATALOG,
  cleanStr,
  getWaffoConfig,
  jsonResponse,
  signWaffoWebhookPayload
} from "../../_lib/waffo.js";
import { verifyCsrf } from "../../_lib/auth.js";
import { getKV, randomId } from "../../_lib/store.js";
import { onRequestPost as handleWebhookPost } from "../webhooks/waffo.js";

export async function onRequestPost(context) {
  const cfg = getWaffoConfig(context.env);
  if (cfg.environment !== "local_sandbox" || !context.env._SANDBOX_WEBHOOK_PRIVATE_KEY) {
    return jsonResponse({ ok: false, error: "sandbox_disabled" }, 403);
  }
  if (!verifyCsrf(context.request)) {
    return jsonResponse({ ok: false, error: "csrf_rejected" }, 403);
  }

  let body;
  try {
    body = await context.request.json();
  } catch {
    return jsonResponse({ ok: false, error: "invalid_json" }, 400);
  }

  const ref = cleanStr(body && body.ref, 128);
  const action = cleanStr(body && body.action, 24) || "complete";
  if (!ref) return jsonResponse({ ok: false, error: "missing_ref" }, 400);

  const kv = getKV(context.env);
  const pending = await kv.get(`pending_ref:${ref}`, { type: "json" });
  const existingRef = await kv.get(`ref:${ref}`, { type: "json" });

  const planId = (pending && pending.planId) || (existingRef && existingRef.planId) || cleanStr(body && body.plan, 32) || "pro_monthly";
  const plan = PLAN_CATALOG[planId] || PLAN_CATALOG.pro_monthly;
  const orderId = (existingRef && existingRef.orderId) || (pending && pending.orderId) || randomId("ORD_SBX");

  let eventType = "order.completed";
  if (action === "refund") eventType = "refund.succeeded";
  else if (action === "cancel") eventType = "subscription.canceled";

  const webhookEvent = {
    eventId: randomId("EVT_SBX"),
    eventType,
    mode: "local_sandbox",
    storeId: cfg.storeId || "STO_SANDBOX",
    data: {
      orderId,
      orderMerchantExternalId: ref,
      buyerEmail: (pending && pending.buyerEmail) || "sandbox@example.com",
      amount: plan.amount,
      currency: plan.currency,
      orderMetadata: {
        plan: plan.id,
        ref,
        userId: (pending && pending.userId) || ""
      }
    }
  };

  const rawBody = JSON.stringify(webhookEvent);
  const sigHeader = await signWaffoWebhookPayload(rawBody, context.env._SANDBOX_WEBHOOK_PRIVATE_KEY);

  const whRequest = new Request(new URL("/api/webhooks/waffo", context.request.url).toString(), {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Waffo-Signature": sigHeader
    },
    body: rawBody
  });

  const whRes = await handleWebhookPost({
    request: whRequest,
    env: context.env,
    params: {}
  });
  const whJson = await whRes.json();
  if (!whRes.ok || !whJson.ok) {
    return jsonResponse({ ok: false, error: "webhook_dispatch_failed", detail: whJson }, whRes.status || 500);
  }

  const refRec = await kv.get(`ref:${ref}`, { type: "json" });
  return jsonResponse({
    ok: true,
    action,
    eventType,
    orderId,
    ref,
    active: Boolean(refRec && refRec.active),
    status: (refRec && refRec.status) || action,
    licenseKey: (refRec && refRec.key) || ""
  });
}
