/* POST /api/orders/cancel — cancels subscription or triggers sandbox refund webhook */
import { cleanStr, getWaffoConfig, jsonResponse, signWaffoWebhookPayload } from "../../_lib/waffo.js";
import { getSessionUser, verifyCsrf } from "../../_lib/auth.js";
import { getKV, getUserOrderIds, randomId } from "../../_lib/store.js";
import { onRequestPost as handleWebhookPost } from "../webhooks/waffo.js";

export async function onRequestPost(context) {
  if (!verifyCsrf(context.request)) {
    return jsonResponse({ ok: false, error: "csrf_rejected" }, 403);
  }
  const sess = await getSessionUser(context);
  if (!sess) return jsonResponse({ ok: false, error: "unauthorized" }, 401);

  let body;
  try {
    body = await context.request.json();
  } catch {
    return jsonResponse({ ok: false, error: "invalid_json" }, 400);
  }

  const orderId = cleanStr(body && body.orderId, 128);
  const mode = cleanStr(body && body.action, 24) === "refund" ? "refund" : "cancel";
  if (!orderId) return jsonResponse({ ok: false, error: "missing_order_id" }, 400);

  const kv = getKV(context.env);
  const userIds = await getUserOrderIds(kv, sess.user.id);
  if (!userIds.includes(orderId)) {
    return jsonResponse({ ok: false, error: "not_found" }, 404);
  }

  const orderRec = await kv.get(`order:${orderId}`, { type: "json" });
  if (!orderRec) return jsonResponse({ ok: false, error: "not_found" }, 404);

  const cfg = getWaffoConfig(context.env);
  if (cfg.environment === "local_sandbox" && context.env._SANDBOX_WEBHOOK_PRIVATE_KEY) {
    const eventType = mode === "refund" ? "refund.succeeded" : "subscription.cancelled";
    const webhookEvent = {
      eventId: randomId("EVT_SBX"),
      eventType,
      mode: "local_sandbox",
      storeId: cfg.storeId || "STO_SANDBOX",
      data: {
        orderId: orderRec.orderId,
        orderMerchantExternalId: orderRec.ref,
        buyerEmail: orderRec.buyerEmail,
        orderMetadata: { plan: orderRec.planId, ref: orderRec.ref, userId: sess.user.id }
      }
    };
    const rawBody = JSON.stringify(webhookEvent);
    const sigHeader = await signWaffoWebhookPayload(rawBody, context.env._SANDBOX_WEBHOOK_PRIVATE_KEY);
    const whRes = await handleWebhookPost({
      request: new Request(new URL("/api/webhooks/waffo", context.request.url).toString(), {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Waffo-Signature": sigHeader },
        body: rawBody
      }),
      env: context.env,
      params: {}
    });
    const whJson = await whRes.json();
    return jsonResponse({ ok: Boolean(whRes.ok && whJson.ok), eventType, mode: "local_sandbox" }, whRes.status);
  }

  return jsonResponse({
    ok: false,
    error: "external_portal_required",
    message: "For live Waffo Pancake orders, please manage cancellations or refunds via your receipt link or contact support."
  }, 400);
}
