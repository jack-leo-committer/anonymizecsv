/* POST /api/webhooks/waffo — raw body RSA-SHA256 verification & entitlement state machine */
import {
  PLAN_CATALOG,
  cleanStr,
  generateLicenseKey,
  getWaffoConfig,
  jsonResponse,
  sha256Hex,
  verifyWaffoWebhook
} from "../../_lib/waffo.js";
import { addUserOrderId, getKV, incrementDailyStat, logEvent } from "../../_lib/store.js";

const GRANT_EVENTS = new Set([
  "order.completed",
  "subscription.activated",
  "subscription.payment_succeeded",
  "subscription.renewed",
  "subscription.recovered",
  "subscription.uncanceled"
]);

const CANCELING_EVENTS = new Set(["subscription.canceling"]);
const PAST_DUE_EVENTS = new Set(["subscription.past_due"]);
const REVOKE_EVENTS = new Set([
  "subscription.canceled",
  "subscription.cancelled",
  "refund.succeeded",
  "chargeback.filed"
]);

function inferPlanId(rawPlan, existingPlanId, productName) {
  if (rawPlan && PLAN_CATALOG[rawPlan]) return rawPlan;
  if (existingPlanId && PLAN_CATALOG[existingPlanId]) return existingPlanId;
  const pn = String(productName || "").toLowerCase();
  if (pn.includes("annual") || pn.includes("yearly") || pn.includes("year")) return "pro_annual";
  if (pn.includes("pass") || pn.includes("one-time") || pn.includes("onetime") || pn.includes("launch")) return "pro_pass";
  return "pro_monthly";
}

export async function onRequestPost(context) {
  const cfg = getWaffoConfig(context.env);
  const kv = getKV(context.env);

  if (!cfg.webhookPublicKey || !kv) {
    return jsonResponse({ ok: false, error: "webhook_not_configured" }, 503);
  }

  const rawBody = await context.request.text();
  const sigHeader = context.request.headers.get("X-Waffo-Signature") || "";

  const verifyRes = await verifyWaffoWebhook(rawBody, sigHeader, cfg.webhookPublicKey);
  if (!verifyRes.valid) {
    logEvent("warn", "webhook_signature_invalid", { reason: verifyRes.reason });
    return jsonResponse({ ok: false, error: "invalid_signature", reason: verifyRes.reason }, 401);
  }

  let event;
  try {
    event = JSON.parse(rawBody);
  } catch {
    return jsonResponse({ ok: false, error: "invalid_json" }, 400);
  }

  const eventType = cleanStr(event && event.eventType, 80);
  const eventId = cleanStr(event && (event.eventId || event.id), 128);
  const eventMode = cleanStr(event && event.mode, 24).toLowerCase();
  const eventStoreId = cleanStr(event && event.storeId, 128);

  if (!eventType || !eventId) {
    return jsonResponse({ ok: false, error: "missing_event_identity" }, 400);
  }
  if (eventMode && eventMode !== cfg.environment) {
    return jsonResponse({ ok: false, error: "environment_mismatch" }, 403);
  }
  if (cfg.storeId && eventStoreId && eventStoreId !== cfg.storeId) {
    return jsonResponse({ ok: false, error: "store_mismatch" }, 403);
  }

  const dedupeKey = `wh_evt:${eventType}:${eventId}`;
  if (await kv.get(dedupeKey)) {
    return jsonResponse({ ok: true, message: "success", duplicate: true });
  }

  const nowIso = new Date().toISOString();
  const data = (event && event.data) || {};
  const orderId = cleanStr(data.orderId, 128);
  const buyerEmail = cleanStr(data.buyerEmail, 160).toLowerCase();
  const metadata = (data && (data.orderMetadata || data.metadata)) || {};
  const externalRef = cleanStr(data.orderMerchantExternalId || metadata.ref, 128);

  const existing = orderId ? await kv.get(`order:${orderId}`, { type: "json" }) : null;
  const planId = inferPlanId(
    cleanStr(metadata.plan || data.planId, 32),
    existing && existing.planId,
    data.productName
  );
  const plan = PLAN_CATALOG[planId] || PLAN_CATALOG.pro_monthly;
  let userId = cleanStr(metadata.userId || (existing && existing.userId), 80);

  if (!userId && buyerEmail) {
    const emailHash = await sha256Hex(buyerEmail);
    const lookedUp = await kv.get(`user_email:${emailHash}`);
    if (lookedUp) userId = lookedUp;
  }

  if (GRANT_EVENTS.has(eventType)) {
    if (!orderId) return jsonResponse({ ok: false, error: "missing_order_id" }, 400);

    const licenseKey = (existing && existing.key) || generateLicenseKey();
    const periodEnd = data.currentPeriodEnd
      ? cleanStr(data.currentPeriodEnd, 40)
      : plan.durationDays > 0
        ? new Date(Date.now() + plan.durationDays * 86400 * 1000).toISOString()
        : null;

    const record = {
      key: licenseKey,
      orderId,
      ref: externalRef || (existing && existing.ref) || "",
      userId: userId || "",
      buyerEmail: buyerEmail || (existing && existing.buyerEmail) || "",
      planId: plan.id,
      planName: plan.name,
      billingCycle: plan.billingCycle,
      amount: cleanStr(data.amount || data.chargedAmount || data.total || (existing && existing.amount) || plan.amount, 32),
      currency: cleanStr(data.currency || (existing && existing.currency), 8) || plan.currency,
      mode: eventMode || cfg.environment,
      status: "active",
      active: true,
      currentPeriodEnd: periodEnd,
      createdAt: (existing && existing.createdAt) || nowIso,
      updatedAt: nowIso
    };

    await kv.put(`license:${licenseKey}`, JSON.stringify(record));
    await kv.put(`order:${orderId}`, JSON.stringify(record));
    if (record.ref) {
      await kv.put(`ref:${record.ref}`, JSON.stringify({
        key: licenseKey,
        orderId,
        planId: plan.id,
        active: true,
        status: "active",
        updatedAt: nowIso
      }));
    }
    if (record.userId) {
      await addUserOrderId(kv, record.userId, orderId);
      const user = await kv.get(`user:${record.userId}`, { type: "json" });
      if (user) {
        user.entitlement = {
          plan: plan.id,
          planName: plan.name,
          billingCycle: plan.billingCycle,
          active: true,
          status: "active",
          orderId,
          licenseKey,
          currentPeriodEnd: periodEnd,
          source: record.mode,
          updatedAt: nowIso
        };
        user.updatedAt = nowIso;
        await kv.put(`user:${record.userId}`, JSON.stringify(user));
      }
    }

    await incrementDailyStat(kv, "pro_purchased", { feature: plan.id });
    await kv.put(dedupeKey, JSON.stringify({ ok: true, eventType, ts: nowIso }));
    logEvent("info", "webhook_entitlement_granted", { orderId, eventType, planId: plan.id, mode: record.mode });
    return jsonResponse({
      ok: true,
      message: "success",
      eventType,
      orderId,
      licenseKey: record.mode === "local_sandbox" ? licenseKey : undefined
    });
  }

  if (CANCELING_EVENTS.has(eventType) || PAST_DUE_EVENTS.has(eventType)) {
    const nextStatus = CANCELING_EVENTS.has(eventType) ? "canceling" : "past_due";
    if (existing) {
      existing.status = nextStatus;
      existing.updatedAt = nowIso;
      await kv.put(`order:${orderId}`, JSON.stringify(existing));
      if (existing.key) await kv.put(`license:${existing.key}`, JSON.stringify(existing));
      if (existing.ref) {
        await kv.put(`ref:${existing.ref}`, JSON.stringify({
          key: existing.key,
          orderId,
          planId: existing.planId,
          active: Boolean(existing.active),
          status: nextStatus,
          updatedAt: nowIso
        }));
      }
      const targetUserId = existing.userId || userId;
      if (targetUserId) {
        const user = await kv.get(`user:${targetUserId}`, { type: "json" });
        if (user && user.entitlement) {
          user.entitlement.status = nextStatus;
          user.entitlement.updatedAt = nowIso;
          user.updatedAt = nowIso;
          await kv.put(`user:${targetUserId}`, JSON.stringify(user));
        }
      }
    }
    await kv.put(dedupeKey, JSON.stringify({ ok: true, eventType, ts: nowIso }));
    logEvent("info", "webhook_status_updated", { orderId, eventType, nextStatus });
    return jsonResponse({ ok: true, message: "success", eventType, orderId, status: nextStatus });
  }

  if (REVOKE_EVENTS.has(eventType)) {
    if (existing) {
      const isImmediateRevoke = eventType === "refund.succeeded" || eventType === "chargeback.filed";
      const nextStatus = eventType === "refund.succeeded"
        ? "refunded"
        : eventType === "chargeback.filed"
          ? "chargeback"
          : "canceled";

      existing.status = nextStatus;
      existing.active = false;
      existing.revokedReason = eventType;
      existing.updatedAt = nowIso;
      await kv.put(`order:${orderId}`, JSON.stringify(existing));
      if (existing.key) {
        await kv.put(`license:${existing.key}`, JSON.stringify(existing));
      }
      if (existing.ref) {
        await kv.put(`ref:${existing.ref}`, JSON.stringify({
          key: existing.key,
          orderId,
          planId: existing.planId,
          active: false,
          status: nextStatus,
          revokedReason: eventType,
          updatedAt: nowIso
        }));
      }
      const targetUserId = existing.userId || userId;
      if (targetUserId) {
        const user = await kv.get(`user:${targetUserId}`, { type: "json" });
        if (user) {
          user.entitlement = {
            plan: "free",
            planName: "Free Local",
            billingCycle: "none",
            active: false,
            status: nextStatus,
            orderId,
            licenseKey: isImmediateRevoke ? "" : existing.key,
            source: eventMode || cfg.environment,
            updatedAt: nowIso
          };
          user.updatedAt = nowIso;
          await kv.put(`user:${targetUserId}`, JSON.stringify(user));
        }
      }
    }
    await kv.put(dedupeKey, JSON.stringify({ ok: true, eventType, ts: nowIso }));
    logEvent("info", "webhook_entitlement_revoked", { orderId, eventType });
    return jsonResponse({ ok: true, message: "success", eventType, orderId });
  }

  await kv.put(dedupeKey, JSON.stringify({ ok: true, ignored: true, eventType, ts: nowIso }));
  return jsonResponse({ ok: true, message: "success", ignored: true, eventType });
}
