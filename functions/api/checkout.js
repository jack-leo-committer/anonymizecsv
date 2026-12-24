/* POST /api/checkout — creates a Waffo Pancake hosted checkout session OR local sandbox checkout */
import {
  PLAN_CATALOG,
  cleanStr,
  generateExternalRef,
  getWaffoConfig,
  jsonResponse,
  signWaffoRequest
} from "../_lib/waffo.js";
import { EMAIL_RE, getSessionUser, verifyCsrf } from "../_lib/auth.js";
import { getKV, logEvent } from "../_lib/store.js";

export async function onRequestPost(context) {
  if (!verifyCsrf(context.request)) {
    return jsonResponse({ ok: false, error: "csrf_rejected" }, 403);
  }

  let payload = {};
  try {
    const raw = await context.request.text();
    if (raw) payload = JSON.parse(raw);
  } catch {
    return jsonResponse({ ok: false, error: "invalid_json" }, 400);
  }

  const planId = cleanStr(payload && payload.plan, 32) || "pro_monthly";
  const plan = PLAN_CATALOG[planId];
  if (!plan) {
    return jsonResponse({ ok: false, error: "invalid_plan" }, 400);
  }

  const sess = await getSessionUser(context);
  const rawEmail = cleanStr(
    (payload && payload.email) || (sess && sess.user && sess.user.email) || "",
    160
  ).toLowerCase();
  if (rawEmail && (!EMAIL_RE.test(rawEmail) || rawEmail.length > 160)) {
    return jsonResponse({ ok: false, error: "invalid_email" }, 400);
  }

  const cfg = getWaffoConfig(context.env);
  const externalRef = generateExternalRef();
  const reqOrigin = new URL(context.request.url).origin;
  const envOrigin = cleanStr(context.env && context.env.SITE_ORIGIN, 120).replace(/\/+$/, "");
  const origin = cfg.environment === "local_sandbox"
    ? reqOrigin
    : (/^https:\/\//i.test(envOrigin) ? envOrigin : reqOrigin);

  const kv = getKV(context.env);

  // Local RSA-2048 signed webhook sandbox (ZERO real charges)
  if (cfg.mode === "local_sandbox") {
    const pending = {
      ref: externalRef,
      planId: plan.id,
      planName: plan.name,
      amount: plan.amount,
      currency: plan.currency,
      billingCycle: plan.billingCycle,
      buyerEmail: rawEmail || "sandbox@example.com",
      userId: sess && sess.user ? sess.user.id : "",
      mode: "local_sandbox",
      status: "pending",
      ts: new Date().toISOString()
    };
    if (kv) {
      await kv.put(`pending_ref:${externalRef}`, JSON.stringify(pending), { expirationTtl: 86400 });
    }
    const checkoutUrl = `${origin}/checkout-sandbox/?ref=${encodeURIComponent(externalRef)}&plan=${encodeURIComponent(plan.id)}`;
    logEvent("info", "sandbox_checkout_created", { ref: externalRef, planId: plan.id });
    return jsonResponse({
      ok: true,
      mode: "local_sandbox",
      environment: "local_sandbox",
      checkoutUrl,
      ref: externalRef,
      plan
    });
  }

  if (!cfg.apiReady) {
    if (cfg.paymentLink) {
      return jsonResponse({ ok: true, mode: "payment_link", checkoutUrl: cfg.paymentLink, plan });
    }
    return jsonResponse({
      ok: false,
      mode: "waitlist",
      configured: false,
      message: "Live checkout is not configured yet. Please join the early-bird waitlist."
    }, 503);
  }

  const productId = cfg.products[plan.id];
  if (!productId) {
    return jsonResponse({ ok: false, error: "product_not_configured" }, 503);
  }

  const path = "/v1/actions/checkout/create-session";
  const bodyObj = {
    productId,
    currency: plan.currency,
    successUrl: `${origin}/pricing/?checkout=success&ref=${externalRef}`,
    orderMerchantExternalId: externalRef,
    darkMode: true,
    allowPromotionCodes: true,
    expiresInSeconds: 3600,
    metadata: {
      plan: plan.id,
      ref: externalRef,
      userId: sess && sess.user ? sess.user.id : ""
    }
  };
  if (rawEmail && rawEmail.length <= 64) bodyObj.buyerEmail = rawEmail;

  const bodyStr = JSON.stringify(bodyObj);
  let authHeaders;
  try {
    const signed = await signWaffoRequest("POST", path, bodyStr, cfg.privateKey);
    authHeaders = {
      "Content-Type": "application/json",
      "X-Merchant-Id": cfg.merchantId,
      "X-Timestamp": signed.timestamp,
      "X-Signature": signed.signature
    };
  } catch {
    logEvent("error", "waffo_signing_failed", { planId: plan.id });
    return jsonResponse({ ok: false, error: "signing_failed" }, 500);
  }

  let upstream;
  try {
    upstream = await fetch(`${cfg.baseUrl}${path}`, {
      method: "POST",
      headers: authHeaders,
      body: bodyStr
    });
  } catch {
    return jsonResponse({ ok: false, error: "payment_gateway_unreachable" }, 502);
  }

  let upData = null;
  try {
    upData = await upstream.json();
  } catch {
    upData = null;
  }

  const session = (upData && upData.data && typeof upData.data === "object") ? upData.data : upData;
  if (!upstream.ok || !session || !session.checkoutUrl) {
    logEvent("error", "waffo_checkout_failed", { status: upstream.status, planId: plan.id });
    return jsonResponse({ ok: false, error: "checkout_creation_failed", status: upstream.status }, 502);
  }

  if (kv) {
    await kv.put(
      `pending_ref:${externalRef}`,
      JSON.stringify({
        ref: externalRef,
        planId: plan.id,
        sessionId: session.sessionId || "",
        buyerEmail: rawEmail,
        userId: sess && sess.user ? sess.user.id : "",
        mode: cfg.environment,
        ts: new Date().toISOString()
      }),
      { expirationTtl: 86400 }
    );
  }

  return jsonResponse({
    ok: true,
    mode: "api",
    environment: cfg.environment,
    checkoutUrl: session.checkoutUrl,
    sessionId: session.sessionId || "",
    ref: externalRef,
    plan
  });
}
