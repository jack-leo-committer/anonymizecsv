/* GET /api/billing/status — public non-secret billing configuration + plan catalog */
import { PLAN_CATALOG, getWaffoConfig, jsonResponse } from "../../_lib/waffo.js";
import { getSessionUser } from "../../_lib/auth.js";

export async function onRequestGet(context) {
  const cfg = getWaffoConfig(context.env);
  const sess = await getSessionUser(context);

  const plans = Object.values(PLAN_CATALOG).map((p) => ({
    id: p.id,
    name: p.name,
    amount: p.amount,
    display: p.display,
    currency: p.currency,
    billingCycle: p.billingCycle,
    configured: cfg.mode === "local_sandbox" || Boolean(cfg.products[p.id]) || Boolean(cfg.paymentLink)
  }));

  return jsonResponse({
    ok: true,
    paymentEnabled: cfg.mode === "api" || cfg.mode === "local_sandbox" || Boolean(cfg.paymentLink),
    mode: cfg.mode,
    environment: cfg.environment,
    isSandbox: cfg.environment !== "prod",
    plans,
    entitlement: sess && sess.user ? sess.user.entitlement : null
  });
}
