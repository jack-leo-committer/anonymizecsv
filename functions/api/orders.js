/* GET /api/orders — lists orders & license status for the authenticated user */
import { jsonResponse } from "../_lib/waffo.js";
import { getSessionUser } from "../_lib/auth.js";
import { getKV, getUserOrderIds } from "../_lib/store.js";

export async function onRequestGet(context) {
  const sess = await getSessionUser(context);
  if (!sess) return jsonResponse({ ok: false, error: "unauthorized" }, 401);

  const kv = getKV(context.env);
  const ids = await getUserOrderIds(kv, sess.user.id);
  const orders = [];
  for (const id of ids) {
    const rec = await kv.get(`order:${id}`, { type: "json" });
    if (rec) {
      orders.push({
        orderId: rec.orderId,
        ref: rec.ref,
        planId: rec.planId,
        planName: rec.planName,
        billingCycle: rec.billingCycle,
        amount: rec.amount,
        currency: rec.currency,
        status: rec.status,
        active: Boolean(rec.active),
        licenseKey: rec.key,
        mode: rec.mode,
        currentPeriodEnd: rec.currentPeriodEnd || null,
        createdAt: rec.createdAt,
        updatedAt: rec.updatedAt
      });
    }
  }

  return jsonResponse({
    ok: true,
    entitlement: sess.user.entitlement,
    orders
  });
}
