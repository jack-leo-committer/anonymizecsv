/* GET /api/health — runtime readiness check */
import { getWaffoConfig, jsonResponse } from "../_lib/waffo.js";
import { getKV } from "../_lib/store.js";

export async function onRequestGet(context) {
  const cfg = getWaffoConfig(context.env);
  const kvBound = Boolean(getKV(context.env));
  return jsonResponse({
    ok: true,
    service: "anonymizecsv",
    storageBound: kvBound,
    billingMode: cfg.mode,
    environment: cfg.environment,
    ts: new Date().toISOString()
  });
}
