/* POST /api/track — zero-PII daily aggregate event counter */
import { cleanStr, jsonResponse } from "../_lib/waffo.js";
import { getKV, incrementDailyStat } from "../_lib/store.js";

const ALLOWED_EVENTS = new Set([
  "page_view",
  "demo_loaded",
  "file_loaded",
  "preset_applied",
  "export_downloaded",
  "reidentify_used",
  "pro_gate_click",
  "checkout_started",
  "waitlist_submitted"
]);

export async function onRequestPost(context) {
  let payload;
  try {
    payload = await context.request.json();
  } catch {
    return jsonResponse({ ok: false, error: "invalid_json" }, 400);
  }

  const event = cleanStr(payload && payload.event, 48);
  if (!ALLOWED_EVENTS.has(event)) {
    return jsonResponse({ ok: false, error: "invalid_event" }, 400);
  }

  const kv = getKV(context.env);
  if (!kv) return jsonResponse({ ok: false, error: "storage_not_bound" }, 503);

  const country = cleanStr(context.request.cf && context.request.cf.country, 8) || "XX";
  const page = cleanStr(payload && payload.page, 80).split("?")[0] || "/";
  const referrer = cleanStr(payload && payload.referrer, 80) || "direct";
  const feature = cleanStr(payload && payload.feature, 64);

  await incrementDailyStat(kv, event, {
    country: event === "page_view" ? country : "",
    page: event === "page_view" ? page : "",
    referrer: event === "page_view" ? referrer : "",
    feature
  });

  return jsonResponse({ ok: true });
}
