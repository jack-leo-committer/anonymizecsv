/* POST /api/waitlist — collects early-access email & requested plan/feature */
import { cleanStr, jsonResponse } from "../_lib/waffo.js";
import { EMAIL_RE } from "../_lib/auth.js";
import { getKV, incrementDailyStat, randomId } from "../_lib/store.js";

export async function onRequestPost(context) {
  let payload;
  try {
    payload = await context.request.json();
  } catch {
    return jsonResponse({ ok: false, error: "invalid_json" }, 400);
  }

  const email = cleanStr(payload && payload.email, 160).toLowerCase();
  if (!EMAIL_RE.test(email)) {
    return jsonResponse({ ok: false, error: "invalid_email" }, 400);
  }

  const kv = getKV(context.env);
  if (!kv) return jsonResponse({ ok: false, error: "storage_not_bound" }, 503);

  const iso = new Date().toISOString();
  const feature = cleanStr(payload && payload.feature, 80);
  const region = cleanStr(payload && payload.region, 24) || "en-US";
  const key = `waitlist:${iso}:${randomId("wl")}`;

  await kv.put(key, JSON.stringify({ email, feature, region, ts: iso }));
  await incrementDailyStat(kv, "waitlist_submitted", { feature });

  return jsonResponse({ ok: true, stored: true });
}
