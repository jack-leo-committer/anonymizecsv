/* GET /api/auth/me — returns sanitized current user profile & entitlement */
import { jsonResponse } from "../../_lib/waffo.js";
import { getSessionUser, sanitizeUser } from "../../_lib/auth.js";

export async function onRequestGet(context) {
  const sess = await getSessionUser(context);
  if (!sess) {
    return jsonResponse({ ok: false, error: "unauthorized" }, 401);
  }
  return jsonResponse({ ok: true, user: sanitizeUser(sess.user) });
}
