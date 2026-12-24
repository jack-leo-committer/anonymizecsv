/* POST /api/auth/login — verifies password with rate limiting and sets HttpOnly session cookie */
import { cleanStr, jsonResponse, sha256Hex } from "../../_lib/waffo.js";
import {
  EMAIL_RE,
  buildSessionCookie,
  checkLoginRateLimit,
  clearLoginRateLimit,
  createSessionForUser,
  recordLoginFailure,
  sanitizeUser,
  verifyCsrf,
  verifyPassword
} from "../../_lib/auth.js";
import { getKV, logEvent } from "../../_lib/store.js";

export async function onRequestPost(context) {
  if (!verifyCsrf(context.request)) {
    return jsonResponse({ ok: false, error: "csrf_rejected" }, 403);
  }
  const kv = getKV(context.env);
  if (!kv) return jsonResponse({ ok: false, error: "storage_not_bound" }, 503);

  let body;
  try {
    body = await context.request.json();
  } catch {
    return jsonResponse({ ok: false, error: "invalid_json" }, 400);
  }

  const email = cleanStr(body && body.email, 160).toLowerCase();
  const password = String((body && body.password) || "");
  if (!EMAIL_RE.test(email) || !password) {
    return jsonResponse({ ok: false, error: "invalid_credentials" }, 401);
  }

  const rl = await checkLoginRateLimit(kv, email);
  if (!rl.allowed) {
    return jsonResponse(
      { ok: false, error: "rate_limited", retryAfterSec: rl.retryAfterSec },
      429,
      { "Retry-After": String(rl.retryAfterSec) }
    );
  }

  const emailHash = await sha256Hex(email);
  const userId = await kv.get(`user_email:${emailHash}`);
  if (!userId) {
    await recordLoginFailure(kv, email);
    return jsonResponse({ ok: false, error: "invalid_credentials" }, 401);
  }

  const user = await kv.get(`user:${userId}`, { type: "json" });
  if (!user || !(await verifyPassword(password, user.passwordHash))) {
    await recordLoginFailure(kv, email);
    return jsonResponse({ ok: false, error: "invalid_credentials" }, 401);
  }

  await clearLoginRateLimit(kv, email);
  let sess;
  try {
    sess = await createSessionForUser(kv, userId, context.env);
  } catch {
    logEvent("error", "session_secret_missing", { route: "/api/auth/login" });
    return jsonResponse({ ok: false, error: "server_config_error" }, 500);
  }

  return jsonResponse(
    { ok: true, user: sanitizeUser(user) },
    200,
    { "Set-Cookie": buildSessionCookie(sess.signedToken, context.request.url) }
  );
}
