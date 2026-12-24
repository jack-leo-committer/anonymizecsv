/* POST /api/auth/register — creates a new account with PBKDF2-SHA256 hash & HttpOnly session */
import { cleanStr, jsonResponse, sha256Hex } from "../../_lib/waffo.js";
import {
  EMAIL_RE,
  buildSessionCookie,
  createSessionForUser,
  hashPassword,
  sanitizeUser,
  verifyCsrf
} from "../../_lib/auth.js";
import { getKV, logEvent, randomId } from "../../_lib/store.js";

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
  const name = cleanStr(body && body.name, 80) || email.split("@")[0];
  const locale = cleanStr(body && body.locale, 12) || "en-US";

  if (!EMAIL_RE.test(email)) {
    return jsonResponse({ ok: false, error: "invalid_email" }, 400);
  }
  if (password.length < 8 || password.length > 128) {
    return jsonResponse({ ok: false, error: "invalid_password" }, 400);
  }

  const emailHash = await sha256Hex(email);
  const existingId = await kv.get(`user_email:${emailHash}`);
  if (existingId) {
    return jsonResponse({ ok: false, error: "email_exists" }, 409);
  }

  const userId = randomId("usr");
  const nowIso = new Date().toISOString();
  const passwordHash = await hashPassword(password);

  const user = {
    id: userId,
    email,
    name,
    locale,
    passwordHash,
    createdAt: nowIso,
    updatedAt: nowIso,
    entitlement: {
      plan: "free",
      active: false,
      source: "default",
      updatedAt: nowIso
    }
  };

  await kv.put(`user:${userId}`, JSON.stringify(user));
  await kv.put(`user_email:${emailHash}`, userId);

  let sess;
  try {
    sess = await createSessionForUser(kv, userId, context.env);
  } catch (err) {
    logEvent("error", "session_secret_missing", { route: "/api/auth/register" });
    return jsonResponse({ ok: false, error: "server_config_error" }, 500);
  }

  logEvent("info", "user_registered", { userId });
  return jsonResponse(
    { ok: true, user: sanitizeUser(user) },
    201,
    { "Set-Cookie": buildSessionCookie(sess.signedToken, context.request.url) }
  );
}
