/* Shared authentication, PBKDF2-SHA256 hashing, HMAC HttpOnly session cookies, CSRF & rate limiting */
import { b64ToBytes, bytesToB64, bytesToHex, cleanStr, sha256Hex } from "./waffo.js";
import { getKV } from "./store.js";

const TE = new TextEncoder();
const SESSION_COOKIE = "acsv_session";
const SESSION_TTL_SEC = 7 * 24 * 60 * 60;
const PBKDF2_ITERATIONS = 100000;

export const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function timingSafeEqualStr(a, b) {
  const sa = String(a || "");
  const sb = String(b || "");
  if (sa.length !== sb.length) return false;
  let diff = 0;
  for (let i = 0; i < sa.length; i++) {
    diff |= sa.charCodeAt(i) ^ sb.charCodeAt(i);
  }
  return diff === 0;
}

export async function hashPassword(password) {
  const salt = new Uint8Array(16);
  globalThis.crypto.getRandomValues(salt);
  const keyMat = await globalThis.crypto.subtle.importKey(
    "raw",
    TE.encode(String(password)),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await globalThis.crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
    keyMat,
    256
  );
  return `pbkdf2_sha256$${PBKDF2_ITERATIONS}$${bytesToB64(salt)}$${bytesToB64(new Uint8Array(bits))}`;
}

export async function verifyPassword(password, storedHash) {
  const parts = String(storedHash || "").split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2_sha256") return false;
  const iterations = parseInt(parts[1], 10);
  if (!Number.isFinite(iterations) || iterations < 10000 || iterations > 500000) return false;

  let salt;
  try {
    salt = b64ToBytes(parts[2]);
  } catch {
    return false;
  }

  const keyMat = await globalThis.crypto.subtle.importKey(
    "raw",
    TE.encode(String(password)),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await globalThis.crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    keyMat,
    256
  );
  return timingSafeEqualStr(bytesToB64(new Uint8Array(bits)), parts[3]);
}

function getSessionSecret(env) {
  const configured = cleanStr(env && env.SESSION_SECRET, 256);
  if (configured) return configured;
  // Deterministic fallback ONLY for local sandbox if env omitted; production MUST set SESSION_SECRET.
  if (env && env.WAFFO_ENV === "local_sandbox") {
    return "acsv-local-sandbox-ephemeral-secret-not-for-prod";
  }
  return "";
}

async function hmacSign(data, secret) {
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    TE.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await globalThis.crypto.subtle.sign("HMAC", key, TE.encode(data));
  return bytesToHex(new Uint8Array(sig));
}

export async function createSignedSessionToken(sessionId, env) {
  const secret = getSessionSecret(env);
  if (!secret) throw new Error("missing_session_secret");
  const sig = await hmacSign(sessionId, secret);
  return `${sessionId}.${sig}`;
}

export async function verifySignedSessionToken(token, env) {
  const secret = getSessionSecret(env);
  if (!secret) return null;
  const idx = String(token || "").indexOf(".");
  if (idx === -1) return null;
  const sessionId = token.slice(0, idx);
  const sig = token.slice(idx + 1);
  if (!sessionId || !sig) return null;
  const expected = await hmacSign(sessionId, secret);
  return timingSafeEqualStr(sig, expected) ? sessionId : null;
}

export function parseCookies(cookieHeader) {
  const out = {};
  const raw = String(cookieHeader || "");
  if (!raw) return out;
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

export function buildSessionCookie(token, requestUrl, maxAgeSec = SESSION_TTL_SEC) {
  const isHttps = String(requestUrl || "").startsWith("https://");
  const parts = [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSec}`
  ];
  if (isHttps) parts.push("Secure");
  return parts.join("; ");
}

export function clearSessionCookie(requestUrl) {
  return buildSessionCookie("", requestUrl, 0);
}

export function verifyCsrf(request) {
  const method = request.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") return true;

  const xrw = request.headers.get("X-Requested-With") || "";
  const origin = request.headers.get("Origin") || "";
  const reqOrigin = new URL(request.url).origin;

  if (origin && origin === reqOrigin) return true;
  if (xrw === "AnonymizeCSV" && (!origin || origin === reqOrigin)) return true;
  return false;
}

export async function createSessionForUser(kv, userId, env) {
  const idBytes = new Uint8Array(24);
  globalThis.crypto.getRandomValues(idBytes);
  const sessionId = bytesToHex(idBytes);
  const nowIso = new Date().toISOString();
  const expiresAt = new Date(Date.now() + SESSION_TTL_SEC * 1000).toISOString();
  await kv.put(
    `session:${sessionId}`,
    JSON.stringify({ sessionId, userId, createdAt: nowIso, expiresAt }),
    { expirationTtl: SESSION_TTL_SEC }
  );
  const signedToken = await createSignedSessionToken(sessionId, env);
  return { sessionId, signedToken, expiresAt };
}

export async function getSessionUser(context) {
  const kv = getKV(context.env);
  if (!kv) return null;
  const cookies = parseCookies(context.request.headers.get("Cookie"));
  const rawToken = cookies[SESSION_COOKIE];
  if (!rawToken) return null;

  const sessionId = await verifySignedSessionToken(rawToken, context.env);
  if (!sessionId) return null;

  const sess = await kv.get(`session:${sessionId}`, { type: "json" });
  if (!sess || !sess.userId) return null;
  if (sess.expiresAt && Date.parse(sess.expiresAt) < Date.now()) {
    await kv.delete(`session:${sessionId}`);
    return null;
  }

  const user = await kv.get(`user:${sess.userId}`, { type: "json" });
  if (!user) return null;

  return { user, sessionId };
}

export async function destroySession(context) {
  const kv = getKV(context.env);
  if (!kv) return;
  const cookies = parseCookies(context.request.headers.get("Cookie"));
  const rawToken = cookies[SESSION_COOKIE];
  if (!rawToken) return;
  const sessionId = await verifySignedSessionToken(rawToken, context.env);
  if (sessionId) await kv.delete(`session:${sessionId}`);
}

export function sanitizeUser(user) {
  if (!user) return null;
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    locale: user.locale || "en-US",
    createdAt: user.createdAt,
    entitlement: user.entitlement || {
      plan: "free",
      active: false,
      source: "default",
      updatedAt: user.createdAt
    }
  };
}

export async function checkLoginRateLimit(kv, email) {
  const emailHash = await sha256Hex(String(email || "").toLowerCase());
  const key = `rl:login:${emailHash}`;
  const rec = await kv.get(key, { type: "json" });
  if (rec && rec.count >= 10 && rec.resetAt > Date.now()) {
    return { allowed: false, retryAfterSec: Math.ceil((rec.resetAt - Date.now()) / 1000) };
  }
  return { allowed: true, key, rec };
}

export async function recordLoginFailure(kv, email) {
  const emailHash = await sha256Hex(String(email || "").toLowerCase());
  const key = `rl:login:${emailHash}`;
  const existing = await kv.get(key, { type: "json" });
  const now = Date.now();
  const active = existing && existing.resetAt > now;
  const next = {
    count: active ? existing.count + 1 : 1,
    resetAt: active ? existing.resetAt : now + 15 * 60 * 1000
  };
  await kv.put(key, JSON.stringify(next), { expirationTtl: 900 });
}

export async function clearLoginRateLimit(kv, email) {
  const emailHash = await sha256Hex(String(email || "").toLowerCase());
  await kv.delete(`rl:login:${emailHash}`);
}
