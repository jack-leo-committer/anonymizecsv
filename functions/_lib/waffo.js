/* Shared Waffo Pancake MoR crypto, plan catalog & config helper (native WebCrypto, zero deps) */

const TE = new TextEncoder();
const TD = new TextDecoder();

export const LICENSE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

export const PLAN_CATALOG = {
  pro_monthly: {
    id: "pro_monthly",
    name: "Pro Monthly",
    amount: "15.00",
    display: "$15",
    currency: "USD",
    billingCycle: "monthly",
    durationDays: 31
  },
  pro_annual: {
    id: "pro_annual",
    name: "Pro Annual",
    amount: "119.00",
    display: "$119",
    currency: "USD",
    billingCycle: "annual",
    durationDays: 366
  },
  pro_pass: {
    id: "pro_pass",
    name: "Launch Pro Pass",
    amount: "29.00",
    display: "$29",
    currency: "USD",
    billingCycle: "one-time",
    durationDays: 0
  }
};

export function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: Object.assign(
      {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff"
      },
      extraHeaders
    )
  });
}

export function cleanStr(val, maxLen) {
  return String(val || "").trim().slice(0, maxLen);
}

export function b64ToBytes(b64) {
  const clean = String(b64 || "").replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToB64(bytes) {
  let bin = "";
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin);
}

export function bytesToHex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let hex = "";
  for (let i = 0; i < arr.length; i++) hex += arr[i].toString(16).padStart(2, "0");
  return hex;
}

function derEncodeLen(len) {
  if (len < 128) return new Uint8Array([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function derWrap(tag, content) {
  const lenBytes = derEncodeLen(content.length);
  const out = new Uint8Array(1 + lenBytes.length + content.length);
  out[0] = tag;
  out.set(lenBytes, 1);
  out.set(content, 1 + lenBytes.length);
  return out;
}

function wrapPkcs1InPkcs8(pkcs1Der) {
  const version = new Uint8Array([0x02, 0x01, 0x00]);
  const algId = new Uint8Array([
    0x30, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    0x05, 0x00
  ]);
  const privateKeyOctet = derWrap(0x04, pkcs1Der);
  const body = new Uint8Array(version.length + algId.length + privateKeyOctet.length);
  body.set(version, 0);
  body.set(algId, version.length);
  body.set(privateKeyOctet, version.length + algId.length);
  return derWrap(0x30, body);
}

function normalizePemInput(rawOrB64) {
  let s = String(rawOrB64 || "").trim();
  if (!s) return "";
  s = s.replace(/\\n/g, "\n").replace(/\r\n/g, "\n").trim();
  if (s.includes("-----BEGIN ")) return s;
  try {
    const decoded = TD.decode(b64ToBytes(s));
    if (decoded.includes("-----BEGIN ")) {
      return decoded.replace(/\r\n/g, "\n").trim();
    }
  } catch {
    // Raw base64 DER body
  }
  return s;
}

export function decodePrivateKeyDer(pemOrB64) {
  const text = normalizePemInput(pemOrB64);
  if (!text) throw new Error("missing_private_key");

  if (text.includes("-----BEGIN RSA PRIVATE KEY-----")) {
    const b64 = text
      .replace("-----BEGIN RSA PRIVATE KEY-----", "")
      .replace("-----END RSA PRIVATE KEY-----", "")
      .replace(/\s+/g, "");
    return wrapPkcs1InPkcs8(b64ToBytes(b64));
  }
  if (text.includes("-----BEGIN PRIVATE KEY-----")) {
    const b64 = text
      .replace("-----BEGIN PRIVATE KEY-----", "")
      .replace("-----END PRIVATE KEY-----", "")
      .replace(/\s+/g, "");
    return b64ToBytes(b64);
  }
  return b64ToBytes(text);
}

export function decodePublicKeySpkiDer(pemOrB64) {
  const text = normalizePemInput(pemOrB64);
  if (!text) throw new Error("missing_public_key");
  const b64 = text
    .replace("-----BEGIN PUBLIC KEY-----", "")
    .replace("-----END PUBLIC KEY-----", "")
    .replace(/\s+/g, "");
  return b64ToBytes(b64);
}

export async function sha256Base64(input) {
  const buf = await globalThis.crypto.subtle.digest("SHA-256", TE.encode(String(input || "")));
  return bytesToB64(new Uint8Array(buf));
}

export async function sha256Hex(input) {
  const buf = await globalThis.crypto.subtle.digest("SHA-256", TE.encode(String(input || "")));
  return bytesToHex(new Uint8Array(buf));
}

export async function signWaffoRequest(method, path, bodyStr, privateKeyPem, timestampSec) {
  const ts = String(timestampSec != null ? timestampSec : Math.floor(Date.now() / 1000));
  const bodyHash = await sha256Base64(bodyStr || "");
  const canonical = `${String(method || "POST").toUpperCase()}\n${path}\n${ts}\n${bodyHash}`;

  const pkcs8Der = decodePrivateKeyDer(privateKeyPem);
  const key = await globalThis.crypto.subtle.importKey(
    "pkcs8",
    pkcs8Der,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await globalThis.crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, TE.encode(canonical));
  return { timestamp: ts, signature: bytesToB64(new Uint8Array(sigBuf)) };
}

export async function signWaffoWebhookPayload(rawBody, privateKeyPem, timestampMs) {
  const tsMs = String(timestampMs != null ? timestampMs : Date.now());
  const pkcs8Der = decodePrivateKeyDer(privateKeyPem);
  const key = await globalThis.crypto.subtle.importKey(
    "pkcs8",
    pkcs8Der,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await globalThis.crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    TE.encode(`${tsMs}.${rawBody}`)
  );
  return `t=${tsMs},v1=${bytesToB64(new Uint8Array(sigBuf))}`;
}

export function parseWaffoSignatureHeader(header) {
  const parts = {};
  for (const pair of String(header || "").split(",")) {
    const idx = pair.indexOf("=");
    if (idx === -1) continue;
    const k = pair.slice(0, idx).trim();
    const v = pair.slice(idx + 1).trim();
    if (k) parts[k] = v;
  }
  return parts;
}

export async function verifyWaffoWebhook(rawBody, signatureHeader, publicKeyPem, nowMs) {
  const parts = parseWaffoSignatureHeader(signatureHeader);
  const t = parts.t;
  const v1 = parts.v1;
  if (!t || !v1) return { valid: false, reason: "missing_signature_parts" };

  const tsMs = Number(t);
  if (!Number.isFinite(tsMs)) return { valid: false, reason: "invalid_timestamp" };

  const currentMs = typeof nowMs === "number" ? nowMs : Date.now();
  if (Math.abs(currentMs - tsMs) > 45 * 60 * 1000) {
    return { valid: false, reason: "timestamp_out_of_window" };
  }

  let spkiDer;
  let sigBytes;
  try {
    spkiDer = decodePublicKeySpkiDer(publicKeyPem);
    sigBytes = b64ToBytes(v1);
  } catch {
    return { valid: false, reason: "invalid_key_or_signature_encoding" };
  }

  try {
    const pubKey = await globalThis.crypto.subtle.importKey(
      "spki",
      spkiDer,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );
    const ok = await globalThis.crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      pubKey,
      sigBytes,
      TE.encode(`${t}.${rawBody}`)
    );
    return ok ? { valid: true, timestampMs: tsMs } : { valid: false, reason: "signature_mismatch" };
  } catch {
    return { valid: false, reason: "verification_error" };
  }
}

export function generateLicenseKey() {
  const bytes = new Uint8Array(12);
  globalThis.crypto.getRandomValues(bytes);
  const chars = [];
  for (let i = 0; i < 12; i++) {
    chars.push(LICENSE_ALPHABET[bytes[i] % LICENSE_ALPHABET.length]);
  }
  return `ACSV-${chars.slice(0, 4).join("")}-${chars.slice(4, 8).join("")}-${chars.slice(8, 12).join("")}`;
}

export function generateExternalRef() {
  const bytes = new Uint8Array(8);
  globalThis.crypto.getRandomValues(bytes);
  return `ACSV-${bytesToHex(bytes).toUpperCase()}`;
}

export function getWaffoConfig(env) {
  const e = env || {};
  const merchantId = cleanStr(e.WAFFO_MERCHANT_ID, 128);
  const privateKey = String(e.WAFFO_PRIVATE_KEY || e.WAFFO_PRIVATE_KEY_BASE64 || "").trim();
  const webhookPublicKey = String(e.WAFFO_WEBHOOK_PUBLIC_KEY || e.WAFFO_WEBHOOK_PUBLIC_KEY_BASE64 || "").trim();
  const storeId = cleanStr(e.WAFFO_STORE_ID, 128);
  const rawEnv = cleanStr(e.WAFFO_ENV, 24).toLowerCase();
  const environment = rawEnv === "prod" ? "prod" : rawEnv === "local_sandbox" ? "local_sandbox" : "test";
  const baseUrl = (cleanStr(e.WAFFO_BASE_URL, 160) || "https://api.waffo.ai").replace(/\/+$/, "");
  const paymentLinkRaw = cleanStr(e.WAFFO_PAYMENT_LINK, 300);
  const paymentLink = /^https:\/\//i.test(paymentLinkRaw) ? paymentLinkRaw : "";

  const products = {
    pro_monthly: cleanStr(e.WAFFO_PRODUCT_ID_MONTHLY, 128),
    pro_annual: cleanStr(e.WAFFO_PRODUCT_ID_ANNUAL, 128),
    pro_pass: cleanStr(e.WAFFO_PRODUCT_ID_PASS, 128)
  };
  const anyProduct = Boolean(products.pro_monthly || products.pro_annual || products.pro_pass);
  const apiReady = Boolean(merchantId && privateKey && anyProduct && environment !== "local_sandbox");

  let mode = "waitlist";
  if (environment === "local_sandbox") mode = "local_sandbox";
  else if (apiReady) mode = "api";
  else if (paymentLink) mode = "payment_link";

  return {
    merchantId,
    privateKey,
    webhookPublicKey,
    storeId,
    environment,
    baseUrl,
    paymentLink,
    products,
    apiReady,
    mode
  };
}
