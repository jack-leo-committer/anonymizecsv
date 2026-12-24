/* Shared KV storage helpers & structured zero-PII logger */
import { bytesToHex, cleanStr } from "./waffo.js";

export function getKV(env) {
  return (env && (env.ANONYMIZECSV_KV || env.KV)) || null;
}

export function randomId(prefix) {
  const b = new Uint8Array(8);
  globalThis.crypto.getRandomValues(b);
  return `${prefix}_${bytesToHex(b)}`;
}

export function logEvent(level, event, meta = {}) {
  const entry = {
    ts: new Date().toISOString(),
    level,
    event,
    meta
  };
  if (level === "error") console.error(JSON.stringify(entry));
  else if (level === "warn") console.warn(JSON.stringify(entry));
  else console.log(JSON.stringify(entry));
}

export async function getUserPolicies(kv, userId) {
  const list = await kv.get(`policies:${userId}`, { type: "json" });
  return Array.isArray(list) ? list : [];
}

export async function saveUserPolicies(kv, userId, list) {
  await kv.put(`policies:${userId}`, JSON.stringify(list));
}

export async function getUserAudits(kv, userId) {
  const list = await kv.get(`audits:${userId}`, { type: "json" });
  return Array.isArray(list) ? list : [];
}

export async function appendUserAudit(kv, userId, auditRecord) {
  const list = await getUserAudits(kv, userId);
  list.unshift(auditRecord);
  const trimmed = list.slice(0, 50);
  await kv.put(`audits:${userId}`, JSON.stringify(trimmed));
  return trimmed;
}

export async function getUserOrderIds(kv, userId) {
  const list = await kv.get(`user_orders:${userId}`, { type: "json" });
  return Array.isArray(list) ? list : [];
}

export async function addUserOrderId(kv, userId, orderId) {
  const list = await getUserOrderIds(kv, userId);
  if (!list.includes(orderId)) {
    list.unshift(orderId);
    await kv.put(`user_orders:${userId}`, JSON.stringify(list.slice(0, 100)));
  }
}

export async function incrementDailyStat(kv, event, meta = {}) {
  const day = new Date().toISOString().slice(0, 10);
  const key = `stats:${day}`;
  let stats = { date: day, events: {}, countries: {}, pages: {}, referrers: {}, features: {} };
  try {
    const existing = await kv.get(key, { type: "json" });
    if (existing && typeof existing === "object") {
      stats = {
        date: day,
        events: existing.events || {},
        countries: existing.countries || {},
        pages: existing.pages || {},
        referrers: existing.referrers || {},
        features: existing.features || {}
      };
    }
  } catch {
    // Use fresh stats record
  }
  stats.events[event] = (stats.events[event] || 0) + 1;
  if (meta.country) {
    const c = cleanStr(meta.country, 8) || "XX";
    stats.countries[c] = (stats.countries[c] || 0) + 1;
  }
  if (meta.page) {
    const p = cleanStr(meta.page, 80) || "/";
    stats.pages[p] = (stats.pages[p] || 0) + 1;
  }
  if (meta.referrer) {
    const r = cleanStr(meta.referrer, 80) || "direct";
    stats.referrers[r] = (stats.referrers[r] || 0) + 1;
  }
  if (meta.feature) {
    const f = cleanStr(meta.feature, 64);
    stats.features[f] = (stats.features[f] || 0) + 1;
  }
  await kv.put(key, JSON.stringify(stats));
}
