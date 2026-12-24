/* DELETE /api/policies/:id — removes a saved masking policy owned by the signed-in user */
import { cleanStr, jsonResponse } from "../../_lib/waffo.js";
import { getSessionUser, verifyCsrf } from "../../_lib/auth.js";
import { getKV, getUserPolicies, saveUserPolicies } from "../../_lib/store.js";

export async function onRequestDelete(context) {
  if (!verifyCsrf(context.request)) {
    return jsonResponse({ ok: false, error: "csrf_rejected" }, 403);
  }
  const sess = await getSessionUser(context);
  if (!sess) return jsonResponse({ ok: false, error: "unauthorized" }, 401);

  const policyId = cleanStr(context.params && context.params.id, 64);
  if (!policyId) return jsonResponse({ ok: false, error: "missing_id" }, 400);

  const kv = getKV(context.env);
  const policies = await getUserPolicies(kv, sess.user.id);
  const next = policies.filter((p) => p.id !== policyId);
  if (next.length === policies.length) {
    return jsonResponse({ ok: false, error: "not_found" }, 404);
  }
  await saveUserPolicies(kv, sess.user.id, next);
  return jsonResponse({ ok: true, deletedId: policyId });
}
