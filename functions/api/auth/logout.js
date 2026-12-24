/* POST /api/auth/logout — invalidates session record and clears cookie */
import { jsonResponse } from "../../_lib/waffo.js";
import { clearSessionCookie, destroySession, verifyCsrf } from "../../_lib/auth.js";

export async function onRequestPost(context) {
  if (!verifyCsrf(context.request)) {
    return jsonResponse({ ok: false, error: "csrf_rejected" }, 403);
  }
  await destroySession(context);
  return jsonResponse(
    { ok: true },
    200,
    { "Set-Cookie": clearSessionCookie(context.request.url) }
  );
}
