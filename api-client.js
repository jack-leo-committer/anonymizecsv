/* Shared API client for AnonymizeCSV (handles cookies, CSRF header, and graceful errors) */
(function (root) {
  "use strict";

  var CFG = root.SITE_CONFIG || {};
  var cachedUser = null;
  var authLoaded = false;

  async function request(url, opts) {
    var options = opts || {};
    var headers = Object.assign(
      {
        "Accept": "application/json",
        "X-Requested-With": "AnonymizeCSV"
      },
      options.headers || {}
    );

    var body = options.body;
    if (body && typeof body === "object" && !(body instanceof FormData)) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(body);
    }

    var res;
    try {
      res = await fetch(url, {
        method: options.method || "GET",
        headers: headers,
        body: body,
        credentials: "same-origin"
      });
    } catch (err) {
      return {
        ok: false,
        status: 0,
        error: "network_error",
        message: root.ACSVI18n ? root.ACSVI18n.t("errors.network") : "Network error."
      };
    }

    var data = null;
    try {
      data = await res.json();
    } catch (_) {
      data = null;
    }

    if (!res.ok) {
      return Object.assign(
        {
          ok: false,
          status: res.status,
          error: (data && data.error) || "request_failed",
          message: (data && data.message) || "Request failed (" + res.status + ")."
        },
        data || {}
      );
    }

    return Object.assign({ ok: true, status: res.status }, data || {});
  }

  function isProPlan(plan) {
    return plan === "pro_monthly" || plan === "pro_annual" || plan === "pro_pass";
  }

  function getStoredLicenseKey() {
    try {
      return localStorage.getItem("acsv_license_key_v1") || "";
    } catch (_) {
      return "";
    }
  }

  function setStoredLicenseKey(key) {
    try {
      if (key) localStorage.setItem("acsv_license_key_v1", key);
      else localStorage.removeItem("acsv_license_key_v1");
    } catch (_) {
      // Ignore storage error
    }
  }

  function hasLocalProUnlock() {
    if (cachedUser && cachedUser.entitlement && isProPlan(cachedUser.entitlement.plan) && cachedUser.entitlement.active) {
      return true;
    }
    try {
      var lic = localStorage.getItem("acsv_license_active_v1");
      return lic === "1";
    } catch (_) {
      return false;
    }
  }

  async function refreshSession() {
    var meUrl = (CFG.api && CFG.api.me) || "/api/auth/me";
    var res = await request(meUrl);
    authLoaded = true;
    if (res.ok && res.user) {
      cachedUser = res.user;
      if (res.user.entitlement && isProPlan(res.user.entitlement.plan) && res.user.entitlement.active) {
        try { localStorage.setItem("acsv_license_active_v1", "1"); } catch (_) {}
      } else if (!getStoredLicenseKey()) {
        try { localStorage.removeItem("acsv_license_active_v1"); } catch (_) {}
      }
    } else {
      cachedUser = null;
    }
    updateHeaderAccountBadge();
    return cachedUser;
  }

  function updateHeaderAccountBadge() {
    if (typeof document === "undefined") return;
    var links = document.querySelectorAll(".nav-account-link");
    var isPro = hasLocalProUnlock();
    for (var i = 0; i < links.length; i++) {
      if (cachedUser) {
        var short = (cachedUser.name || cachedUser.email || "Account").split("@")[0].slice(0, 14);
        links[i].textContent = short + (isPro ? " · PRO" : "");
        links[i].classList.toggle("is-pro", isPro);
      } else {
        links[i].textContent = isPro ? "Account · PRO" : "Account";
        links[i].classList.toggle("is-pro", isPro);
      }
    }
  }

  function formatErrorMessage(res) {
    var map = {
      invalid_email: "Please enter a valid email address.",
      invalid_password: "Password must be at least 8 characters long.",
      email_exists: "An account with this email already exists. Try signing in instead.",
      invalid_credentials: "Incorrect email or password.",
      rate_limited: "Too many failed attempts. Please wait 15 minutes and try again.",
      unauthorized: "Please sign in to access this feature.",
      csrf_rejected: "Security check failed. Please reload the page and try again.",
      policy_limit_reached: "Free accounts can save up to 2 masking policies. Upgrade to Pro for unlimited templates.",
      not_found: "Record not found.",
      revoked: "This license key has been revoked (refunded or cancelled).",
      invalid_json: "Invalid request payload.",
      storage_not_bound: "Server storage is not configured yet. Local browser features still work normally.",
      checkout_creation_failed: "Unable to start checkout session right now. Please try again or join the waitlist."
    };
    if (res && res.error && map[res.error]) return map[res.error];
    return (res && res.message) || "Something went wrong. Please try again.";
  }

  root.ACSVApi = {
    request: request,
    refreshSession: refreshSession,
    getUser: function () { return cachedUser; },
    isAuthLoaded: function () { return authLoaded; },
    isPro: hasLocalProUnlock,
    isProPlan: isProPlan,
    getStoredLicenseKey: getStoredLicenseKey,
    setStoredLicenseKey: setStoredLicenseKey,
    updateHeaderAccountBadge: updateHeaderAccountBadge,
    formatErrorMessage: formatErrorMessage
  };
})(typeof window !== "undefined" ? window : globalThis);
