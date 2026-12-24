/* Privacy-first zero-PII telemetry for AnonymizeCSV (cookie-free) */
(function () {
  "use strict";

  var CFG = window.SITE_CONFIG || {};
  var STORAGE_KEY = "acsv_events_v1";
  var initialized = false;
  var pageViewSent = false;

  function getReferrerHost() {
    var raw = document.referrer || "";
    if (!raw) return "direct";
    try {
      var u = new URL(raw);
      var host = (u.hostname || "").toLowerCase().replace(/^www\./, "");
      var own = (location.hostname || "").toLowerCase().replace(/^www\./, "");
      if (!host || host === own) return "direct";
      return host.slice(0, 80);
    } catch (_) {
      return "direct";
    }
  }

  function initProviders() {
    if (initialized) return;
    initialized = true;

    if (CFG.cfBeaconToken && /^[a-f0-9]{24,48}$/i.test(CFG.cfBeaconToken)) {
      var cf = document.createElement("script");
      cf.defer = true;
      cf.src = "https://static.cloudflareinsights.com/beacon.min.js";
      cf.setAttribute("data-cf-beacon", JSON.stringify({ token: CFG.cfBeaconToken }));
      document.head.appendChild(cf);
    }
  }

  function track(eventName, params) {
    if (!eventName) return;
    if (eventName === "page_view") {
      if (pageViewSent) return;
      pageViewSent = true;
    }

    var safe = params || {};
    var pagePath = String(safe.page || location.pathname || "/").split("?")[0].slice(0, 80);
    var refHost = String(safe.referrer || getReferrerHost()).slice(0, 80);

    try {
      var list = JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]");
      list.push({ event: eventName, page: pagePath, feature: safe.feature || "", ts: new Date().toISOString() });
      if (list.length > 80) list = list.slice(-80);
      localStorage.setItem(STORAGE_KEY, JSON.stringify(list));
    } catch (_) {
      // Ignore storage restrictions
    }

    var endpoint = (CFG.api && CFG.api.track) || "/api/track";
    if (endpoint && /^https?:\/\//i.test(location.href)) {
      try {
        fetch(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            event: String(eventName).slice(0, 48),
            feature: safe.feature ? String(safe.feature).slice(0, 64) : "",
            page: pagePath,
            referrer: refHost
          }),
          keepalive: true
        }).catch(function () {});
      } catch (_) {
        // Non-blocking
      }
    }
  }

  window.ACSVTelemetry = {
    init: initProviders,
    track: track
  };

  function boot() {
    initProviders();
    track("page_view", { page: location.pathname || "/" });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
