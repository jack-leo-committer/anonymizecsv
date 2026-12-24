/* AnonymizeCSV Pricing, Checkout & License Verification Controller */
(function () {
  "use strict";

  var CFG = window.SITE_CONFIG || {};
  var API = window.ACSVApi;
  var TEL = window.ACSVTelemetry;

  function $(id) { return document.getElementById(id); }

  function showNotice(msg, kind) {
    var el = $("pricing-notice");
    if (!el) return;
    el.hidden = false;
    el.className = "banner " + (kind === "error" ? "banner-error" : kind === "ok" ? "banner-ok" : "banner-info");
    el.textContent = msg;
  }

  async function loadBillingStatus() {
    var res = await API.request(CFG.api.billingStatus);
    if (!res.ok) return;
    var badge = $("billing-mode-badge");
    if (badge) {
      if (res.mode === "local_sandbox") {
        badge.hidden = false;
        badge.textContent = "Test Sandbox Mode Active — Simulated RSA-2048 signed webhooks, zero real charges.";
      } else if (res.environment === "test" && res.mode === "api") {
        badge.hidden = false;
        badge.textContent = "Waffo Pancake Test Mode Active — Use official test cards only.";
      } else if (res.mode === "waitlist") {
        badge.hidden = false;
        badge.textContent = "Checkout is in early-access waitlist mode while live merchant keys are configured.";
      } else {
        badge.hidden = true;
      }
    }
  }

  async function startCheckout(planId, btn) {
    if (TEL) TEL.track("checkout_started", planId);
    if (btn) btn.disabled = true;
    var email = ($("checkout-email") && $("checkout-email").value.trim()) || "";
    var res = await API.request(CFG.api.checkout, {
      method: "POST",
      body: { plan: planId, email: email }
    });
    if (btn) btn.disabled = false;

    if (res.ok && res.checkoutUrl) {
      window.location.href = res.checkoutUrl;
      return;
    }
    if (res.mode === "waitlist") {
      showNotice("Live checkout is not yet enabled on this host. Join the early-bird waitlist below.", "info");
      var wl = $("waitlist-section");
      if (wl) wl.scrollIntoView({ behavior: "smooth" });
      return;
    }
    showNotice(API.formatErrorMessage(res), "error");
  }

  async function checkReturnRef() {
    var params = new URLSearchParams(window.location.search);
    var ref = params.get("ref");
    var checkout = params.get("checkout");
    if (checkout !== "success" || !ref) return;

    showNotice("Confirming your order via signed webhook...", "info");
    for (var attempt = 0; attempt < 5; attempt++) {
      var res = await API.request(CFG.api.licenseVerify, {
        method: "POST",
        body: { ref: ref, attach: true }
      });
      if (res.ok && res.active && res.key) {
        API.setStoredLicenseKey(res.key);
        try { localStorage.setItem("acsv_license_active_v1", "1"); } catch (_) {}
        await API.refreshSession();
        showNotice("Pro unlocked! Plan: " + (res.planName || res.planId) + " · License Key: " + res.key, "ok");
        return;
      }
      if (res.error === "revoked") {
        showNotice("This order has been refunded or cancelled.", "error");
        return;
      }
      await new Promise(function (r) { setTimeout(r, 800); });
    }
    showNotice("Order confirmation is still pending. You can verify your Order ID below at any time.", "info");
  }

  async function handleLicenseSubmit(e) {
    e.preventDefault();
    var key = ($("lic-key-input") && $("lic-key-input").value.trim()) || "";
    var out = $("lic-result");
    if (!key) return;
    var res = await API.request(CFG.api.licenseVerify, {
      method: "POST",
      body: { key: key, attach: true }
    });
    if (!out) return;
    out.hidden = false;
    if (res.ok && res.active) {
      API.setStoredLicenseKey(res.key);
      try { localStorage.setItem("acsv_license_active_v1", "1"); } catch (_) {}
      await API.refreshSession();
      out.className = "banner banner-ok";
      out.textContent = "License active (" + (res.planName || res.planId) + "). Pro features are unlocked on this browser.";
    } else {
      try { localStorage.removeItem("acsv_license_active_v1"); } catch (_) {}
      out.className = "banner banner-error";
      out.textContent = API.formatErrorMessage(res);
    }
  }

  async function handleWaitlistSubmit(e) {
    e.preventDefault();
    var email = ($("wl-email") && $("wl-email").value.trim()) || "";
    var feature = ($("wl-feature") && $("wl-feature").value) || "pro_pass";
    var out = $("wl-result");
    var res = await API.request(CFG.api.waitlist, {
      method: "POST",
      body: { email: email, feature: feature }
    });
    if (!out) return;
    out.hidden = false;
    if (res.ok) {
      out.className = "banner banner-ok";
      out.textContent = "You are on the early-access list. We will only email you when Pro launches.";
      e.target.reset();
    } else {
      out.className = "banner banner-error";
      out.textContent = API.formatErrorMessage(res);
    }
  }

  async function init() {
    document.querySelectorAll("[data-checkout-plan]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        startCheckout(btn.getAttribute("data-checkout-plan"), btn);
      });
    });
    if ($("license-form")) $("license-form").addEventListener("submit", handleLicenseSubmit);
    if ($("waitlist-form")) $("waitlist-form").addEventListener("submit", handleWaitlistSubmit);

    await API.refreshSession();
    await loadBillingStatus();
    await checkReturnRef();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
