/* AnonymizeCSV Account, Policies, Audit History & Billing Controller */
(function () {
  "use strict";

  var CFG = window.SITE_CONFIG || {};
  var API = window.ACSVApi;

  function $(id) { return document.getElementById(id); }

  function escapeHtml(s) {
    return String(s || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function showAlert(msg, kind) {
    var el = $("account-alert");
    if (!el) return;
    if (!msg) { el.hidden = true; return; }
    el.hidden = false;
    el.className = "banner " + (kind === "error" ? "banner-error" : kind === "ok" ? "banner-ok" : "banner-info");
    el.textContent = msg;
  }

  function setAuthMode(mode) {
    var isReg = mode === "register";
    if ($("tab-login")) $("tab-login").setAttribute("aria-selected", isReg ? "false" : "true");
    if ($("tab-register")) $("tab-register").setAttribute("aria-selected", isReg ? "true" : "false");
    if ($("login-form")) $("login-form").hidden = isReg;
    if ($("register-form")) $("register-form").hidden = !isReg;
    showAlert("");
  }

  function renderAuthState(user) {
    var loggedOut = $("auth-section");
    var loggedIn = $("dashboard-section");
    if (!loggedOut || !loggedIn) return;
    if (!user) {
      loggedOut.hidden = false;
      loggedIn.hidden = true;
      return;
    }
    loggedOut.hidden = true;
    loggedIn.hidden = false;

    if ($("dash-name")) $("dash-name").textContent = user.name || user.email;
    if ($("dash-email")) $("dash-email").textContent = user.email;

    var ent = user.entitlement || { plan: "free", active: false };
    var isPro = Boolean(ent.active && API.isProPlan(ent.plan));
    if ($("dash-plan-badge")) {
      $("dash-plan-badge").textContent = isPro ? (ent.planName || ent.plan) + " · Active" : "Free Local";
      $("dash-plan-badge").className = "tag " + (isPro ? "tag-ok" : "tag-none");
    }
    loadPolicies();
    loadAudits();
    loadOrders();
  }

  async function loadPolicies() {
    var tbody = $("policies-tbody");
    var empty = $("policies-empty");
    if (!tbody) return;
    var res = await API.request(CFG.api.policies);
    if (!res.ok) return;
    var list = res.policies || [];
    if (list.length === 0) {
      tbody.innerHTML = "";
      if (empty) empty.hidden = false;
      return;
    }
    if (empty) empty.hidden = true;
    tbody.innerHTML = "";
    list.forEach(function (pol) {
      var tr = document.createElement("tr");
      tr.innerHTML =
        "<td><strong>" + escapeHtml(pol.name) + "</strong></td>" +
        '<td><span class="tag tag-low">' + escapeHtml(String(pol.preset || "").toUpperCase()) + "</span></td>" +
        '<td class="mono">' + (pol.rules ? pol.rules.length : 0) + " cols</td>" +
        '<td class="mono">' + escapeHtml(String(pol.createdAt || "").slice(0, 10)) + "</td>" +
        '<td><button type="button" class="btn btn-sm btn-danger" data-del-policy="' + escapeHtml(pol.id) + '">Delete</button></td>';
      tbody.appendChild(tr);
    });
    tbody.querySelectorAll("[data-del-policy]").forEach(function (btn) {
      btn.addEventListener("click", async function () {
        var id = btn.getAttribute("data-del-policy");
        var del = await API.request(CFG.api.policies + "/" + encodeURIComponent(id), { method: "DELETE" });
        if (del.ok) {
          showAlert("Policy template deleted.", "ok");
          loadPolicies();
        } else {
          showAlert(API.formatErrorMessage(del), "error");
        }
      });
    });
  }

  async function loadAudits() {
    var tbody = $("audits-tbody");
    var empty = $("audits-empty");
    if (!tbody) return;
    var res = await API.request(CFG.api.audits);
    if (!res.ok) return;
    var list = res.audits || [];
    if (list.length === 0) {
      tbody.innerHTML = "";
      if (empty) empty.hidden = false;
      return;
    }
    if (empty) empty.hidden = true;
    tbody.innerHTML = list.map(function (a) {
      return "<tr>" +
        '<td class="mono">' + escapeHtml(a.certificateId) + "</td>" +
        "<td>" + escapeHtml(a.fileName) + "</td>" +
        '<td class="mono">' + escapeHtml(String(a.preset || "").toUpperCase()) + "</td>" +
        '<td class="mono">' + (a.rowsProcessed || 0) + " / " + (a.cellsProtected || 0) + "</td>" +
        '<td class="mono" title="' + escapeHtml(a.outputSha256) + '">' + escapeHtml(String(a.outputSha256 || "").slice(0, 12)) + "…</td>" +
        "</tr>";
    }).join("");
  }

  async function loadOrders() {
    var tbody = $("orders-tbody");
    var empty = $("orders-empty");
    if (!tbody) return;
    var res = await API.request(CFG.api.orders);
    if (!res.ok) return;
    var list = res.orders || [];
    if (list.length === 0) {
      tbody.innerHTML = "";
      if (empty) empty.hidden = false;
      return;
    }
    if (empty) empty.hidden = true;
    tbody.innerHTML = "";
    list.forEach(function (o) {
      var tr = document.createElement("tr");
      var badgeCls = o.active ? "tag-ok" : "tag-high";
      var actionsHtml = "—";
      if (o.active && o.mode === "local_sandbox") {
        actionsHtml =
          '<button type="button" class="btn btn-sm btn-danger" data-order-action="refund" data-order-id="' + escapeHtml(o.orderId) + '">Simulate Refund</button>';
      }
      tr.innerHTML =
        '<td class="mono">' + escapeHtml(o.orderId) + "</td>" +
        "<td>" + escapeHtml(o.planName || o.planId) + "</td>" +
        '<td class="mono">$' + escapeHtml(o.amount) + " " + escapeHtml(o.currency) + "</td>" +
        '<td><span class="tag ' + badgeCls + '">' + escapeHtml(o.status) + "</span></td>" +
        '<td class="mono">' + escapeHtml(o.licenseKey || "—") + "</td>" +
        "<td>" + actionsHtml + "</td>";
      tbody.appendChild(tr);
    });
    tbody.querySelectorAll("[data-order-action]").forEach(function (btn) {
      btn.addEventListener("click", async function () {
        var orderId = btn.getAttribute("data-order-id");
        var action = btn.getAttribute("data-order-action");
        var r = await API.request(CFG.api.ordersCancel, {
          method: "POST",
          body: { orderId: orderId, action: action }
        });
        if (r.ok) {
          try { localStorage.removeItem("acsv_license_active_v1"); } catch (_) {}
          API.setStoredLicenseKey("");
          showAlert("Processed " + (r.eventType || action) + " via signed webhook.", "ok");
          var user = await API.refreshSession();
          renderAuthState(user);
        } else {
          showAlert(API.formatErrorMessage(r), "error");
        }
      });
    });
  }

  async function handleLogin(e) {
    e.preventDefault();
    var email = $("login-email").value.trim();
    var password = $("login-password").value;
    var res = await API.request(CFG.api.login, { method: "POST", body: { email: email, password: password } });
    if (!res.ok) {
      showAlert(API.formatErrorMessage(res), "error");
      return;
    }
    var user = await API.refreshSession();
    showAlert("Signed in successfully.", "ok");
    renderAuthState(user);
  }

  async function handleRegister(e) {
    e.preventDefault();
    var name = $("reg-name").value.trim();
    var email = $("reg-email").value.trim();
    var password = $("reg-password").value;
    var res = await API.request(CFG.api.register, { method: "POST", body: { name: name, email: email, password: password } });
    if (!res.ok) {
      showAlert(API.formatErrorMessage(res), "error");
      return;
    }
    var user = await API.refreshSession();
    showAlert("Account created and signed in.", "ok");
    renderAuthState(user);
  }

  async function handleLogout() {
    await API.request(CFG.api.logout, { method: "POST" });
    try { localStorage.removeItem("acsv_license_active_v1"); } catch (_) {}
    API.setStoredLicenseKey("");
    var user = await API.refreshSession();
    renderAuthState(user);
    showAlert("You have been signed out.", "info");
  }

  async function init() {
    if ($("tab-login")) $("tab-login").addEventListener("click", function () { setAuthMode("login"); });
    if ($("tab-register")) $("tab-register").addEventListener("click", function () { setAuthMode("register"); });
    if ($("login-form")) $("login-form").addEventListener("submit", handleLogin);
    if ($("register-form")) $("register-form").addEventListener("submit", handleRegister);
    if ($("btn-logout")) $("btn-logout").addEventListener("click", handleLogout);

    var user = await API.refreshSession();
    renderAuthState(user);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
