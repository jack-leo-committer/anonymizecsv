/* AnonymizeCSV extensible i18n & regional preset layer (English regional variants + future DE/FR/ES hook) */
(function (root) {
  "use strict";

  var STORAGE_KEY = "acsv_locale_v1";
  var dicts = {};
  var currentLocale = "en-US";
  var listeners = [];

  function registerLocale(code, dict) {
    dicts[code] = dict;
  }

  function resolveKey(dict, key) {
    if (!dict || !key) return undefined;
    var parts = String(key).split(".");
    var cur = dict;
    for (var i = 0; i < parts.length; i++) {
      if (cur && typeof cur === "object" && Object.prototype.hasOwnProperty.call(cur, parts[i])) {
        cur = cur[parts[i]];
      } else {
        return undefined;
      }
    }
    return cur;
  }

  function interpolate(str, vars) {
    if (!vars || typeof str !== "string") return str;
    return str.replace(/\{([a-zA-Z0-9_]+)\}/g, function (_, k) {
      return Object.prototype.hasOwnProperty.call(vars, k) ? String(vars[k]) : "{" + k + "}";
    });
  }

  function t(key, vars) {
    var val = resolveKey(dicts[currentLocale], key);
    if (val === undefined) {
      var base = currentLocale.split("-")[0];
      val = resolveKey(dicts[base], key);
    }
    if (val === undefined) {
      val = resolveKey(dicts["en"], key);
    }
    if (val === undefined) return key;
    return interpolate(String(val), vars);
  }

  function getLocale() {
    return currentLocale;
  }

  function getLocaleConfig(code) {
    var cfg = root.SITE_CONFIG || {};
    var list = cfg.supportedLocales || [];
    for (var i = 0; i < list.length; i++) {
      if (list[i].code === code) return list[i];
    }
    return list[0] || { code: "en-US", label: "English (US)", preset: "hipaa", currency: "USD" };
  }

  function applyDomTranslations() {
    if (typeof document === "undefined") return;
    document.documentElement.setAttribute("data-region", currentLocale);
    document.documentElement.setAttribute("lang", currentLocale.split("-")[0] || "en");

    var els = document.querySelectorAll("[data-i18n]");
    for (var i = 0; i < els.length; i++) {
      var key = els[i].getAttribute("data-i18n");
      var text = t(key);
      if (text !== key) els[i].textContent = text;
    }
    var phEls = document.querySelectorAll("[data-i18n-placeholder]");
    for (var j = 0; j < phEls.length; j++) {
      var pkey = phEls[j].getAttribute("data-i18n-placeholder");
      var ptext = t(pkey);
      if (ptext !== pkey) phEls[j].setAttribute("placeholder", ptext);
    }
    var ariaEls = document.querySelectorAll("[data-i18n-aria]");
    for (var k = 0; k < ariaEls.length; k++) {
      var akey = ariaEls[k].getAttribute("data-i18n-aria");
      var atext = t(akey);
      if (atext !== akey) ariaEls[k].setAttribute("aria-label", atext);
    }
  }

  function setLocale(code, opts) {
    var cfg = getLocaleConfig(code);
    currentLocale = cfg.code;
    try {
      localStorage.setItem(STORAGE_KEY, currentLocale);
    } catch (_) {
      // Ignore private browsing storage restrictions
    }
    applyDomTranslations();
    var selects = typeof document !== "undefined" ? document.querySelectorAll(".locale-select") : [];
    for (var i = 0; i < selects.length; i++) {
      selects[i].value = currentLocale;
    }
    if (!opts || !opts.silent) {
      for (var j = 0; j < listeners.length; j++) {
        try {
          listeners[j](currentLocale, cfg);
        } catch (_) {
          // Ignore listener error
        }
      }
    }
    return cfg;
  }

  function onLocaleChange(fn) {
    if (typeof fn === "function") listeners.push(fn);
  }

  function formatNumber(n) {
    try {
      return new Intl.NumberFormat(currentLocale === "en-EU" ? "en-IE" : currentLocale).format(n);
    } catch (_) {
      return String(n);
    }
  }

  function formatDate(iso) {
    try {
      var d = new Date(iso);
      return new Intl.DateTimeFormat(currentLocale === "en-EU" ? "en-IE" : currentLocale, {
        year: "numeric",
        month: "short",
        day: "numeric"
      }).format(d);
    } catch (_) {
      return String(iso || "");
    }
  }

  function formatCurrency(amount, currency) {
    try {
      return new Intl.NumberFormat(currentLocale === "en-EU" ? "en-IE" : currentLocale, {
        style: "currency",
        currency: currency || "USD",
        maximumFractionDigits: Number.isInteger(amount) ? 0 : 2
      }).format(amount);
    } catch (_) {
      return "$" + String(amount);
    }
  }

  function initLocaleControls() {
    var saved = "";
    try {
      saved = localStorage.getItem(STORAGE_KEY) || "";
    } catch (_) {
      saved = "";
    }
    if (saved) {
      currentLocale = getLocaleConfig(saved).code;
    } else if (typeof navigator !== "undefined" && navigator.language) {
      var nav = navigator.language.toLowerCase();
      if (nav.indexOf("au") !== -1) currentLocale = "en-AU";
      else if (nav.indexOf("gb") !== -1) currentLocale = "en-GB";
      else currentLocale = (root.SITE_CONFIG && root.SITE_CONFIG.defaultLocale) || "en-US";
    }

    if (typeof document === "undefined") return;
    var selects = document.querySelectorAll(".locale-select");
    for (var i = 0; i < selects.length; i++) {
      selects[i].value = currentLocale;
      selects[i].addEventListener("change", function (e) {
        setLocale(e.target.value);
      });
    }
    applyDomTranslations();
  }

  root.ACSVI18n = {
    registerLocale: registerLocale,
    t: t,
    getLocale: getLocale,
    getLocaleConfig: getLocaleConfig,
    setLocale: setLocale,
    onLocaleChange: onLocaleChange,
    applyDomTranslations: applyDomTranslations,
    formatNumber: formatNumber,
    formatDate: formatDate,
    formatCurrency: formatCurrency,
    init: initLocaleControls
  };

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initLocaleControls);
    } else {
      initLocaleControls();
    }
  }
})(typeof window !== "undefined" ? window : globalThis);
