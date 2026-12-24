/* English (base) translation dictionary for AnonymizeCSV.
 * Add future locales (e.g., i18n/de.js, i18n/fr.js, i18n/es.js) by calling
 * window.ACSVI18n.registerLocale("de", { ... }).
 */
(function (root) {
  "use strict";
  if (!root.ACSVI18n) return;

  root.ACSVI18n.registerLocale("en", {
    nav: {
      workbench: "Workbench",
      guides: "Guides",
      pricing: "Pricing",
      account: "Account",
      localBadge: "100% Local · 0 Bytes Uploaded"
    },
    hero: {
      eyebrow: "US HIPAA · EU/UK GDPR · AU OAIC · ChatGPT & Claude Safe",
      title: "Anonymize CSV & Spreadsheet PII Locally Before Using AI",
      subtitle: "Detect sensitive identifiers in your browser with checksum validation, pseudonymize across linked tables, and restore AI replies locally using a reversible mapping key. Your raw files never leave your device."
    },
    workbench: {
      tabConfigure: "1. Detect & Configure",
      tabPreview: "2. Scrubbed Preview & Export",
      tabReidentify: "3. Re-Identify AI Reply",
      dropTitle: "Drop CSV, TSV, or JSON files here",
      dropSubtitle: "Or click to browse · Paste CSV directly (Ctrl/Cmd+V) · Processed 100% in browser RAM",
      loadDemoLabel: "Try an instant synthetic dataset:",
      applyPreset: "Compliance Preset:",
      rowsProcessed: "Rows Processed",
      piiProtected: "Cells Protected",
      bytesUploaded: "Raw Data Uploaded"
    },
    presets: {
      chatgpt: "ChatGPT / Claude Safe",
      hipaa: "US HIPAA Safe Harbor",
      gdpr: "EU/UK GDPR Art. 4(5)",
      "au-oaic": "AU Privacy Act / OAIC"
    },
    actions: {
      pseudonymize: "Pseudonymize (Reversible)",
      inline_scrub: "Inline Free-Text Scrub",
      generalize: "Generalize (Year / ZIP3 / 90+)",
      partial_mask: "Partial Mask (Keep Tail)",
      hash: "SHA-256 Hash (One-Way)",
      redact: "Redact ([REDACTED])",
      drop: "Drop Column",
      keep: "Keep Unchanged"
    },
    reid: {
      title: "Restore Original Values in AI Replies (100% Local)",
      subtitle: "Paste any response from ChatGPT, Claude, or Gemini containing masked tokens like PERSON_001 or EMAIL_001@masked.invalid. Your Mapping Key stays strictly on this device.",
      restoreBtn: "Restore Locally",
      copyBtn: "Copy Restored Output"
    },
    pricing: {
      free: "Free Local",
      monthly: "Pro Monthly",
      annual: "Pro Annual",
      pass: "Launch Pro Pass"
    },
    account: {
      signIn: "Sign In",
      signUp: "Create Account",
      signOut: "Sign Out",
      savedPolicies: "Saved Masking Policies",
      auditHistory: "Zero-PII Audit History",
      billing: "Orders & Subscription"
    },
    errors: {
      network: "Unable to reach the API right now. Local anonymization still works completely offline.",
      invalidEmail: "Please enter a valid email address.",
      invalidPassword: "Password must be at least 8 characters.",
      rowLimit: "Free plan processes up to 2,000 rows per file. Upgrade to Pro to unlock unlimited rows, multi-file ZIP exports, and printable audit certificates.",
      multiFileLimit: "Multi-file linked batch scrubbing is a Pro feature. Upgrade to process multiple tables with one shared salt and export a ZIP bundle."
    },
    common: {
      regionLabel: "Region",
      close: "Close",
      cancel: "Cancel",
      save: "Save",
      delete: "Delete",
      download: "Download",
      copy: "Copy"
    }
  });
})(typeof window !== "undefined" ? window : globalThis);
