/* Site configuration for AnonymizeCSV (client-side workbench + optional API backend) */
window.SITE_CONFIG = {
  domain: "https://anonymizecsv.pages.dev",
  brandName: "AnonymizeCSV",
  tagline: "Local-First CSV PII Anonymizer & Reversible AI Re-Identifier",
  contactEmail: "jeephan.123.com@gmail.com",
  defaultLocale: "en-US",
  supportedLocales: [
    { code: "en-US", label: "English (US)", preset: "hipaa", currency: "USD" },
    { code: "en-GB", label: "English (UK)", preset: "gdpr", currency: "USD" },
    { code: "en-EU", label: "English (EU)", preset: "gdpr", currency: "USD" },
    { code: "en-AU", label: "English (AU)", preset: "au-oaic", currency: "USD" }
  ],
  freeRowLimit: 2000,
  freePolicyLimit: 2,
  /* Cookie-free Cloudflare Web Analytics ($0 free, zero PII) */
  cfBeaconToken: "8e39d05f36a34b6b9399d0a7fe082477",
  ga4MeasurementId: "",
  clarityProjectId: "",
  /* Serverless API endpoints (shared by Cloudflare Pages Functions & local dev-server.mjs) */
  api: {
    health: "/api/health",
    register: "/api/auth/register",
    login: "/api/auth/login",
    logout: "/api/auth/logout",
    me: "/api/auth/me",
    policies: "/api/policies",
    audits: "/api/audits",
    billingStatus: "/api/billing/status",
    checkout: "/api/checkout",
    sandboxComplete: "/api/sandbox/complete",
    licenseVerify: "/api/license/verify",
    orders: "/api/orders",
    ordersCancel: "/api/orders/cancel",
    waitlist: "/api/waitlist",
    track: "/api/track"
  },
  plans: {
    free: {
      id: "free",
      name: "Free Local",
      price: 0,
      display: "$0",
      cycle: "forever"
    },
    pro_monthly: {
      id: "pro_monthly",
      name: "Pro Monthly",
      price: 15,
      display: "$15",
      cycle: "/mo"
    },
    pro_annual: {
      id: "pro_annual",
      name: "Pro Annual",
      price: 119,
      display: "$119",
      cycle: "/yr",
      equivalent: "$9.92/mo",
      savings: "Save 34%"
    },
    pro_pass: {
      id: "pro_pass",
      name: "Launch Pro Pass",
      price: 29,
      display: "$29",
      cycle: "one-time"
    }
  }
};
