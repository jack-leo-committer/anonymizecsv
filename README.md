# AnonymizeCSV — Local-First CSV PII Anonymizer & Reversible AI Re-Identifier

**Live App:** https://anonymizecsv.pages.dev

Anonymize and pseudonymize CSV, TSV, and JSON files **100% locally in your browser** before sharing with ChatGPT, Claude, Gemini, or external partners. Zero bytes of raw data leave the user's device.

## Key Capabilities
- **Local-First Core Engine (`engine.js`)**: RFC 4180 CSV/TSV/JSON parser, linear multi-file shared-salt pseudonymization, inline free-text scrubbing, longest-token-first AI response re-identifier, pure-JS ZIP archive writer, and zero-PII SHA-256 audit certificate generator.
- **Regional Checksum Validators**:
  - **US HIPAA Safe Harbor (45 CFR § 164.514(b))**: SSN structure validation, 17 HHS restricted low-population 3-digit ZIP prefixes (mapped to `00000`), DOB year generalization, Age > 89 -> `90+`.
  - **EU / UK GDPR Art. 4(5)**: ISO 13616 Mod-97 IBAN, UK NHS Mod-11, UK NINO, EU/UK VAT IDs.
  - **Australia Privacy Act / OAIC**: ATO TFN Mod-11, ATO ABN Mod-89, Medicare Mod-10.
  - **Universal**: Email, Phone, Payment Card (Luhn), IPv4/IPv6, URL, Person Name, Address, Account/MRN ID.
- **Optional Full-Stack Account & Billing (`functions/`)**: Zero-dependency ESM handlers running identically on **Cloudflare Pages Functions** and local **`dev-server.mjs`**:
  - PBKDF2-SHA256 (100k iter, salted) password hashing + HMAC-SHA256 signed `HttpOnly; SameSite=Lax` session cookies + CSRF checks + login rate limiting.
  - Saved masking policy schemas (no raw rows or sample values stored) + zero-PII audit summary history.
  - Configurable **Waffo Pancake MoR** checkout & RSA-2048 signed webhooks (`order.completed`, `subscription.activated`, `subscription.cancelled`, `refund.succeeded`, `chargeback.filed`).
- **Extensible i18n (`i18n.js`, `i18n/en.js`)**: Region/preset selector (`en-US`, `en-GB`, `en-EU`, `en-AU`). Add future locales (e.g., `i18n/de.js`, `i18n/fr.js`) by calling `window.ACSVI18n.registerLocale("de", { ... })`.

## Local Run (Zero `npm install` Required)

Requires Node.js (tested on `v26.15.0`).

```bash
node /Users/jep/dev/Antigravity-创业/overseas/anonymizecsv/dev-server.mjs --port 8788
```

Open `http://127.0.0.1:8788/`.

In local dev, `WAFFO_ENV` defaults to `local_sandbox`: an ephemeral **RSA-2048 keypair** is generated in memory so `/checkout-sandbox/` dispatches **real cryptographically signed webhooks** to `POST /api/webhooks/waffo` with **zero real charges**.

## Automated Verification

```bash
python3 /Users/jep/dev/Antigravity-创业/overseas/scripts/verify_anonymizecsv.py
```

Packages a clean Cloudflare Pages artifact at `overseas/anonymizecsv-cf-pages.zip` (excluding `.git`, `.ship`, `.local-kv.json`, `dev-server.mjs`, `.DS_Store`).

## Production Deployment Checklist (Cloudflare Pages + KV + Waffo)

1. Create a Cloudflare KV namespace (e.g., `ANONYMIZECSV_KV`) and bind it in Cloudflare Pages **Production → Bindings**.
2. Set environment variables / encrypted **Secrets** (see `.env.example`):
   - `SITE_ORIGIN` (`https://anonymizecsv.pages.dev`)
   - `SESSION_SECRET` (random >= 32 bytes hex)
   - `SUPPORT_EMAIL` (monitored support mailbox)
   - `WAFFO_ENV` (`test` first, then `prod` after Store Review approval)
   - `WAFFO_MERCHANT_ID`, `WAFFO_STORE_ID`, `WAFFO_PRIVATE_KEY_BASE64`, `WAFFO_WEBHOOK_PUBLIC_KEY_BASE64`
   - `WAFFO_PRODUCT_ID_MONTHLY`, `WAFFO_PRODUCT_ID_ANNUAL`, `WAFFO_PRODUCT_ID_PASS`
3. Configure Waffo Webhook pointing to `https://<your-domain>/api/webhooks/waffo` (**Raw payload**).
4. Replace `jeephan.123.com@gmail.com` with your monitored support mailbox before submitting for Waffo Store Review.
5. Verify `GET /api/health` and `GET /api/billing/status`, run a Test Mode card check, then switch to `WAFFO_ENV=prod`.

## Disclaimer

AnonymizeCSV assists technical de-identification workflows and does not constitute legal advice. Verify outputs before external sharing.
