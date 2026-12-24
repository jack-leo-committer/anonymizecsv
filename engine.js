/* AnonymizeCSV Core Engine — 100% local in-browser PII detection, checksum validation,
 * multi-file consistent pseudonymization, reversible AI re-identification, audit summaries,
 * and pure-JS ZIP writer. Zero dependencies. Works identically in Browser & Node.js.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.ACSVEngine = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : window, function () {
  "use strict";

  // Official HHS HIPAA Safe Harbor 17 restricted 3-digit ZIP prefixes (population <= 20,000)
  // Per 45 CFR § 164.514(b)(2)(i)(B) — must be reported as 000 / 00000.
  var HIPAA_RESTRICTED_ZIP3 = new Set([
    "036", "059", "063", "102", "203", "556", "692", "790",
    "821", "823", "830", "831", "878", "879", "884", "890", "893"
  ]);

  var PII_META = {
    ssn:         { label: "US SSN",           risk: "high",   tokenPrefix: "SSN" },
    tfn:         { label: "AU TFN",           risk: "high",   tokenPrefix: "TFN" },
    abn:         { label: "AU ABN",           risk: "medium", tokenPrefix: "ABN" },
    medicare:    { label: "AU Medicare",      risk: "high",   tokenPrefix: "MED" },
    iban:        { label: "EU IBAN",          risk: "high",   tokenPrefix: "IBAN" },
    nino:        { label: "UK NI Number",     risk: "high",   tokenPrefix: "NINO" },
    nhs:         { label: "UK NHS Number",    risk: "high",   tokenPrefix: "NHS" },
    vat:         { label: "EU/UK VAT ID",     risk: "medium", tokenPrefix: "VAT" },
    card:        { label: "Payment Card",     risk: "high",   tokenPrefix: "CARD" },
    email:       { label: "Email Address",    risk: "high",   tokenPrefix: "EMAIL" },
    phone:       { label: "Phone / Fax",      risk: "high",   tokenPrefix: "PHONE" },
    person_name: { label: "Person Name",      risk: "high",   tokenPrefix: "PERSON" },
    dob:         { label: "Date / DOB",       risk: "medium", tokenPrefix: "DATE" },
    age:         { label: "Age",              risk: "medium", tokenPrefix: "AGE" },
    us_zip:      { label: "US ZIP Code",      risk: "medium", tokenPrefix: "ZIP" },
    postcode:    { label: "UK/AU Postcode",   risk: "medium", tokenPrefix: "POST" },
    address:     { label: "Street Address",   risk: "high",   tokenPrefix: "ADDR" },
    ip:          { label: "IP Address",       risk: "medium", tokenPrefix: "IP" },
    url:         { label: "URL / Profile",    risk: "low",    tokenPrefix: "URL" },
    identifier:  { label: "Account / MRN ID", risk: "medium", tokenPrefix: "ID" },
    free_text:   { label: "Free-Text Notes",  risk: "medium", tokenPrefix: "NOTE" },
    none:        { label: "General Data",     risk: "none",   tokenPrefix: "VAL" }
  };

  var VALID_ACTIONS = [
    "pseudonymize",
    "inline_scrub",
    "generalize",
    "partial_mask",
    "hash",
    "redact",
    "drop",
    "keep"
  ];

  /* -------------------- Mathematical Checksum Validators -------------------- */

  function luhnValid(raw) {
    var digits = String(raw || "").replace(/[\s-]/g, "");
    if (!/^\d{13,19}$/.test(digits)) return false;
    var sum = 0;
    var dbl = false;
    for (var i = digits.length - 1; i >= 0; i--) {
      var n = digits.charCodeAt(i) - 48;
      if (dbl) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      dbl = !dbl;
    }
    return sum % 10 === 0;
  }

  function ssnValid(raw) {
    var m = String(raw || "").trim().match(/^(\d{3})[-\s]?(\d{2})[-\s]?(\d{4})$/);
    if (!m) return false;
    var area = parseInt(m[1], 10);
    var group = parseInt(m[2], 10);
    var serial = parseInt(m[3], 10);
    if (area === 0 || area === 666 || area >= 900) return false;
    if (group === 0 || serial === 0) return false;
    return true;
  }

  // ISO 13616 Mod-97 IBAN validation
  function ibanValid(raw) {
    var clean = String(raw || "").replace(/[\s-]/g, "").toUpperCase();
    if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
    var rearranged = clean.slice(4) + clean.slice(0, 4);
    var rem = 0;
    for (var i = 0; i < rearranged.length; i++) {
      var ch = rearranged.charCodeAt(i);
      var chunk = "";
      if (ch >= 48 && ch <= 57) chunk = String(ch - 48);
      else if (ch >= 65 && ch <= 90) chunk = String(ch - 55);
      else return false;
      for (var j = 0; j < chunk.length; j++) {
        rem = (rem * 10 + (chunk.charCodeAt(j) - 48)) % 97;
      }
    }
    return rem === 1;
  }

  // ATO 9-digit Tax File Number (Mod-11)
  function tfnValid(raw) {
    var d = String(raw || "").replace(/[\s-]/g, "");
    if (!/^\d{9}$/.test(d)) return false;
    var w = [1, 4, 3, 7, 5, 8, 6, 9, 10];
    var sum = 0;
    for (var i = 0; i < 9; i++) sum += (d.charCodeAt(i) - 48) * w[i];
    return sum % 11 === 0;
  }

  // ATO 11-digit Australian Business Number (Mod-89)
  function abnValid(raw) {
    var d = String(raw || "").replace(/[\s-]/g, "");
    if (!/^\d{11}$/.test(d)) return false;
    var w = [10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19];
    var first = (d.charCodeAt(0) - 48) - 1;
    if (first < 0) return false;
    var sum = first * w[0];
    for (var i = 1; i < 11; i++) sum += (d.charCodeAt(i) - 48) * w[i];
    return sum % 89 === 0;
  }

  // Australian Medicare card number (10 or 11 digits, Mod-10 on first 8)
  function medicareValid(raw) {
    var d = String(raw || "").replace(/[\s-]/g, "");
    if (!/^[2-6]\d{9,10}$/.test(d)) return false;
    var w = [1, 3, 7, 9, 1, 3, 7, 9];
    var sum = 0;
    for (var i = 0; i < 8; i++) sum += (d.charCodeAt(i) - 48) * w[i];
    return (sum % 10) === (d.charCodeAt(8) - 48);
  }

  // UK NHS 10-digit number (Mod-11)
  function nhsValid(raw) {
    var d = String(raw || "").replace(/[\s-]/g, "");
    if (!/^\d{10}$/.test(d)) return false;
    var w = [10, 9, 8, 7, 6, 5, 4, 3, 2];
    var sum = 0;
    for (var i = 0; i < 9; i++) sum += (d.charCodeAt(i) - 48) * w[i];
    var rem = 11 - (sum % 11);
    var check = rem === 11 ? 0 : rem;
    if (check === 10) return false;
    return check === (d.charCodeAt(9) - 48);
  }

  function ninoValid(raw) {
    var c = String(raw || "").replace(/\s+/g, "").toUpperCase();
    return /^(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\d{6}[A-D]$/.test(c);
  }

  function vatValid(raw) {
    var c = String(raw || "").replace(/[\s.-]/g, "").toUpperCase();
    return /^(DE\d{9}|FR[A-Z0-9]{2}\d{9}|NL\d{9}B\d{2}|GB\d{9}|GB\d{12}|ES[A-Z0-9]\d{7}[A-Z0-9]|IT\d{11}|BE[01]\d{9}|ATU\d{8}|IE\d{7}[A-Z]{1,2})$/.test(c);
  }

  function emailValid(raw) {
    return /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(String(raw || "").trim());
  }

  function ipValid(raw) {
    var s = String(raw || "").trim();
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(s)) {
      return s.split(".").every(function (p) { return parseInt(p, 10) <= 255; });
    }
    return /^([0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{0,4}$/.test(s) && s.indexOf(":") !== -1;
  }

  function urlValid(raw) {
    return /^https?:\/\/[^\s/$.?#].[^\s]*$/i.test(String(raw || "").trim());
  }

  function phoneValid(raw) {
    var s = String(raw || "").trim();
    if (!/^[\+\d\(\)\-\s\.xext]+$/i.test(s)) return false;
    var digits = s.replace(/\D/g, "");
    return digits.length >= 8 && digits.length <= 15 && !/^\d{4}-\d{2}-\d{2}$/.test(s);
  }

  function usZipValid(raw) {
    return /^\d{5}(-\d{4})?$/.test(String(raw || "").trim());
  }

  function auUkPostcodeValid(raw) {
    var s = String(raw || "").trim().toUpperCase();
    return /^[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}$/.test(s) || /^(0[289]\d{2}|[1-9]\d{3})$/.test(s);
  }

  function dateValid(raw) {
    var s = String(raw || "").trim();
    return /^\d{4}[-/]\d{1,2}[-/]\d{1,2}(?:[T\s]\d{2}:\d{2}(?::\d{2})?Z?)?$/.test(s) ||
           /^\d{1,2}[-/]\d{1,2}[-/]\d{4}$/.test(s);
  }

  function checkHipaaZip3(raw) {
    var digits = String(raw || "").replace(/\D/g, "");
    if (digits.length < 3) return { valid: false };
    var prefix = digits.slice(0, 3);
    var restricted = HIPAA_RESTRICTED_ZIP3.has(prefix);
    return {
      valid: true,
      prefix: prefix,
      restricted: restricted,
      outputZip5: restricted ? "00000" : prefix + "00",
      outputZip3: restricted ? "000" : prefix
    };
  }

  /* -------------------- Parsing & Serialization (RFC 4180 + JSON) -------------------- */

  function detectDelimiter(sampleText) {
    var firstLine = String(sampleText || "").split(/\r?\n/)[0] || "";
    var candidates = [",", "\t", ";", "|"];
    var best = ",";
    var bestCount = 0;
    for (var i = 0; i < candidates.length; i++) {
      var d = candidates[i];
      var inQuotes = false;
      var count = 0;
      for (var c = 0; c < firstLine.length; c++) {
        var ch = firstLine[c];
        if (ch === '"') inQuotes = !inQuotes;
        else if (ch === d && !inQuotes) count++;
      }
      if (count > bestCount) {
        bestCount = count;
        best = d;
      }
    }
    return best;
  }

  function parseCSV(input, forcedDelimiter) {
    var text = String(input || "");
    if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
    var delimiter = forcedDelimiter || detectDelimiter(text);
    var rows = [];
    var row = [];
    var field = "";
    var inQuotes = false;

    for (var i = 0; i < text.length; i++) {
      var ch = text[i];
      if (inQuotes) {
        if (ch === '"') {
          if (text[i + 1] === '"') {
            field += '"';
            i++;
          } else {
            inQuotes = false;
          }
        } else {
          field += ch;
        }
      } else {
        if (ch === '"') {
          inQuotes = true;
        } else if (ch === delimiter) {
          row.push(field);
          field = "";
        } else if (ch === "\r" && text[i + 1] === "\n") {
          row.push(field);
          rows.push(row);
          row = [];
          field = "";
          i++;
        } else if (ch === "\n" || ch === "\r") {
          row.push(field);
          rows.push(row);
          row = [];
          field = "";
        } else {
          field += ch;
        }
      }
    }

    if (field.length > 0 || row.length > 0) {
      row.push(field);
      rows.push(row);
    }

    // Filter completely blank trailing lines
    rows = rows.filter(function (r) {
      return !(r.length === 1 && r[0] === "");
    });

    if (rows.length === 0) {
      return { format: delimiter === "\t" ? "tsv" : "csv", delimiter: delimiter, headers: [], rows: [] };
    }

    var headers = rows[0].map(function (h, idx) {
      var trimmed = String(h || "").trim();
      return trimmed || "column_" + (idx + 1);
    });

    var dataRows = rows.slice(1).map(function (r) {
      var out = new Array(headers.length);
      for (var c = 0; c < headers.length; c++) {
        out[c] = r[c] !== undefined ? String(r[c]) : "";
      }
      return out;
    });

    return {
      format: delimiter === "\t" ? "tsv" : "csv",
      delimiter: delimiter,
      headers: headers,
      rows: dataRows
    };
  }

  function parseTableInput(rawText, filename) {
    var trimmed = String(rawText || "").trim();
    if (!trimmed) return { format: "csv", delimiter: ",", headers: [], rows: [] };

    var lowerName = String(filename || "").toLowerCase();
    var looksJson = lowerName.endsWith(".json") || trimmed[0] === "[" || trimmed[0] === "{";
    if (looksJson) {
      try {
        var parsed = JSON.parse(trimmed);
        var arr = Array.isArray(parsed) ? parsed : (Array.isArray(parsed.data) ? parsed.data : [parsed]);
        if (arr.length > 0 && typeof arr[0] === "object" && arr[0] !== null && !Array.isArray(arr[0])) {
          var headerSet = [];
          var seen = new Set();
          arr.forEach(function (obj) {
            if (obj && typeof obj === "object") {
              Object.keys(obj).forEach(function (k) {
                if (!seen.has(k)) {
                  seen.add(k);
                  headerSet.push(k);
                }
              });
            }
          });
          var rows = arr.map(function (obj) {
            return headerSet.map(function (k) {
              var v = obj && obj[k];
              if (v === null || v === undefined) return "";
              return typeof v === "object" ? JSON.stringify(v) : String(v);
            });
          });
          return { format: "json", delimiter: ",", headers: headerSet, rows: rows };
        }
      } catch (_) {
        // Fall through to CSV parser
      }
    }

    var forcedDelim = lowerName.endsWith(".tsv") ? "\t" : undefined;
    return parseCSV(rawText, forcedDelim);
  }

  function csvEscape(val, delimiter) {
    var s = val === null || val === undefined ? "" : String(val);
    var needsQuote = s.indexOf('"') !== -1 || s.indexOf("\n") !== -1 || s.indexOf("\r") !== -1 || s.indexOf(delimiter) !== -1;
    if (!needsQuote) return s;
    return '"' + s.replace(/"/g, '""') + '"';
  }

  function serializeCSV(headers, rows, delimiter) {
    var delim = delimiter || ",";
    var lines = [headers.map(function (h) { return csvEscape(h, delim); }).join(delim)];
    for (var i = 0; i < rows.length; i++) {
      lines.push(rows[i].map(function (cell) { return csvEscape(cell, delim); }).join(delim));
    }
    return lines.join("\r\n");
  }

  function serializeJSON(headers, rows) {
    var out = new Array(rows.length);
    for (var i = 0; i < rows.length; i++) {
      var obj = {};
      for (var c = 0; c < headers.length; c++) {
        obj[headers[c]] = rows[i][c];
      }
      out[i] = obj;
    }
    return JSON.stringify(out, null, 2);
  }

  /* -------------------- Column & Cell PII Detection -------------------- */

  function classifyHeaderHint(header) {
    var h = String(header || "").toLowerCase().replace(/[^a-z0-9]+/g, "_");
    if (/(^|_)ssn($|_)|social_sec/.test(h)) return "ssn";
    if (/(^|_)tfn($|_)|tax_file/.test(h)) return "tfn";
    if (/(^|_)abn($|_)/.test(h)) return "abn";
    if (/medicare/.test(h)) return "medicare";
    if (/iban|bank_account|bban/.test(h)) return "iban";
    if (/nino|ni_num|national_ins/.test(h)) return "nino";
    if (/nhs/.test(h)) return "nhs";
    if (/vat|gst_id|tax_id/.test(h)) return "vat";
    if (/credit_card|card_num|cc_num|pan($|_)/.test(h)) return "card";
    if (/e_?mail/.test(h)) return "email";
    if (/phone|mobile|tel|fax|cell|sms/.test(h)) return "phone";
    if (/full_?name|first_?name|last_?name|patient_?name|customer_?name|employee_?name|client_?name|^name$|contact_?name|surname|given_?name/.test(h)) return "person_name";
    if (/dob|birth|admit|discharge|death_date|created_date|visit_date|date($|_)/.test(h)) return "dob";
    if (/(^|_)age($|_)/.test(h)) return "age";
    if (/zip/.test(h)) return "us_zip";
    if (/post_?code|postal/.test(h)) return "postcode";
    if (/address|street|suburb|city|residence/.test(h)) return "address";
    if (/(^|_)ip($|_)|ip_addr|ipv4|ipv6/.test(h)) return "ip";
    if (/url|website|linkedin|profile_link/.test(h)) return "url";
    if (/mrn|patient_?id|cust(omer)?_?id|employee_?id|user_?id|account_?num|acct|license|policy_?num|member_?id|order_?id/.test(h)) return "identifier";
    if (/note|comment|message|summary|description|diagnosis|feedback|transcript|bio|reason/.test(h)) return "free_text";
    return null;
  }

  function inlineDetectPatterns(text) {
    var s = String(text || "");
    if (!s) return false;
    if (/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/.test(s)) return true;
    if (/\b\d{3}-\d{2}-\d{4}\b/.test(s)) return true;
    if (/\b[A-Z]{2}\d{2}[A-Z0-9]{11,26}\b/.test(s.replace(/\s+/g, ""))) return true;
    if (/\b(?:\+?\d[\d\s().-]{7,14}\d)\b/.test(s)) return true;
    if (/\b(?:\d{1,3}\.){3}\d{1,3}\b/.test(s)) return true;
    return false;
  }

  function detectCellType(val) {
    var s = String(val || "").trim();
    if (!s) return null;
    if (emailValid(s)) return "email";
    if (ssnValid(s)) return "ssn";
    if (ibanValid(s)) return "iban";
    if (ninoValid(s)) return "nino";
    if (vatValid(s)) return "vat";
    if (luhnValid(s)) return "card";
    if (ipValid(s)) return "ip";
    if (urlValid(s)) return "url";
    if (dateValid(s)) return "dob";
    if (abnValid(s)) return "abn";
    if (tfnValid(s)) return "tfn";
    if (medicareValid(s)) return "medicare";
    if (nhsValid(s)) return "nhs";
    if (usZipValid(s)) return "us_zip";
    if (auUkPostcodeValid(s)) return "postcode";
    if (phoneValid(s)) return "phone";
    return null;
  }

  function defaultActionForType(type, preset) {
    var p = preset || "chatgpt";
    if (type === "none") return "keep";
    if (type === "free_text") return "inline_scrub";
    if (type === "age") return p === "hipaa" ? "generalize" : "keep";
    if (type === "dob") {
      return (p === "hipaa" || p === "au-oaic") ? "generalize" : "generalize";
    }
    if (type === "us_zip") return "generalize";
    if (type === "postcode") return "generalize";
    if (type === "person_name" || type === "email" || type === "identifier") {
      return "pseudonymize";
    }
    if (type === "ssn" || type === "tfn" || type === "abn" || type === "medicare" || type === "nino" || type === "nhs" || type === "iban" || type === "card") {
      if (p === "hipaa") return "redact";
      if (p === "gdpr") return "pseudonymize";
      if (p === "au-oaic") return "redact";
      return "partial_mask";
    }
    if (type === "vat") return p === "gdpr" ? "pseudonymize" : "partial_mask";
    if (type === "phone" || type === "address" || type === "ip" || type === "url") {
      if (p === "hipaa") return "redact";
      if (p === "chatgpt") return "pseudonymize";
      return "partial_mask";
    }
    return "pseudonymize";
  }

  function detectColumns(headers, rows, preset) {
    var activePreset = preset || "chatgpt";
    var sampleLimit = Math.min(rows.length, 250);
    return headers.map(function (header, colIdx) {
      var hint = classifyHeaderHint(header);
      var counts = {};
      var nonEmpty = 0;
      var inlineHits = 0;
      var samples = [];

      for (var r = 0; r < sampleLimit; r++) {
        var val = String(rows[r][colIdx] || "").trim();
        if (!val) continue;
        nonEmpty++;
        if (samples.length < 3 && samples.indexOf(val) === -1) samples.push(val);

        var t = null;
        if (hint === "tfn" && tfnValid(val)) t = "tfn";
        else if (hint === "abn" && abnValid(val)) t = "abn";
        else if (hint === "medicare" && medicareValid(val)) t = "medicare";
        else if (hint === "nhs" && nhsValid(val)) t = "nhs";
        else if (hint === "ssn" && ssnValid(val)) t = "ssn";
        else if (hint === "iban" && ibanValid(val)) t = "iban";
        else if (hint === "card" && luhnValid(val)) t = "card";
        else if (hint === "us_zip" && usZipValid(val)) t = "us_zip";
        else if (hint === "postcode" && auUkPostcodeValid(val)) t = "postcode";
        else if (hint === "age" && /^\d{1,3}$/.test(val)) t = "age";
        else if (hint === "free_text") {
          if (inlineDetectPatterns(val)) inlineHits++;
          t = "free_text";
        } else {
          t = detectCellType(val);
          if (!t && val.length > 35 && inlineDetectPatterns(val)) {
            inlineHits++;
            t = "free_text";
          }
        }
        if (t) counts[t] = (counts[t] || 0) + 1;
      }

      var topType = "none";
      var topCount = 0;
      Object.keys(counts).forEach(function (k) {
        if (counts[k] > topCount) {
          topCount = counts[k];
          topType = k;
        }
      });

      var detectedType = "none";
      var hitRate = 0;

      if (hint && (hint === "person_name" || hint === "address" || hint === "identifier" || hint === "age" || hint === "free_text")) {
        detectedType = hint;
        hitRate = nonEmpty > 0 ? Math.min(1, (counts[hint] || nonEmpty) / nonEmpty) : 0;
        if (hint === "free_text" && inlineHits > 0) {
          hitRate = inlineHits / Math.max(1, nonEmpty);
        }
      } else if (topType !== "none" && nonEmpty > 0 && topCount / nonEmpty >= 0.35) {
        detectedType = topType;
        hitRate = topCount / nonEmpty;
      } else if (hint && nonEmpty > 0) {
        detectedType = hint;
        hitRate = (counts[hint] || 0) / nonEmpty;
      } else if (hint) {
        detectedType = hint;
      }

      // Avoid misclassifying plain numeric columns as phone/AU postcode unless header agrees
      if ((detectedType === "postcode" || detectedType === "tfn" || detectedType === "medicare" || detectedType === "nhs") && !hint) {
        if (/amount|price|total|salary|revenue|score|qty|count|id|year|units/i.test(header)) {
          detectedType = "none";
          hitRate = 0;
        }
      }

      var meta = PII_META[detectedType] || PII_META.none;
      return {
        index: colIdx,
        name: header,
        detectedType: detectedType,
        label: meta.label,
        risk: meta.risk,
        hitRate: Math.round(hitRate * 100),
        nonEmpty: nonEmpty,
        samples: samples,
        action: defaultActionForType(detectedType, activePreset)
      };
    });
  }

  function applyPresetToRules(rules, preset) {
    return rules.map(function (r) {
      return Object.assign({}, r, {
        action: defaultActionForType(r.detectedType, preset)
      });
    });
  }

  /* -------------------- Deterministic Hashing & Mapping Context -------------------- */

  function fastHashHex(input, salt) {
    // 64-bit deterministic FNV-1a pair (synchronous, zero-dep, consistent in browser & Node)
    var str = String(salt || "") + "::" + String(input || "");
    var h1 = 0x811c9dc5;
    var h2 = 0x9e3779b9;
    for (var i = 0; i < str.length; i++) {
      var ch = str.charCodeAt(i);
      h1 ^= ch;
      h1 = Math.imul(h1, 0x01000193);
      h2 ^= (ch + i);
      h2 = Math.imul(h2, 0x85ebca6b);
    }
    var a = (h1 >>> 0).toString(16).padStart(8, "0");
    var b = (h2 >>> 0).toString(16).padStart(8, "0");
    return (a + b).toUpperCase();
  }

  function randomSaltHex() {
    var bytes = new Uint8Array(8);
    if (typeof globalThis.crypto !== "undefined" && globalThis.crypto.getRandomValues) {
      globalThis.crypto.getRandomValues(bytes);
    } else {
      for (var i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
    }
    var out = "";
    for (var j = 0; j < bytes.length; j++) out += bytes[j].toString(16).padStart(2, "0");
    return out.toUpperCase();
  }

  async function sha256HexAsync(input) {
    var str = String(input || "");
    if (typeof globalThis.crypto !== "undefined" && globalThis.crypto.subtle) {
      var buf = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
      var arr = new Uint8Array(buf);
      var hex = "";
      for (var i = 0; i < arr.length; i++) hex += arr[i].toString(16).padStart(2, "0");
      return hex;
    }
    return fastHashHex(str, "sha-fallback").toLowerCase();
  }

  function createMappingContext(opts) {
    var options = opts || {};
    return {
      version: 1,
      createdAt: new Date().toISOString(),
      preset: options.preset || "chatgpt",
      salt: options.salt || randomSaltHex(),
      counters: {},
      originalToToken: new Map(),
      tokenToOriginal: Object.create(null)
    };
  }

  function getOrAssignToken(ctx, category, rawValue) {
    var val = String(rawValue || "");
    var trimmed = val.trim();
    if (!trimmed) return val;
    var norm = trimmed.toLowerCase();
    var mapKey = category + "\u0000" + norm;
    if (ctx.originalToToken.has(mapKey)) {
      return ctx.originalToToken.get(mapKey);
    }

    var meta = PII_META[category] || PII_META.identifier;
    var prefix = meta.tokenPrefix || "VAL";
    var nextNum = (ctx.counters[prefix] || 0) + 1;
    ctx.counters[prefix] = nextNum;
    var padded = String(nextNum).padStart(3, "0");
    var token;
    if (category === "email") {
      token = "EMAIL_" + padded + "@masked.invalid";
    } else if (category === "phone") {
      token = "PHONE_" + padded;
    } else if (category === "person_name") {
      token = "PERSON_" + padded;
    } else {
      token = prefix + "_" + padded;
    }

    ctx.originalToToken.set(mapKey, token);
    ctx.tokenToOriginal[token] = trimmed;
    return token;
  }

  function buildMappingKey(ctx) {
    var cleanMap = {};
    Object.keys(ctx.tokenToOriginal).sort().forEach(function (k) {
      cleanMap[k] = ctx.tokenToOriginal[k];
    });
    return {
      version: ctx.version || 1,
      tool: "AnonymizeCSV",
      createdAt: ctx.createdAt,
      preset: ctx.preset,
      saltId: String(ctx.salt || "").slice(0, 8),
      tokenCount: Object.keys(cleanMap).length,
      tokenToOriginal: cleanMap
    };
  }

  /* -------------------- Cell Transforms -------------------- */

  function partialMaskValue(val, type) {
    var s = String(val || "").trim();
    if (!s) return s;
    if (type === "email" && s.indexOf("@") !== -1) {
      var parts = s.split("@");
      return parts[0].slice(0, 1) + "***@" + parts[1];
    }
    var clean = s.replace(/\s+/g, "");
    if (clean.length <= 4) return "*".repeat(clean.length);
    var tail = clean.slice(-4);
    var head = type === "iban" ? clean.slice(0, 4) : "";
    return head + "****" + tail;
  }

  function generalizeValue(val, type) {
    var s = String(val || "").trim();
    if (!s) return s;
    if (type === "dob") {
      var ym = s.match(/(19\d{2}|20\d{2})/);
      return ym ? ym[1] : "[YEAR]";
    }
    if (type === "age") {
      var num = parseInt(s, 10);
      if (Number.isFinite(num)) {
        return num > 89 ? "90+" : String(num);
      }
      return s;
    }
    if (type === "us_zip") {
      var z = checkHipaaZip3(s);
      return z.valid ? z.outputZip5 : "00000";
    }
    if (type === "postcode") {
      var upper = s.toUpperCase();
      if (/^\d{4}$/.test(upper)) return upper.slice(0, 2) + "00";
      var ukParts = upper.split(/\s+/);
      if (ukParts.length > 1) return ukParts[0] + " ***";
      return upper.slice(0, 3) + "***";
    }
    if (type === "ip") {
      if (s.indexOf(".") !== -1) {
        var o = s.split(".");
        if (o.length === 4) return o[0] + "." + o[1] + "." + o[2] + ".0";
      }
      return "2001:db8::/32";
    }
    return "[GENERALIZED]";
  }

  function scrubInlineText(text, ctx) {
    var s = String(text || "");
    if (!s) return { value: s, changed: false };
    var changed = false;

    // Emails
    s = s.replace(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, function (m) {
      changed = true;
      return getOrAssignToken(ctx, "email", m);
    });
    // US SSNs
    s = s.replace(/\b\d{3}-\d{2}-\d{4}\b/g, function (m) {
      if (!ssnValid(m)) return m;
      changed = true;
      return getOrAssignToken(ctx, "ssn", m);
    });
    // IBANs (contiguous or spaced common forms)
    s = s.replace(/\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b/g, function (m) {
      if (!ibanValid(m)) return m;
      changed = true;
      return getOrAssignToken(ctx, "iban", m);
    });
    // Payment cards (Luhn validated)
    s = s.replace(/\b(?:\d[ -]?){13,18}\d\b/g, function (m) {
      if (!luhnValid(m)) return m;
      changed = true;
      return getOrAssignToken(ctx, "card", m);
    });
    // IPv4 addresses
    s = s.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, function (m) {
      if (!ipValid(m)) return m;
      changed = true;
      return getOrAssignToken(ctx, "ip", m);
    });
    // Phone numbers (conservative to avoid matching short IDs/dates)
    s = s.replace(/(?<!\w)(?:\+?\d{1,3}[\s.-])?(?:\(\d{2,4}\)[\s.-]?|\d{3,4}[\s.-])\d{3,4}[\s.-]\d{3,4}(?!\w)/g, function (m) {
      if (!phoneValid(m) || /\d{4}-\d{2}-\d{2}/.test(m)) return m;
      changed = true;
      return getOrAssignToken(ctx, "phone", m);
    });
    return { value: s, changed: changed };
  }

  function scrubTable(table, rules, opts) {
    var options = opts || {};
    var ctx = options.context || createMappingContext({ preset: options.preset || "chatgpt" });
    var activeRules = rules || [];
    var keptHeaders = [];
    var keptRuleCols = [];

    for (var i = 0; i < table.headers.length; i++) {
      var rule = activeRules[i] || { index: i, name: table.headers[i], detectedType: "none", action: "keep" };
      if (rule.action !== "drop") {
        keptHeaders.push(table.headers[i]);
        keptRuleCols.push(rule);
      }
    }

    var rowLimit = options.maxRows ? Math.min(table.rows.length, options.maxRows) : table.rows.length;
    var outRows = new Array(rowLimit);
    var protectedCells = 0;
    var droppedColumns = table.headers.length - keptHeaders.length;
    var actionCounts = {};

    for (var r = 0; r < rowLimit; r++) {
      var srcRow = table.rows[r];
      var outRow = new Array(keptRuleCols.length);

      for (var c = 0; c < keptRuleCols.length; c++) {
        var colRule = keptRuleCols[c];
        var raw = srcRow[colRule.index] !== undefined ? String(srcRow[colRule.index]) : "";
        var act = colRule.action || "keep";
        var next = raw;

        if (raw.trim() !== "" && act !== "keep") {
          if (act === "pseudonymize") {
            next = getOrAssignToken(ctx, colRule.detectedType === "none" ? "identifier" : colRule.detectedType, raw);
          } else if (act === "inline_scrub") {
            var res = scrubInlineText(raw, ctx);
            next = res.value;
            if (res.changed) {
              protectedCells++;
              actionCounts[act] = (actionCounts[act] || 0) + 1;
            }
            outRow[c] = next;
            continue;
          } else if (act === "generalize") {
            next = generalizeValue(raw, colRule.detectedType);
          } else if (act === "partial_mask") {
            next = partialMaskValue(raw, colRule.detectedType);
          } else if (act === "hash") {
            next = "h_" + fastHashHex(raw.trim().toLowerCase(), ctx.salt);
          } else if (act === "redact") {
            next = "[REDACTED]";
          }

          if (next !== raw) {
            protectedCells++;
            actionCounts[act] = (actionCounts[act] || 0) + 1;
          }
        }
        outRow[c] = next;
      }
      outRows[r] = outRow;
    }

    return {
      headers: keptHeaders,
      rows: outRows,
      sourceRowCount: table.rows.length,
      processedRowCount: rowLimit,
      droppedColumns: droppedColumns,
      protectedCells: protectedCells,
      actionCounts: actionCounts,
      context: ctx
    };
  }

  /* -------------------- Reversible AI Response Re-Identifier -------------------- */

  function escapeRegExp(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function reidentifyText(inputText, mappingKeyObj) {
    var text = String(inputText || "");
    var map = (mappingKeyObj && (mappingKeyObj.tokenToOriginal || mappingKeyObj)) || {};
    var tokens = Object.keys(map).filter(function (k) { return k && typeof map[k] === "string"; });
    // Sort longest token first to prevent prefix collisions (e.g., PERSON_1 vs PERSON_10)
    tokens.sort(function (a, b) { return b.length - a.length; });

    var restored = text;
    var replacedCount = 0;
    var matchedTokens = [];

    for (var i = 0; i < tokens.length; i++) {
      var tok = tokens[i];
      var orig = map[tok];
      // Match whole token boundaries when alphanumeric/underscore
      var re = new RegExp("(?<![A-Za-z0-9_])" + escapeRegExp(tok) + "(?![A-Za-z0-9_])", "g");
      var hits = 0;
      restored = restored.replace(re, function () {
        hits++;
        return orig;
      });
      if (hits > 0) {
        replacedCount += hits;
        matchedTokens.push({ token: tok, count: hits });
      }
    }

    return {
      restoredText: restored,
      replacedCount: replacedCount,
      matchedTokenCount: matchedTokens.length,
      matchedTokens: matchedTokens
    };
  }

  /* -------------------- Zero-PII Compliance Audit Summary -------------------- */

  async function buildAuditSummary(meta) {
    var m = meta || {};
    var inputDigest = await sha256HexAsync(m.rawContent || "");
    var outputDigest = await sha256HexAsync(m.scrubbedContent || "");
    return {
      certificateId: "ACSV-AUD-" + fastHashHex((m.fileName || "file") + ":" + Date.now(), m.salt || "audit").slice(0, 10),
      generatedAt: new Date().toISOString(),
      preset: m.preset || "chatgpt",
      processingMode: "100% local browser memory (0 bytes raw data uploaded)",
      fileName: String(m.fileName || "dataset.csv").slice(0, 120),
      rowsProcessed: m.rowsProcessed || 0,
      columnsInput: (m.rules || []).length,
      columnsDropped: m.droppedColumns || 0,
      cellsProtected: m.protectedCells || 0,
      inputSha256: inputDigest,
      outputSha256: outputDigest,
      rulesApplied: (m.rules || []).map(function (r) {
        return {
          column: r.name,
          detectedType: r.detectedType,
          action: r.action
        };
      }),
      disclaimer: "AnonymizeCSV assists technical de-identification workflows and does not constitute legal advice. Verify outputs before external release."
    };
  }

  /* -------------------- Pure-JS ZIP Archive Writer (Store, CRC32) -------------------- */

  var CRC_TABLE = (function () {
    var tbl = new Uint32Array(256);
    for (var n = 0; n < 256; n++) {
      var c = n;
      for (var k = 0; k < 8; k++) {
        c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
      }
      tbl[n] = c >>> 0;
    }
    return tbl;
  })();

  function crc32(bytes) {
    var c = 0xffffffff;
    for (var i = 0; i < bytes.length; i++) {
      c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
    }
    return (c ^ 0xffffffff) >>> 0;
  }

  function writeU16(arr, off, val) {
    arr[off] = val & 0xff;
    arr[off + 1] = (val >>> 8) & 0xff;
  }

  function writeU32(arr, off, val) {
    arr[off] = val & 0xff;
    arr[off + 1] = (val >>> 8) & 0xff;
    arr[off + 2] = (val >>> 16) & 0xff;
    arr[off + 3] = (val >>> 24) & 0xff;
  }

  function buildZipArchive(files) {
    var enc = new TextEncoder();
    var localParts = [];
    var centralParts = [];
    var offset = 0;

    for (var i = 0; i < files.length; i++) {
      var nameBytes = enc.encode(files[i].name);
      var dataBytes = files[i].bytes instanceof Uint8Array
        ? files[i].bytes
        : enc.encode(String(files[i].bytes || ""));
      var crc = crc32(dataBytes);

      var lfh = new Uint8Array(30 + nameBytes.length);
      writeU32(lfh, 0, 0x04034b50);
      writeU16(lfh, 4, 20);
      writeU16(lfh, 6, 0x0800); // UTF-8
      writeU16(lfh, 8, 0);      // Store
      writeU16(lfh, 10, 0);
      writeU16(lfh, 12, 0x5421);
      writeU32(lfh, 14, crc);
      writeU32(lfh, 18, dataBytes.length);
      writeU32(lfh, 22, dataBytes.length);
      writeU16(lfh, 26, nameBytes.length);
      writeU16(lfh, 28, 0);
      lfh.set(nameBytes, 30);

      localParts.push(lfh, dataBytes);

      var cdh = new Uint8Array(46 + nameBytes.length);
      writeU32(cdh, 0, 0x02014b50);
      writeU16(cdh, 4, 20);
      writeU16(cdh, 6, 20);
      writeU16(cdh, 8, 0x0800);
      writeU16(cdh, 10, 0);
      writeU16(cdh, 12, 0);
      writeU16(cdh, 14, 0x5421);
      writeU32(cdh, 16, crc);
      writeU32(cdh, 20, dataBytes.length);
      writeU32(cdh, 24, dataBytes.length);
      writeU16(cdh, 28, nameBytes.length);
      writeU16(cdh, 30, 0);
      writeU16(cdh, 32, 0);
      writeU16(cdh, 34, 0);
      writeU16(cdh, 36, 0);
      writeU32(cdh, 38, 0);
      writeU32(cdh, 42, offset);
      cdh.set(nameBytes, 46);

      centralParts.push(cdh);
      offset += lfh.length + dataBytes.length;
    }

    var cdSize = centralParts.reduce(function (acc, b) { return acc + b.length; }, 0);
    var eocd = new Uint8Array(22);
    writeU32(eocd, 0, 0x06054b50);
    writeU16(eocd, 4, 0);
    writeU16(eocd, 6, 0);
    writeU16(eocd, 8, files.length);
    writeU16(eocd, 10, files.length);
    writeU32(eocd, 12, cdSize);
    writeU32(eocd, 16, offset);
    writeU16(eocd, 20, 0);

    var totalLen = offset + cdSize + eocd.length;
    var out = new Uint8Array(totalLen);
    var pos = 0;
    localParts.forEach(function (p) { out.set(p, pos); pos += p.length; });
    centralParts.forEach(function (p) { out.set(p, pos); pos += p.length; });
    out.set(eocd, pos);
    return out;
  }

  /* -------------------- Built-In Synthetic Demo Datasets (Checksum-Valid, 100% Fictional) -------------------- */

  var DEMO_DATASETS = {
    hipaa: {
      label: "US HIPAA Clinic",
      preset: "hipaa",
      files: [
        {
          name: "hipaa_clinic_patients.csv",
          content: [
            "patient_id,patient_name,dob,age,ssn,zip_code,phone,email,diagnosis_group,visit_cost,clinical_notes",
            "MRN-88101,Eleanor Vance,1932-04-14,92,123-45-6789,03601,(802) 555-0142,eleanor.vance@example.com,Cardiology,1420,\"Follow-up scheduled; notify eleanor.vance@example.com or (802) 555-0142.\"",
            "MRN-88102,Marcus Sterling,1984-09-22,42,234-56-7890,94107,(415) 555-0198,m.sterling@example.com,Orthopedics,890,\"Physical therapy plan approved; SSN 234-56-7890 verified at intake.\"",
            "MRN-88103,Priya Nair,1971-11-03,55,345-67-8901,10016,(212) 555-0175,priya.nair@example.com,Endocrinology,640,\"Lab results emailed to priya.nair@example.com.\"",
            "MRN-88104,Arthur Pendelton,1935-01-29,91,456-78-9012,82190,(307) 555-0111,a.pendelton@example.com,Pulmonology,2150,\"Annual spirometry review completed; spouse on file.\"",
            "MRN-88105,Sofia Morales,1993-07-08,33,567-89-0123,60611,(312) 555-0164,sofia.m@example.com,Dermatology,310,\"No complications reported; callback (312) 555-0164.\"",
            "MRN-88106,Daniel Brooks,1968-12-19,58,678-90-1234,05902,(802) 555-0183,d.brooks@example.com,Cardiology,1180,\"Medication adjusted; portal login from 198.51.100.42.\""
          ].join("\n")
        }
      ]
    },
    gdpr: {
      label: "EU/UK GDPR SaaS",
      preset: "gdpr",
      files: [
        {
          name: "eu_saas_customers.csv",
          content: [
            "customer_id,full_name,email,country,iban,uk_nino,vat_id,ip_address,mrr_eur,support_notes",
            "EU-1001,Clara Lindner,clara.lindner@example.de,DE,DE89370400440532013000,,DE123456789,192.0.2.14,249,\"Requested invoice resend to clara.lindner@example.de.\"",
            "EU-1002,Oliver Bennett,o.bennett@example.co.uk,GB,GB29NWBK60161331926819,QQ123456C,GB999999973,203.0.113.21,499,\"Bank wire confirmed from GB29NWBK60161331926819.\"",
            "EU-1003,Amelie Laurent,a.laurent@example.fr,FR,FR1420041010050500013M02606,,FR12345678901,198.51.100.77,149,\"Upgraded annual seat count; contact +33 1 55 50 12 34.\"",
            "EU-1004,Bram Peeters,bram.peeters@example.nl,NL,NL91ABNA0417164300,,NL123456789B01,192.0.2.88,349,\"Requested GDPR Art. 15 export copy.\"",
            "EU-1005,Lucia Fernandez,lucia.f@example.es,ES,ES9121000418450200051332,,ESB12345678,203.0.113.94,199,\"Asked about billing change; IP 203.0.113.94.\""
          ].join("\n")
        }
      ]
    },
    au: {
      label: "AU OAIC Payroll",
      preset: "au-oaic",
      files: [
        {
          name: "au_hr_payroll.csv",
          content: [
            "employee_id,employee_name,email,phone,tfn,abn,medicare_no,postcode,base_salary_aud,notes",
            "AU-401,Jack Thompson,jack.t@example.com.au,+61 2 5550 1122,123456782,51824753556,2123456701,2000,118000,\"Tax form confirmed by jack.t@example.com.au.\"",
            "AU-402,Chloe Gallagher,chloe.g@example.com.au,+61 3 5550 3344,876543210,51824753556,3456789081,3000,132000,\"Super fund transfer requested.\"",
            "AU-403,Liam Patel,liam.p@example.com.au,+61 7 5550 5566,123456782,51824753556,2987654341,4000,98500,\"Remote contractor review; call +61 7 5550 5566.\"",
            "AU-404,Mia Kowalski,mia.k@example.com.au,+61 8 5550 7788,876543210,51824753556,4123456721,6000,145000,\"Long service leave audit complete.\""
          ].join("\n")
        }
      ]
    },
    multifile: {
      label: "Multi-File Linked Demo",
      preset: "chatgpt",
      files: [
        {
          name: "customers.csv",
          content: [
            "customer_id,full_name,email,phone,segment",
            "CUST-101,Hannah Reed,hannah.reed@example.com,(206) 555-0121,Enterprise",
            "CUST-102,Noah Keller,noah.keller@example.com,(617) 555-0188,Mid-Market",
            "CUST-103,Grace Cho,grace.cho@example.com,(415) 555-0155,SMB",
            "CUST-104,David Okafor,david.o@example.com,(512) 555-0190,Enterprise"
          ].join("\n")
        },
        {
          name: "orders.csv",
          content: [
            "order_id,customer_id,email,amount_usd,order_date,notes",
            "ORD-9001,CUST-101,hannah.reed@example.com,4800,2026-10-12,\"PO signed by hannah.reed@example.com\"",
            "ORD-9002,CUST-102,noah.keller@example.com,1250,2026-10-18,\"Renewal quote approved\"",
            "ORD-9003,CUST-101,hannah.reed@example.com,2100,2026-11-04,\"Add-on seats\"",
            "ORD-9004,CUST-103,grace.cho@example.com,490,2026-11-11,\"Annual upgrade inquiry\"",
            "ORD-9005,CUST-104,david.o@example.com,6200,2026-11-29,\"Multi-year renewal\""
          ].join("\n")
        }
      ]
    }
  };

  return {
    HIPAA_RESTRICTED_ZIP3: HIPAA_RESTRICTED_ZIP3,
    PII_META: PII_META,
    VALID_ACTIONS: VALID_ACTIONS,
    DEMO_DATASETS: DEMO_DATASETS,
    luhnValid: luhnValid,
    ssnValid: ssnValid,
    ibanValid: ibanValid,
    tfnValid: tfnValid,
    abnValid: abnValid,
    medicareValid: medicareValid,
    nhsValid: nhsValid,
    ninoValid: ninoValid,
    vatValid: vatValid,
    emailValid: emailValid,
    ipValid: ipValid,
    urlValid: urlValid,
    phoneValid: phoneValid,
    usZipValid: usZipValid,
    auUkPostcodeValid: auUkPostcodeValid,
    dateValid: dateValid,
    checkHipaaZip3: checkHipaaZip3,
    detectDelimiter: detectDelimiter,
    parseCSV: parseCSV,
    parseTableInput: parseTableInput,
    serializeCSV: serializeCSV,
    serializeJSON: serializeJSON,
    classifyHeaderHint: classifyHeaderHint,
    detectColumns: detectColumns,
    applyPresetToRules: applyPresetToRules,
    defaultActionForType: defaultActionForType,
    createMappingContext: createMappingContext,
    buildMappingKey: buildMappingKey,
    scrubInlineText: scrubInlineText,
    scrubTable: scrubTable,
    reidentifyText: reidentifyText,
    buildAuditSummary: buildAuditSummary,
    buildZipArchive: buildZipArchive,
    sha256HexAsync: sha256HexAsync,
    fastHashHex: fastHashHex
  };
});
