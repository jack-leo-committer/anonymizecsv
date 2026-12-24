/* AnonymizeCSV Main Workbench Controller (100% local processing, zero raw uploads) */
(function () {
  "use strict";

  var ENG = window.ACSVEngine;
  var CFG = window.SITE_CONFIG || {};
  var API = window.ACSVApi;
  var TEL = window.ACSVTelemetry;
  var I18N = window.ACSVI18n;

  var state = {
    preset: "chatgpt",
    files: [],          // [{ name, rawContent, table, rules, scrubbed }]
    activeFileIdx: 0,
    mappingCtx: null,
    mappingKey: null,
    showDiff: true,
    outputFormat: "csv",
    lastAudit: null
  };

  function $(id) { return document.getElementById(id); }

  function toast(msg, isErr) {
    var box = $("toast-container");
    if (!box) return;
    var el = document.createElement("div");
    el.className = "toast" + (isErr ? " is-error" : "");
    el.setAttribute("role", isErr ? "alert" : "status");
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(function () { el.remove(); }, 4200);
  }

  function escapeHtml(s) {
    return String(s || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function track(ev, feature) {
    if (TEL && TEL.track) TEL.track(ev, { feature: feature || "", page: "/" });
  }

  function downloadBlob(blob, filename) {
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(function () {
      URL.revokeObjectURL(url);
      a.remove();
    }, 500);
  }

  function switchTab(tabName) {
    var btns = document.querySelectorAll(".tab-btn[data-tab]");
    var panels = document.querySelectorAll(".tab-panel[data-panel]");
    btns.forEach(function (b) {
      var active = b.getAttribute("data-tab") === tabName;
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    panels.forEach(function (p) {
      p.hidden = p.getAttribute("data-panel") !== tabName;
    });
    if (tabName === "preview") renderPreview();
  }

  function getRowCap() {
    return (API && API.isPro()) ? 0 : (CFG.freeRowLimit || 2000);
  }

  function recomputeAll() {
    var rowCap = getRowCap();
    var ctx = ENG.createMappingContext({ preset: state.preset });
    var totalRows = 0;
    var totalProtected = 0;

    state.files.forEach(function (f) {
      f.scrubbed = ENG.scrubTable(f.table, f.rules, {
        context: ctx,
        preset: state.preset,
        maxRows: rowCap > 0 ? rowCap : undefined
      });
      totalRows += f.scrubbed.processedRowCount;
      totalProtected += f.scrubbed.protectedCells;
    });

    state.mappingCtx = ctx;
    state.mappingKey = ENG.buildMappingKey(ctx);

    if ($("stat-rows")) $("stat-rows").textContent = I18N ? I18N.formatNumber(totalRows) : String(totalRows);
    if ($("stat-protected")) $("stat-protected").textContent = I18N ? I18N.formatNumber(totalProtected) : String(totalProtected);
    if ($("stat-tokens")) $("stat-tokens").textContent = String(state.mappingKey.tokenCount);
    if ($("stat-uploaded")) $("stat-uploaded").textContent = "0 B";

    // Row limit notice
    var limitBanner = $("row-limit-banner");
    if (limitBanner) {
      var truncated = state.files.some(function (f) {
        return rowCap > 0 && f.table.rows.length > rowCap;
      });
      limitBanner.hidden = !truncated;
    }

    renderFileQueue();
    renderRulesTable();
    renderPreview();
  }

  function renderFileQueue() {
    var queue = $("file-queue");
    if (!queue) return;
    queue.innerHTML = "";
    if (state.files.length === 0) {
      queue.hidden = true;
      return;
    }
    queue.hidden = false;
    state.files.forEach(function (f, idx) {
      var chip = document.createElement("button");
      chip.type = "button";
      chip.className = "file-chip" + (idx === state.activeFileIdx ? " is-active" : "");
      chip.textContent = f.name + " (" + f.table.rows.length + " rows)";
      chip.addEventListener("click", function () {
        state.activeFileIdx = idx;
        renderFileQueue();
        renderRulesTable();
        renderPreview();
      });
      queue.appendChild(chip);
    });
  }

  function renderRulesTable() {
    var tbody = $("rules-tbody");
    var empty = $("rules-empty");
    var wrap = $("rules-table-wrap");
    if (!tbody) return;

    var f = state.files[state.activeFileIdx];
    if (!f) {
      if (empty) empty.hidden = false;
      if (wrap) wrap.hidden = true;
      return;
    }
    if (empty) empty.hidden = true;
    if (wrap) wrap.hidden = false;

    tbody.innerHTML = "";
    var actionLabels = {
      pseudonymize: "Pseudonymize (Reversible)",
      inline_scrub: "Inline Free-Text Scrub",
      generalize: "Generalize (Year/ZIP3/90+)",
      partial_mask: "Partial Mask (Keep Tail)",
      hash: "SHA-256 Hash (One-Way)",
      redact: "Redact ([REDACTED])",
      drop: "Drop Column",
      keep: "Keep Unchanged"
    };

    f.rules.forEach(function (rule, colIdx) {
      var tr = document.createElement("tr");
      var riskCls = rule.risk === "high" ? "tag-high" : rule.risk === "medium" ? "tag-medium" : rule.risk === "low" ? "tag-low" : "tag-none";
      var sampleText = (rule.samples || []).slice(0, 2).join(" · ") || "—";

      var tdName = document.createElement("td");
      tdName.innerHTML = '<strong class="mono">' + escapeHtml(rule.name) + "</strong>";

      var tdType = document.createElement("td");
      tdType.innerHTML = '<span class="tag ' + riskCls + '">' + escapeHtml(rule.label) + "</span>";

      var tdHit = document.createElement("td");
      tdHit.className = "mono";
      tdHit.textContent = rule.detectedType === "none" ? "—" : rule.hitRate + "%";

      var tdSample = document.createElement("td");
      tdSample.className = "sample-cell";
      tdSample.title = sampleText;
      tdSample.textContent = sampleText;

      var tdAction = document.createElement("td");
      var sel = document.createElement("select");
      sel.className = "action-select";
      sel.setAttribute("aria-label", "Action for column " + rule.name);
      ENG.VALID_ACTIONS.forEach(function (act) {
        var opt = document.createElement("option");
        opt.value = act;
        opt.textContent = actionLabels[act] || act;
        if (act === rule.action) opt.selected = true;
        sel.appendChild(opt);
      });
      sel.addEventListener("change", function (e) {
        f.rules[colIdx].action = e.target.value;
        recomputeAll();
      });
      tdAction.appendChild(sel);

      tr.appendChild(tdName);
      tr.appendChild(tdType);
      tr.appendChild(tdHit);
      tr.appendChild(tdSample);
      tr.appendChild(tdAction);
      tbody.appendChild(tr);
    });
  }

  function renderPreview() {
    var head = $("preview-thead");
    var body = $("preview-tbody");
    var empty = $("preview-empty");
    var wrap = $("preview-table-wrap");
    if (!head || !body) return;

    var f = state.files[state.activeFileIdx];
    if (!f || !f.scrubbed) {
      if (empty) empty.hidden = false;
      if (wrap) wrap.hidden = true;
      return;
    }
    if (empty) empty.hidden = true;
    if (wrap) wrap.hidden = false;

    var keptCols = [];
    f.rules.forEach(function (r) {
      if (r.action !== "drop") keptCols.push(r);
    });

    head.innerHTML = "<tr>" + keptCols.map(function (c) {
      return "<th>" + escapeHtml(c.name) + "</th>";
    }).join("") + "</tr>";

    var limit = Math.min(f.scrubbed.rows.length, 25);
    var html = "";
    for (var r = 0; r < limit; r++) {
      html += "<tr>";
      for (var c = 0; c < keptCols.length; c++) {
        var origVal = f.table.rows[r][keptCols[c].index] || "";
        var outVal = f.scrubbed.rows[r][c] || "";
        if (origVal !== outVal) {
          html += '<td class="cell-changed">';
          if (state.showDiff) {
            html += '<span class="cell-before">' + escapeHtml(origVal) + "</span>";
          }
          html += escapeHtml(outVal) + "</td>";
        } else {
          html += "<td>" + escapeHtml(outVal) + "</td>";
        }
      }
      html += "</tr>";
    }
    body.innerHTML = html;

    var note = $("preview-count-note");
    if (note) {
      note.textContent = "Showing first " + limit + " of " + f.scrubbed.processedRowCount + " scrubbed rows (" + f.scrubbed.droppedColumns + " columns dropped).";
    }
  }

  function loadFileObjects(fileEntries, presetOverride) {
    if (!fileEntries || fileEntries.length === 0) return;

    var isMulti = fileEntries.length > 1;
    var isDemo = Boolean(presetOverride);
    if (isMulti && !isDemo && !(API && API.isPro())) {
      openProModal("Multi-File Linked Batch Scrubbing", "Process multiple linked CSVs (e.g., customers.csv + orders.csv) using one shared salt and export a single .ZIP archive.");
      track("pro_gate_click", "multi_file");
      return;
    }

    if (presetOverride) {
      state.preset = presetOverride;
      syncPresetPills();
    }

    state.files = fileEntries.map(function (entry) {
      var table = ENG.parseTableInput(entry.content, entry.name);
      var rules = ENG.detectColumns(table.headers, table.rows, state.preset);
      return {
        name: entry.name,
        rawContent: entry.content,
        table: table,
        rules: rules,
        scrubbed: null
      };
    });
    state.activeFileIdx = 0;
    recomputeAll();
    switchTab("configure");

    var ws = $("workbench-studio");
    if (ws) ws.hidden = false;

    // Pre-populate AI Reply sample placeholder on demo load for effortless round-trip testing
    var tokens = Object.keys(state.mappingKey.tokenToOriginal || {});
    if ($("reid-input") && !$("reid-input").value.trim() && tokens.length >= 1) {
      var sampleTok = tokens.find(function (t) { return t.indexOf("PERSON_") === 0; }) || tokens[0];
      var sampleTok2 = tokens.find(function (t) { return t.indexOf("EMAIL_") === 0; }) || tokens[1] || "";
      $("reid-input").placeholder = "Example AI reply:\nFollow up with " + sampleTok + (sampleTok2 ? " (" + sampleTok2 + ")" : "") + " regarding Q4 renewal priority.";
    }

    toast("Loaded " + fileEntries.length + " file(s) locally — 0 bytes uploaded.");
  }

  function loadDemo(demoKey) {
    var demo = ENG.DEMO_DATASETS[demoKey];
    if (!demo) return;
    loadFileObjects(demo.files, demo.preset);
    track("demo_loaded", demoKey);
  }

  function readBrowserFiles(fileList) {
    var arr = Array.from(fileList || []).filter(function (f) {
      return /\.(csv|tsv|txt|json)$/i.test(f.name) || f.type.indexOf("text") === 0 || f.type === "application/json";
    });
    if (arr.length === 0) {
      toast("Please choose a .csv, .tsv, or .json file.", true);
      return;
    }
    if (arr.length > 1 && !(API && API.isPro())) {
      openProModal("Multi-File Linked Batch Scrubbing", "Upgrade to Pro to scrub multiple linked tables together and export a .ZIP archive.");
      track("pro_gate_click", "multi_file_upload");
      return;
    }
    Promise.all(arr.map(function (file) {
      return file.text().then(function (txt) { return { name: file.name, content: txt }; });
    })).then(function (entries) {
      loadFileObjects(entries);
      track("file_loaded", entries.length > 1 ? "multi" : "single");
    }).catch(function () {
      toast("Could not read one of the selected files.", true);
    });
  }

  function syncPresetPills() {
    document.querySelectorAll(".pill-btn[data-preset]").forEach(function (btn) {
      btn.classList.toggle("is-active", btn.getAttribute("data-preset") === state.preset);
    });
  }

  function applyPreset(preset) {
    state.preset = preset;
    syncPresetPills();
    state.files.forEach(function (f) {
      f.rules = ENG.applyPresetToRules(f.rules, preset);
    });
    recomputeAll();
    track("preset_applied", preset);
    toast("Applied preset: " + preset.toUpperCase());
  }

  function exportActiveFile() {
    var f = state.files[state.activeFileIdx];
    if (!f || !f.scrubbed) {
      toast("Load a CSV file or sample dataset first.", true);
      return;
    }
    var base = f.name.replace(/\.[^.]+$/, "");
    var outText, mime, ext;
    if (state.outputFormat === "json") {
      outText = ENG.serializeJSON(f.scrubbed.headers, f.scrubbed.rows);
      mime = "application/json;charset=utf-8";
      ext = "json";
    } else if (state.outputFormat === "tsv") {
      outText = ENG.serializeCSV(f.scrubbed.headers, f.scrubbed.rows, "\t");
      mime = "text/tab-separated-values;charset=utf-8";
      ext = "tsv";
    } else {
      outText = ENG.serializeCSV(f.scrubbed.headers, f.scrubbed.rows, ",");
      mime = "text/csv;charset=utf-8";
      ext = "csv";
    }
    downloadBlob(new Blob([outText], { type: mime }), base + "_anonymized." + ext);
    track("export_downloaded", state.outputFormat);
    toast("Downloaded " + base + "_anonymized." + ext);
  }

  function exportMappingKey() {
    if (!state.mappingKey || state.mappingKey.tokenCount === 0) {
      toast("No reversible tokens generated yet. Use Pseudonymize on at least one column.", true);
      return;
    }
    var json = JSON.stringify(state.mappingKey, null, 2);
    downloadBlob(new Blob([json], { type: "application/json;charset=utf-8" }), "anonymizecsv-mapping-key.json");
    track("export_downloaded", "mapping_key");
    toast("Saved Mapping Key locally. Keep it private — never upload it to AI tools.");
  }

  async function buildAndSaveAudit(openPrintWindow) {
    var f = state.files[state.activeFileIdx];
    if (!f || !f.scrubbed) {
      toast("Load a dataset first.", true);
      return;
    }
    if (openPrintWindow && !(API && API.isPro())) {
      openProModal("Printable Compliance Audit Certificate", "Generate a printable SHA-256 Audit Certificate (zero raw PII) and store audit history in your account.");
      track("pro_gate_click", "audit_certificate");
      return;
    }
    var outText = ENG.serializeCSV(f.scrubbed.headers, f.scrubbed.rows, ",");
    var audit = await ENG.buildAuditSummary({
      fileName: f.name,
      preset: state.preset,
      rowsProcessed: f.scrubbed.processedRowCount,
      droppedColumns: f.scrubbed.droppedColumns,
      protectedCells: f.scrubbed.protectedCells,
      rules: f.rules,
      rawContent: f.rawContent,
      scrubbedContent: outText,
      salt: state.mappingCtx ? state.mappingCtx.salt : "audit"
    });
    state.lastAudit = audit;

    // If signed in, sync zero-PII audit summary to account
    if (API && API.getUser()) {
      await API.request(CFG.api.audits, { method: "POST", body: audit });
    }

    if (openPrintWindow) {
      var rowsHtml = audit.rulesApplied.map(function (r) {
        return "<tr><td>" + escapeHtml(r.column) + "</td><td>" + escapeHtml(r.detectedType) + "</td><td>" + escapeHtml(r.action) + "</td></tr>";
      }).join("");
      var certHtml = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Audit Certificate ' + escapeHtml(audit.certificateId) + '</title>' +
        '<style>body{font-family:system-ui,sans-serif;max-width:780px;margin:36px auto;padding:0 20px;color:#0f172a}h1{margin:0 0 6px}table{width:100%;border-collapse:collapse;margin-top:16px}th,td{border:1px solid #cbd5e1;padding:8px 10px;text-align:left;font-size:13px}th{background:#f1f5f9}.meta{background:#f8fafc;border:1px solid #cbd5e1;padding:14px;border-radius:8px;font-size:13px;line-height:1.7}code{font-family:monospace;font-size:12px}</style></head><body>' +
        '<h1>AnonymizeCSV Compliance Audit Certificate</h1>' +
        '<p><strong>Certificate ID:</strong> ' + escapeHtml(audit.certificateId) + ' · <strong>Generated:</strong> ' + escapeHtml(audit.generatedAt) + '</p>' +
        '<div class="meta"><strong>Preset:</strong> ' + escapeHtml(audit.preset.toUpperCase()) + '<br>' +
        '<strong>File:</strong> ' + escapeHtml(audit.fileName) + ' · <strong>Rows Processed:</strong> ' + audit.rowsProcessed + ' · <strong>Cells Protected:</strong> ' + audit.cellsProtected + '<br>' +
        '<strong>Input SHA-256:</strong> <code>' + escapeHtml(audit.inputSha256) + '</code><br>' +
        '<strong>Output SHA-256:</strong> <code>' + escapeHtml(audit.outputSha256) + '</code><br>' +
        '<strong>Processing Mode:</strong> ' + escapeHtml(audit.processingMode) + '</div>' +
        '<h2>Applied Column Rules</h2><table><thead><tr><th>Column</th><th>Detected Type</th><th>Action</th></tr></thead><tbody>' + rowsHtml + '</tbody></table>' +
        '<p style="margin-top:18px;font-size:12px;color:#475569">' + escapeHtml(audit.disclaimer) + '</p>' +
        '<script>window.print();</script></body></html>';
      var w = window.open("", "_blank");
      if (w) {
        w.document.write(certHtml);
        w.document.close();
      } else {
        downloadBlob(new Blob([certHtml], { type: "text/html;charset=utf-8" }), audit.certificateId + ".html");
      }
      toast("Generated Audit Certificate " + audit.certificateId);
    } else {
      downloadBlob(new Blob([JSON.stringify(audit, null, 2)], { type: "application/json;charset=utf-8" }), audit.certificateId + ".json");
      toast("Downloaded zero-PII Audit Summary JSON.");
    }
    track("export_downloaded", openPrintWindow ? "audit_cert" : "audit_json");
  }

  function exportBatchZip() {
    if (state.files.length === 0) {
      toast("Load one or more files first.", true);
      return;
    }
    if (!(API && API.isPro())) {
      openProModal("Batch Multi-File .ZIP Export", "Bundle all linked anonymized CSV files (with consistent cross-table tokens) plus the audit summary into one ZIP.");
      track("pro_gate_click", "batch_zip");
      return;
    }
    var entries = state.files.map(function (f) {
      var base = f.name.replace(/\.[^.]+$/, "");
      return {
        name: base + "_anonymized.csv",
        bytes: ENG.serializeCSV(f.scrubbed.headers, f.scrubbed.rows, ",")
      };
    });
    entries.push({
      name: "README-DO-NOT-SHARE-KEY.txt",
      bytes: "Generated locally by AnonymizeCSV.\r\nAll files in this archive share consistent pseudonymized tokens.\r\nKeep your mapping key JSON strictly private."
    });
    var zipBytes = ENG.buildZipArchive(entries);
    downloadBlob(new Blob([zipBytes], { type: "application/zip" }), "anonymizecsv-batch.zip");
    track("export_downloaded", "batch_zip");
    toast("Downloaded anonymizecsv-batch.zip (" + state.files.length + " files).");
  }

  function copySafeAiPrompt() {
    var f = state.files[state.activeFileIdx];
    if (!f || !f.scrubbed) {
      toast("Load a dataset first.", true);
      return;
    }
    var sampleCsv = ENG.serializeCSV(f.scrubbed.headers, f.scrubbed.rows.slice(0, 50), ",");
    var prompt = [
      "Analyze the anonymized dataset below.",
      "IMPORTANT: Preserve all pseudonymized tokens verbatim (e.g., PERSON_001, EMAIL_001@masked.invalid, ID_001) so I can restore them locally after you respond.",
      "",
      "Dataset (" + f.name + ", preset: " + state.preset.toUpperCase() + "):",
      "```csv",
      sampleCsv,
      "```",
      "",
      "Tasks:",
      "1. Summarize key patterns, anomalies, and group-level metrics.",
      "2. List specific records needing follow-up using their exact masked tokens."
    ].join("\n");

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(prompt).then(function () {
        toast("Copied safe AI prompt (with token-preservation instructions).");
      }).catch(function () {
        toast("Clipboard permission denied. Use Download CSV instead.", true);
      });
    } else {
      toast("Clipboard API unavailable in this browser.", true);
    }
  }

  function runReidentify() {
    var input = ($("reid-input") && $("reid-input").value) || "";
    var outEl = $("reid-output");
    var badge = $("reid-status");
    if (!input.trim()) {
      toast("Paste an AI response containing masked tokens first.", true);
      return;
    }
    if (!state.mappingKey || !state.mappingKey.tokenToOriginal || Object.keys(state.mappingKey.tokenToOriginal).length === 0) {
      toast("Load a dataset or upload a Mapping Key JSON file first.", true);
      return;
    }
    var res = ENG.reidentifyText(input, state.mappingKey);
    if (outEl) outEl.value = res.restoredText;
    if (badge) {
      badge.hidden = false;
      badge.className = "banner " + (res.replacedCount > 0 ? "banner-ok" : "banner-warn");
      badge.textContent = res.replacedCount > 0
        ? "Restored " + res.replacedCount + " token occurrence(s) across " + res.matchedTokenCount + " unique identifier(s) locally in your browser."
        : "No matching tokens found. Confirm the pasted text contains tokens from the active Mapping Key.";
    }
    track("reidentify_used", String(res.replacedCount));
  }

  function openProModal(featureTitle, desc) {
    var modal = $("pro-modal");
    if (!modal) return;
    if ($("pro-modal-title")) $("pro-modal-title").textContent = featureTitle || "Upgrade to AnonymizeCSV Pro";
    if ($("pro-modal-desc")) $("pro-modal-desc").textContent = desc || "Unlock unlimited rows, multi-file linked ZIP exports, printable audit certificates, and unlimited saved policies.";
    modal.hidden = false;
  }

  function closeProModal() {
    var modal = $("pro-modal");
    if (modal) modal.hidden = true;
  }

  async function saveCurrentPolicy() {
    var f = state.files[state.activeFileIdx];
    if (!f) {
      toast("Load a dataset first before saving a policy template.", true);
      return;
    }
    if (!API || !API.getUser()) {
      toast("Sign in to save reusable masking policies.", true);
      setTimeout(function () { window.location.href = "/account/?next=/"; }, 700);
      return;
    }
    var modal = $("policy-modal");
    if (modal) {
      if ($("policy-name-input")) $("policy-name-input").value = f.name.replace(/\.[^.]+$/, "") + " (" + state.preset.toUpperCase() + ")";
      modal.hidden = false;
    }
  }

  async function submitSavePolicy(e) {
    e.preventDefault();
    var f = state.files[state.activeFileIdx];
    var name = ($("policy-name-input") && $("policy-name-input").value.trim()) || "";
    var errEl = $("policy-modal-err");
    if (!name || !f) return;
    var payload = {
      name: name,
      preset: state.preset,
      rules: f.rules.map(function (r) {
        return { column: r.name, detectedType: r.detectedType, action: r.action };
      })
    };
    var res = await API.request(CFG.api.policies, { method: "POST", body: payload });
    if (!res.ok) {
      if (errEl) {
        errEl.hidden = false;
        errEl.textContent = API.formatErrorMessage(res);
      }
      return;
    }
    if (errEl) errEl.hidden = true;
    $("policy-modal").hidden = true;
    toast('Saved policy "' + name + '" (schema rules only, zero raw data).');
  }

  function applyQueryPreset() {
    var params = new URLSearchParams(window.location.search);
    var p = params.get("preset");
    if (p && ["chatgpt", "hipaa", "gdpr", "au-oaic"].indexOf(p) !== -1) {
      state.preset = p;
      syncPresetPills();
    }
    var demo = params.get("demo");
    if (demo && ENG.DEMO_DATASETS[demo]) {
      loadDemo(demo);
    }
  }

  function bindEvents() {
    // Tabs
    document.querySelectorAll(".tab-btn[data-tab]").forEach(function (btn) {
      btn.addEventListener("click", function () { switchTab(btn.getAttribute("data-tab")); });
    });

    // Presets
    document.querySelectorAll(".pill-btn[data-preset]").forEach(function (btn) {
      btn.addEventListener("click", function () { applyPreset(btn.getAttribute("data-preset")); });
    });

    // Demos
    document.querySelectorAll("[data-load-demo]").forEach(function (btn) {
      btn.addEventListener("click", function () { loadDemo(btn.getAttribute("data-load-demo")); });
    });

    // File dropzone
    var dz = $("dropzone");
    var fi = $("file-input");
    if (dz && fi) {
      dz.addEventListener("click", function () { fi.click(); });
      dz.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fi.click(); }
      });
      dz.addEventListener("dragover", function (e) { e.preventDefault(); dz.classList.add("is-dragover"); });
      dz.addEventListener("dragleave", function () { dz.classList.remove("is-dragover"); });
      dz.addEventListener("drop", function (e) {
        e.preventDefault();
        dz.classList.remove("is-dragover");
        if (e.dataTransfer && e.dataTransfer.files) readBrowserFiles(e.dataTransfer.files);
      });
      fi.addEventListener("change", function () {
        if (fi.files) readBrowserFiles(fi.files);
        fi.value = "";
      });
    }

    // Paste CSV shortcut (only when not typing in an input/textarea)
    window.addEventListener("paste", function (e) {
      var tag = (document.activeElement && document.activeElement.tagName || "").toLowerCase();
      if (tag === "input" || tag === "textarea") return;
      var text = e.clipboardData && e.clipboardData.getData("text");
      if (text && (text.indexOf(",") !== -1 || text.indexOf("\t") !== -1) && text.indexOf("\n") !== -1) {
        loadFileObjects([{ name: "pasted_data.csv", content: text }]);
      }
    });

    // Diff & Format controls
    var diffToggle = $("diff-toggle");
    if (diffToggle) {
      diffToggle.addEventListener("change", function () {
        state.showDiff = diffToggle.checked;
        renderPreview();
      });
    }
    var fmtSel = $("output-format");
    if (fmtSel) {
      fmtSel.addEventListener("change", function () {
        state.outputFormat = fmtSel.value;
      });
    }

    // Export buttons
    if ($("btn-export-file")) $("btn-export-file").addEventListener("click", exportActiveFile);
    if ($("btn-export-key")) $("btn-export-key").addEventListener("click", exportMappingKey);
    if ($("btn-copy-prompt")) $("btn-copy-prompt").addEventListener("click", copySafeAiPrompt);
    if ($("btn-export-audit-json")) $("btn-export-audit-json").addEventListener("click", function () { buildAndSaveAudit(false); });
    if ($("btn-export-audit-cert")) $("btn-export-audit-cert").addEventListener("click", function () { buildAndSaveAudit(true); });
    if ($("btn-export-zip")) $("btn-export-zip").addEventListener("click", exportBatchZip);
    if ($("btn-save-policy")) $("btn-save-policy").addEventListener("click", saveCurrentPolicy);

    // Re-identify controls
    if ($("btn-reidentify")) $("btn-reidentify").addEventListener("click", runReidentify);
    if ($("btn-copy-reid")) {
      $("btn-copy-reid").addEventListener("click", function () {
        var val = ($("reid-output") && $("reid-output").value) || "";
        if (!val) return;
        navigator.clipboard.writeText(val).then(function () { toast("Copied restored output."); });
      });
    }
    if ($("reid-key-file")) {
      $("reid-key-file").addEventListener("change", function (e) {
        var file = e.target.files && e.target.files[0];
        if (!file) return;
        file.text().then(function (txt) {
          var parsed = JSON.parse(txt);
          if (!parsed.tokenToOriginal && typeof parsed !== "object") throw new Error("bad_key");
          state.mappingKey = parsed.tokenToOriginal ? parsed : { tokenToOriginal: parsed };
          toast("Loaded Mapping Key JSON (" + Object.keys(state.mappingKey.tokenToOriginal).length + " tokens).");
        }).catch(function () {
          toast("Invalid Mapping Key JSON file.", true);
        });
      });
    }

    // Modals
    document.querySelectorAll("[data-close-pro-modal]").forEach(function (el) {
      el.addEventListener("click", closeProModal);
    });
    document.querySelectorAll("[data-close-policy-modal]").forEach(function (el) {
      el.addEventListener("click", function () { $("policy-modal").hidden = true; });
    });
    if ($("policy-form")) $("policy-form").addEventListener("submit", submitSavePolicy);

    // Region selector syncs preset hint automatically
    if (I18N) {
      I18N.onLocaleChange(function (_code, cfg) {
        if (cfg && cfg.preset) {
          state.preset = cfg.preset;
          syncPresetPills();
          if (state.files.length > 0) {
            state.files.forEach(function (f) {
              f.rules = ENG.applyPresetToRules(f.rules, cfg.preset);
            });
            recomputeAll();
          }
          toast("Region set to " + cfg.label + " (preset: " + cfg.preset.toUpperCase() + ").");
        }
      });
    }
  }

  async function init() {
    bindEvents();
    applyQueryPreset();
    if (API) {
      await API.refreshSession();
      if (state.files.length > 0) recomputeAll();
    }
    // Check if returning with a saved pro badge
    if ($("stat-uploaded")) $("stat-uploaded").textContent = "0 B";
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
