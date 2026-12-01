/* Intune Packager – interfaz */
(() => {
  "use strict";
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const state = { job: null, analysis: null, config: null, files: [], checks: null, summary: null,
                  build: null, step: 1, maxStep: 1, preview: {}, previewTab: null, filter: null, system: {} };

  /* ------------------------------------------------------------ utilidades */
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const human = (n) => { if (n == null) return "—"; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; } return (i ? n.toFixed(1) : n) + " " + u[i]; };
  const debounce = (fn, ms) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };

  function toast(msg, kind = "", ms = 4200) {
    const el = document.createElement("div");
    el.className = "toast " + kind;
    el.textContent = msg;
    $("#toasts").appendChild(el);
    setTimeout(() => { el.style.transition = "opacity .3s"; el.style.opacity = 0; setTimeout(() => el.remove(), 300); }, ms);
  }

  const LOST_CONNECTION = "Se perdió la conexión con la aplicación local: ha dejado de responder o se cerró. " +
    "Ciérrala del todo, vuelve a abrirla y repite la operación.";

  // Señal de vida: si la interfaz está en un navegador, la app se cierra sola cuando se cierra la pestaña
  const beat = () => fetch("/api/heartbeat", { method: "POST", keepalive: true }).catch(() => {});
  beat();
  setInterval(beat, 5000);

  async function api(path, opts = {}) {
    const init = { method: opts.method || (opts.body ? "POST" : "GET"), headers: {} };
    if (opts.body instanceof FormData) init.body = opts.body;
    else if (opts.body !== undefined) { init.body = JSON.stringify(opts.body); init.headers["Content-Type"] = "application/json"; }
    let r;
    try { r = await fetch(path, init); }
    catch { throw new Error(LOST_CONNECTION); }
    let data = null;
    try { data = await r.json(); } catch { /* sin cuerpo */ }
    if (!r.ok) {
      const err = new Error(formatDetail(data?.detail) || `Error ${r.status}`);
      err.status = r.status; err.data = data;
      throw err;
    }
    return data;
  }
  function formatDetail(d) {
    if (!d) return "";
    if (typeof d === "string") return d;
    if (Array.isArray(d)) return d.map((e) => `${(e.loc || []).slice(1).join(".")}: ${e.msg}`).join(" · ");
    return JSON.stringify(d);
  }

  /* ------------------------------------------------------------ tema */
  const savedTheme = (() => { try { return localStorage.getItem("ip-theme"); } catch { return null; } })();
  if (savedTheme) document.documentElement.dataset.theme = savedTheme;
  $("#btnTheme").onclick = () => {
    const t = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    document.documentElement.dataset.theme = t;
    try { localStorage.setItem("ip-theme", t); } catch { /* ignore */ }
    api("/api/settings", { method: "PUT", body: { theme: t } }).catch(() => {});
  };
  // La ventana de escritorio no conserva localStorage: el tema se guarda también en el servidor
  api("/api/settings").then((st) => { if (st.theme) document.documentElement.dataset.theme = st.theme; }).catch(() => {});

  /* ------------------------------------------------------------ sistema */
  api("/api/system").then((s) => {
    state.system = s;
    $("#sysBadges").innerHTML =
      `<span class="sys-badge ${s.powershell ? "on" : ""}" title="Necesario para validar la sintaxis de los scripts">PowerShell</span>` +
      `<span class="sys-badge ${s.sandbox ? "on" : ""}" title="Prueba real de instalación">Windows Sandbox</span>` +
      `<span class="sys-badge on" title="Espacio libre">${human(s.free_disk)} libres</span>`;
  }).catch(() => {});

  /* ------------------------------------------------------------ pasos */
  function goto(n, { force = false } = {}) {
    if (!force && n > state.maxStep + 1) return;
    state.step = n;
    state.maxStep = Math.max(state.maxStep, n);
    $$(".panel").forEach((p) => p.classList.toggle("hidden", +p.dataset.panel !== n));
    $$("#stepper .step").forEach((b) => {
      const s = +b.dataset.step;
      b.classList.toggle("active", s === n);
      b.classList.toggle("done", s < n && s <= state.maxStep);
      b.disabled = s > state.maxStep || (!state.job && s > 1);
    });
    $$("#stepper .bar").forEach((bar, i) => bar.classList.toggle("done", i + 1 < n));
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
  async function navigate(n) {
    if (n === 1) { if (state.job && !confirm("¿Empezar un paquete nuevo? El actual seguirá en el historial.")) return; reset(); return; }
    if (n >= 3 && state.step === 3 && !validateForm()) return;
    if (n === 4) { goto(4, { force: true }); await runChecks(); return; }
    if (n === 5) { await runBuild(); return; }
    goto(n, { force: true });
    if (n === 3) refreshPreview();
  }
  $$("[data-goto]").forEach((b) => (b.onclick = () => navigate(+b.dataset.goto)));
  $$("#stepper .step").forEach((b) => (b.onclick = () => navigate(+b.dataset.step)));

  function reset() {
    Object.assign(state, { job: null, analysis: null, config: null, files: [], checks: null, summary: null, build: null, maxStep: 1, preview: {} });
    $("#uploadProgress").classList.add("hidden");
    goto(1, { force: true });
  }
  $("#btnNew").onclick = reset;

  /* ------------------------------------------------------------ 1. subida */
  const dz = $("#dropzone");
  ["dragenter", "dragover"].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add("drag"); }));
  ["dragleave", "drop"].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove("drag"); }));
  dz.addEventListener("drop", async (e) => {
    const items = [...(e.dataTransfer.items || [])];
    const entries = items.map((i) => i.webkitGetAsEntry && i.webkitGetAsEntry()).filter(Boolean);
    if (entries.length && entries.some((en) => en.isDirectory)) {
      const out = [];
      for (const en of entries) await walkEntry(en, "", out);
      // Si se suelta una única carpeta, su nombre no forma parte de la ruta
      const strip = entries.length === 1 && entries[0].isDirectory;
      upload(out.map((o) => o.file), out.map((o) => (strip ? o.path.split("/").slice(1).join("/") : o.path)));
    } else {
      upload([...e.dataTransfer.files]);
    }
  });
  dz.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") $("#fileInput").click(); });
  function walkEntry(entry, prefix, out) {
    return new Promise((resolve) => {
      if (entry.isFile) entry.file((f) => { out.push({ file: f, path: prefix + f.name }); resolve(); }, resolve);
      else if (entry.isDirectory) {
        const reader = entry.createReader(); const all = [];
        const read = () => reader.readEntries(async (batch) => {
          if (!batch.length) { for (const en of all) await walkEntry(en, prefix + entry.name + "/", out); resolve(); }
          else { all.push(...batch); read(); }
        }, resolve);
        read();
      } else resolve();
    });
  }
  $("#fileInput").onchange = (e) => { upload([...e.target.files]); e.target.value = ""; };
  $("#folderInput").onchange = (e) => {
    const files = [...e.target.files];
    upload(files, files.map((f) => (f.webkitRelativePath || f.name).split("/").slice(1).join("/") || f.name));
    e.target.value = "";
  };

  function xhrUpload(url, form, onProgress) {
    return new Promise((resolve, reject) => {
      const x = new XMLHttpRequest();
      x.open("POST", url);
      x.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded / e.total);
      x.upload.onload = () => onProgress(1);
      x.onload = () => {
        let d = null; try { d = JSON.parse(x.responseText); } catch { /* */ }
        if (x.status >= 200 && x.status < 300) resolve(d); else reject(new Error(formatDetail(d?.detail) || `Error ${x.status}`));
      };
      x.onerror = () => reject(Object.assign(new Error("Error de red durante la subida"), { network: true }));
      x.send(form);
    });
  }

  async function upload(files, paths) {
    if (!files.length) return;
    const fd = new FormData();
    files.forEach((f, i) => { fd.append("files", f, f.name); fd.append("paths", paths ? paths[i] : f.name); });
    const total = files.reduce((a, f) => a + f.size, 0);
    $("#uploadProgress").classList.remove("hidden");
    const fill = $("#uploadFill");
    fill.classList.remove("indeterminate");
    $("#uploadLabel").textContent = `Subiendo ${files.length} fichero(s) · ${human(total)}`;
    const t0 = performance.now();
    try {
      const data = await xhrUpload("/api/jobs", fd, (p) => {
        fill.style.width = Math.round(p * 100) + "%";
        $("#uploadPct").textContent = Math.round(p * 100) + "%";
        if (p >= 1) { $("#uploadLabel").textContent = "Analizando instalador…"; fill.classList.add("indeterminate"); $("#uploadPct").textContent = ""; }
      });
      state.job = data.id;
      state.elapsed = (performance.now() - t0) / 1000;
      applyAnalysis(data);
      if (data.expanded_zip) toast("ZIP descomprimido: su contenido es la carpeta del paquete", "ok");
      state.maxStep = 2;
      goto(2, { force: true });
    } catch (err) {
      let msg = err.message;
      if (err.network) {
        let alive = true;
        try { await fetch("/api/system", { cache: "no-store" }); } catch { alive = false; }
        msg = alive
          ? "La subida se interrumpió aunque la aplicación sigue activa: algo entre el navegador y la aplicación " +
            "(antivirus, proxy o VPN) ha cortado la conexión local. Detalles en %LOCALAPPDATA%\\IntunePackager\\intune-packager.log"
          : LOST_CONNECTION;
      }
      toast(msg, "error", 15000);
      $("#uploadProgress").classList.add("hidden");
    }
  }

  /* ------------------------------------------------------------ 2. análisis */
  const TYPE_SHORT = { exe: "EXE", msi: "MSI", msp: "MSP", msix: "MSIX", ps1: "PS1", cmd: "CMD", vbs: "VBS", reg: "REG", zip: "ZIP", unknown: "?" };

  function applyAnalysis(data) {
    state.analysis = data.analysis;
    state.config = data.config;
    state.files = data.files || state.files;
    state.checks = data.checks || null; state.summary = data.summary || null; state.build = null;
    renderAnalysis();
    fillForm(state.config);
    renderVerdict($("#verdict2"), state.summary, true);
  }

  function renderAnalysis() {
    const a = state.analysis;
    $("#aType").textContent = a.type_label;
    $("#aName").textContent = a.product_name || a.file_name;
    $("#aPublisher").textContent = a.manufacturer || "Editor desconocido";
    $("#aVersion").textContent = a.product_version ? "v" + a.product_version : "sin versión";
    $("#aVersion").classList.toggle("hidden", false);
    renderIcon();

    const pills = [];
    pills.push(`<span class="pill neutral">${esc(a.architecture || "neutral")}</span>`);
    if (a.type === "exe") {
      const sig = a.signature || {};
      pills.push(sig.signed ? `<span class="pill ok">✓ Firmado · ${esc(sig.signer || "")}</span>` : `<span class="pill warn">⚠ Sin firma digital</span>`);
      pills.push(a.framework ? `<span class="pill ok">${esc(a.framework.name)}</span>` : `<span class="pill warn">Framework no identificado</span>`);
      if (a.execution_level) pills.push(`<span class="pill neutral">${esc(a.execution_level)}</span>`);
    }
    if (a.type === "msi") {
      pills.push(`<span class="pill ok">Contexto ${esc(a.execution_context)}</span>`);
      if (a.includes_services) pills.push(`<span class="pill neutral">Instala servicios</span>`);
      if (a.requires_reboot) pills.push(`<span class="pill warn">Requiere reinicio</span>`);
      if (a.has_custom_actions) pills.push(`<span class="pill neutral">Custom actions</span>`);
    }
    if (!a.parse_ok) pills.push(`<span class="pill bad">No se pudo analizar</span>`);
    $("#aPills").innerHTML = pills.join("");

    const rows = [["Fichero", a.file_name], ["Tamaño", human(a.size)], ["SHA-256", a.sha256]];
    if (a.type === "msi") rows.push(["ProductCode", a.product_code], ["UpgradeCode", a.upgrade_code], ["PackageCode", a.package_code], ["ALLUSERS", a.allusers || "(vacío)"]);
    if (a.type === "exe") {
      rows.push(["Descripción", a.description], ["Nombre original", a.original_filename], ["Versión de fichero", a.file_version]);
      if (a.framework) rows.push(["Silencioso", a.framework.silent_install]);
      if (a.signature?.signed) rows.push(["Emisor", a.signature.issuer], ["Caduca", (a.signature.valid_to || "").slice(0, 10)]);
    }
    if (a.type === "msix") rows.push(["Identidad", a.identity_name], ["Publisher", a.publisher_dn]);
    if (a.parse_error) rows.push(["Error", a.parse_error]);
    if (a.extracted_from) rows.push(["Extraído de", `${a.extracted_from.bundle} (${a.extracted_from.bundle_name || "bundle WiX Burn"})`]);
    $("#aDetails").innerHTML = rows.filter((r) => r[1]).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("");
    renderFiles();
    renderBurn();
  }

  /* ------------------------------------------------------------ bundles WiX Burn */
  const PKG_TYPES = { msi: "MSI", exe: "EXE", msp: "MSP", msu: "MSU", bundle: "Bundle" };
  function renderBurn() {
    const a = state.analysis, el = $("#burnCard");
    const ext = a.extracted_from;
    if (ext) {
      const skipped = (ext.skipped || []).map((p) => `<li><b>${esc(p.id)}</b> <span>(${esc(PKG_TYPES[p.type] || p.type)}${p.permanent ? ", requisito previo" : ""})</span></li>`).join("");
      el.innerHTML = `<div class="card burn-card">
        <h3>Instalador interno extraído</h3>
        <p>Se ha sustituido <b>${esc(ext.bundle)}</b> por su paquete <b>${esc(ext.package)}</b>, que se instalará directamente en modo silencioso, sin el asistente del fabricante.
        ${ext.properties?.length ? `Propiedades aplicadas: ${ext.properties.map((p) => `<code>${esc(p.name)}=${esc(p.value)}</code>`).join(" ")}.` : ""}
        ${ext.excluded_properties?.length ? `Omitidas (solo tienen sentido dentro del bundle): <code>${ext.excluded_properties.map(esc).join(", ")}</code>.` : ""}</p>
        ${skipped ? `<div class="hint warn">No se incluyen estos paquetes del bundle. Si son requisitos previos (p. ej. .NET o WebView2), comprueba que los equipos ya los tienen (Windows 11 los trae) o añádelos como dependencias en Intune:<ul>${skipped}</ul></div>` : ""}
      </div>`;
      return;
    }
    const b = a.burn;
    if (!b || !b.packages || !b.packages.length) { el.innerHTML = ""; return; }
    state.burnPick = state.burnPick && b.packages.some((p) => p.id === state.burnPick) ? state.burnPick : b.main_package;
    const rows = b.packages.map((p) => {
      const usable = p.embedded && (p.type === "msi" || p.type === "exe");
      const tags = [PKG_TYPES[p.type] || p.type, p.version && "v" + p.version, human(p.size),
                    p.permanent && "requisito previo", !p.embedded && "no va dentro del .exe", p.id === b.main_package && "principal"].filter(Boolean);
      return `<label class="burn-row ${usable ? "pick" : "off"} ${p.id === state.burnPick ? "selected" : ""}" data-pkg="${esc(p.id)}">
        <input type="radio" name="burnPick" ${usable ? "" : "disabled"} ${p.id === state.burnPick ? "checked" : ""}>
        <span class="bname" title="${esc(p.setup_file)}">${esc(p.id)}</span>
        ${tags.map((t) => `<span class="btag">${esc(t)}</span>`).join("")}</label>`;
    }).join("");
    el.innerHTML = `<div class="card burn-card ${b.managed_ba ? "warn" : ""}">
      <div class="card-head"><h3>Instalador WiX Burn · ${esc(b.name || "bundle")} ${esc(b.version || "")}</h3></div>
      <p>${b.managed_ba
        ? "Este instalador usa un <b>asistente propio (.NET)</b> que puede ignorar el modo silencioso y quedarse esperando en Intune. Es más fiable desplegar directamente su instalador interno."
        : "Este instalador es un contenedor con varios paquetes. Puedes desplegarlo tal cual o usar directamente uno de sus paquetes."}</p>
      <div class="burn-list">${rows}</div>
      <div class="burn-actions">
        <button class="btn ${b.managed_ba ? "primary" : ""}" id="btnExtractBurn">
          <svg class="i" viewBox="0 0 24 24"><path d="M21 16V8l-9-5-9 5v8l9 5z"/><path d="M12 12v6M9 15l3 3 3-3"/></svg>
          Extraer y usar el instalador interno</button>
        <span class="muted small">El .exe original se sustituye por el paquete elegido dentro del paquete de Intune.</span>
      </div></div>`;
    $$("#burnCard .burn-row.pick").forEach((row) => (row.onclick = () => { state.burnPick = row.dataset.pkg; renderBurn(); }));
    $("#btnExtractBurn").onclick = extractBurn;
  }
  async function extractBurn() {
    const btn = $("#btnExtractBurn");
    btn.disabled = true; btn.lastChild.textContent = " Extrayendo…";
    try {
      const d = await api(`/api/jobs/${state.job}/extract-burn`, { body: { package_id: state.burnPick } });
      state.elapsed = null;
      applyAnalysis(d);
      toast("Instalador interno extraído: revisa el nuevo veredicto", "ok");
    } catch (err) {
      toast(err.message, "error");
      btn.disabled = false; btn.lastChild.textContent = " Extraer y usar el instalador interno";
    }
  }

  function renderIcon() {
    const el = $("#appIcon");
    if (state.hasIcon) el.innerHTML = `<img alt="" src="/api/jobs/${state.job}/icon?t=${Date.now()}">`;
    else el.textContent = TYPE_SHORT[state.analysis?.type] || "APP";
  }

  function renderFiles() {
    const setup = state.config?.setup_file;
    $("#fileList").innerHTML = state.files.map((f) => `
      <div class="file-row ${f.path === setup ? "selected" : ""}" data-path="${esc(f.path)}">
        <input type="radio" name="setupPick" ${f.path === setup ? "checked" : ""} aria-label="Usar como instalador">
        <span class="ftype">${esc(TYPE_SHORT[f.type] || f.type)}</span>
        <span class="fname" title="${esc(f.path)}">${esc(f.path)}</span>
        <span class="fsize">${human(f.size)}</span>
        ${f.path === setup ? "" : `<button class="btn ghost icon-only small rm" title="Quitar"><svg class="i" viewBox="0 0 24 24"><path d="M6 6l12 12M18 6L6 18"/></svg></button>`}
      </div>`).join("");
    $$("#fileList .file-row").forEach((row) => {
      row.onclick = async (e) => {
        const path = row.dataset.path;
        if (e.target.closest(".rm")) {
          const d = await api(`/api/jobs/${state.job}/files?path=${encodeURIComponent(path)}`, { method: "DELETE" });
          state.files = d.files; renderFiles(); refreshPreview(); return;
        }
        if (path === state.config.setup_file) return;
        try {
          applyAnalysis(await api(`/api/jobs/${state.job}/analyze`, { body: { setup_file: path } }));
          toast(`Instalador cambiado a ${path}`, "ok");
        } catch (err) { toast(err.message, "error"); }
      };
    });
  }

  $("#addFilesInput").onchange = async (e) => {
    const files = [...e.target.files]; e.target.value = "";
    if (!files.length) return;
    const fd = new FormData();
    files.forEach((f) => { fd.append("files", f, f.name); fd.append("paths", f.name); });
    try {
      const d = await api(`/api/jobs/${state.job}/files`, { body: fd });
      state.files = d.files; renderFiles(); toast(`${files.length} fichero(s) añadidos`, "ok");
    } catch (err) { toast(err.message, "error"); }
  };

  /* ------------------------------------------------------------ 3. configuración */
  const form = $("#cfgForm");
  const NUMERIC = new Set(["max_runtime", "install_timeout", "min_disk_mb", "min_memory_mb"]);

  function fillForm(cfg) {
    for (const el of form.elements) {
      if (!el.name) continue;
      const [obj, key] = el.name.startsWith("det.") ? [cfg.detection, el.name.slice(4)] : [cfg, el.name];
      const v = obj[key];
      if (el.type === "checkbox") el.checked = !!v;
      else el.value = v ?? "";
    }
    setDetType(cfg.detection.type);
    renderCodes();
    renderFwHint();
  }

  function readForm() {
    const cfg = structuredClone(state.config);
    for (const el of form.elements) {
      if (!el.name) continue;
      const body = el.closest("[data-det-body]");
      if (body && body.classList.contains("hidden")) continue;
      const [obj, key] = el.name.startsWith("det.") ? [cfg.detection, el.name.slice(4)] : [cfg, el.name];
      if (el.type === "checkbox") obj[key] = el.checked;
      else if (NUMERIC.has(key)) obj[key] = el.value === "" ? null : Number(el.value);
      else obj[key] = el.value;
    }
    cfg.return_codes = $$("#codesBody tr").map((tr) => ({ code: Number($("input", tr).value), type: $("select", tr).value }))
      .filter((r) => Number.isFinite(r.code));
    state.config = cfg;
    return cfg;
  }

  function validateForm() {
    let ok = true;
    for (const name of ["display_name", "publisher", "install_command", "uninstall_command"]) {
      const el = form.elements[name];
      const bad = !el.value.trim();
      el.classList.toggle("invalid", bad);
      if (bad) ok = false;
    }
    if (!ok) toast("Completa los campos obligatorios (*)", "error");
    return ok;
  }

  $$("#cfgTabs .tab").forEach((t) => (t.onclick = () => {
    $$("#cfgTabs .tab").forEach((x) => x.classList.toggle("active", x === t));
    $$("#cfgForm .tab-body").forEach((b) => b.classList.toggle("hidden", b.dataset.body !== t.dataset.tab));
  }));

  function setDetType(type) {
    state.config.detection.type = type;
    $$("#detSeg button").forEach((b) => b.classList.toggle("active", b.dataset.det === type));
    $$("[data-det-body]").forEach((b) => b.classList.toggle("hidden", b.dataset.detBody !== type));
  }
  $$("#detSeg button").forEach((b) => (b.onclick = () => { readForm(); setDetType(b.dataset.det); onFormChange(); }));

  const CODE_TYPES = { success: "Correcto", softReboot: "Reinicio suave", hardReboot: "Reinicio forzado", retry: "Reintentar", failed: "Error" };
  function renderCodes() {
    $("#codesBody").innerHTML = state.config.return_codes.map((r) => `
      <tr><td><input type="number" value="${r.code}" class="mono"></td>
      <td><select>${Object.entries(CODE_TYPES).map(([k, v]) => `<option value="${k}" ${k === r.type ? "selected" : ""}>${v}</option>`).join("")}</select></td>
      <td><button type="button" class="btn ghost icon-only small" title="Quitar"><svg class="i" viewBox="0 0 24 24"><path d="M6 6l12 12M18 6L6 18"/></svg></button></td></tr>`).join("");
    $$("#codesBody button").forEach((b, i) => (b.onclick = () => { readForm(); state.config.return_codes.splice(i, 1); renderCodes(); onFormChange(); }));
  }
  $("#btnAddCode").onclick = () => { readForm(); state.config.return_codes.push({ code: 0, type: "failed" }); renderCodes(); };

  function renderFwHint() {
    const a = state.analysis; const el = $("#fwHint");
    if (!a) return;
    if (a.type === "exe" && a.framework) el.innerHTML = `<div class="hint">Detectado <b>${esc(a.framework.name)}</b>: instalación <code>${esc(a.framework.silent_install)}</code> · desinstalación <code>${esc(a.framework.silent_uninstall || "—")}</code></div>`;
    else if (a.type === "exe") el.innerHTML = `<div class="hint warn">No se ha identificado el framework del instalador. Prueba <code>/S</code>, <code>/silent</code>, <code>/quiet</code> o <code>/?</code> y verifícalo con la prueba en Sandbox.</div>`;
    else if (a.type === "msix") el.innerHTML = `<div class="hint">El MSIX se aprovisiona para todos los usuarios con <code>Add-AppxProvisionedPackage</code>.</div>`;
    else el.innerHTML = "";
  }

  async function regenCommands() {
    const cfg = readForm();
    try {
      const d = await api(`/api/jobs/${state.job}/commands`, { body: cfg });
      form.elements.install_command.value = d.install_command;
      form.elements.uninstall_command.value = d.uninstall_command;
      readForm(); refreshPreview();
    } catch (err) { toast(err.message, "error"); }
  }
  $("#btnRegen").onclick = regenCommands;
  form.elements.use_wrapper.addEventListener("change", regenCommands);
  form.elements.install_args.addEventListener("change", () => { if (!form.elements.use_wrapper.checked) regenCommands(); });

  const onFormChange = debounce(() => { readForm(); refreshPreview(); }, 450);
  form.addEventListener("input", (e) => { e.target.classList.remove("invalid"); onFormChange(); });
  form.addEventListener("change", onFormChange);

  $("#iconInput").onchange = async (e) => {
    const f = e.target.files[0]; e.target.value = "";
    if (!f) return;
    const fd = new FormData(); fd.append("file", f);
    try { await api(`/api/jobs/${state.job}/icon`, { body: fd }); state.hasIcon = true; renderIcon(); toast("Logotipo guardado", "ok"); refreshPreview(); }
    catch (err) { toast(err.message, "error"); }
  };

  /* ------------------------------------------------------------ vista previa */
  const escHtml = (s) => String(s ?? "").replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
  function highlight(code, name) {
    const s = escHtml(code);
    if (name.endsWith(".json")) {
      return s.replace(/("(?:[^"\\]|\\.)*")(\s*:)?|\b(true|false|null)\b|(-?\b\d+(?:\.\d+)?\b)/g,
        (m, str, colon, kw, num) => str ? (colon ? `<span class="v">${str}</span>${colon}` : `<span class="s">${str}</span>`)
          : kw ? `<span class="k">${kw}</span>` : `<span class="n">${num}</span>`);
    }
    return s.replace(/(&lt;#[\s\S]*?#&gt;)|(#.*$)|('(?:[^']|'')*')|("(?:[^"`]|`.)*")|(\$[\w:]+)|\b(if|else|elseif|foreach|function|param|try|catch|finally|return|exit|switch|default|throw|continue)\b/gim,
      (m, bc, c, sq, dq, v) => bc || c ? `<span class="c">${m}</span>` : sq || dq ? `<span class="s">${m}</span>` : v ? `<span class="v">${m}</span>` : `<span class="k">${m}</span>`);
  }
  function renderPreview() {
    const names = Object.keys(state.preview);
    if (!names.includes(state.previewTab)) state.previewTab = names[0];
    $("#previewTabs").innerHTML = names.map((n) => `<button class="tab ${n === state.previewTab ? "active" : ""}" data-n="${esc(n)}">${esc(n)}</button>`).join("");
    $$("#previewTabs .tab").forEach((t) => (t.onclick = () => { state.previewTab = t.dataset.n; renderPreview(); }));
    $("#previewCode").innerHTML = state.previewTab ? highlight(state.preview[state.previewTab], state.previewTab) : "";
  }
  async function refreshPreview() {
    if (!state.job || !state.config) return;
    try { state.preview = await api(`/api/jobs/${state.job}/preview`, { body: state.config }); renderPreview(); }
    catch (err) { $("#previewCode").textContent = "// " + err.message; }
  }
  $("#btnCopyPreview").onclick = () => {
    navigator.clipboard?.writeText(state.preview[state.previewTab] || "").then(() => toast("Copiado al portapapeles", "ok"));
  };

  /* ------------------------------------------------------------ 4. pruebas */
  async function runChecks() {
    readForm();
    $("#checkList").innerHTML = `<div class="empty"><div class="spinner-cube"><div></div><div></div><div></div><div></div></div><p>Ejecutando pruebas…</p></div>`;
    try {
      const d = await api(`/api/jobs/${state.job}/checks`, { body: state.config });
      state.checks = d.checks; state.summary = d.summary; state.filter = null;
      renderChecks();
    } catch (err) { toast(err.message, "error"); $("#checkList").innerHTML = `<div class="empty">${esc(err.message)}</div>`; }
  }
  const VERDICTS = {
    apto: ["ok", "✓", "Se puede subir a Intune", "Todas las comprobaciones son correctas."],
    apto_con_avisos: ["warn", "!", "Se puede subir a Intune", "Hay avisos que conviene revisar, pero no impiden la subida."],
    no_apto: ["bad", "✕", "Todavía no se puede subir a Intune", "Corrige estos puntos en «Configurar» y vuelve a probar:"],
  };
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
  const OPS = { equal: "igual a", notEqual: "distinta de", greaterThanOrEqual: "mayor o igual que", greaterThan: "mayor que",
                lessThan: "menor que", lessThanOrEqual: "menor o igual que" };
  function renderVerdict(el, s, initial = false) {
    if (!s || !s.verdict) { el.innerHTML = ""; return; }
    const [cls, icon, title, sub] = VERDICTS[s.verdict];
    const list = (s.verdict === "no_apto" ? s.blockers : s.warnings || []).slice(0, 6);
    const extraWarn = s.verdict === "no_apto" ? (s.warnings || []).slice(0, 4) : [];
    const extra = initial && s.verdict === "no_apto" ? " (con la configuración sugerida)" : "";
    el.className = "verdict " + cls;
    el.innerHTML = `<div class="v-icon">${icon}</div>
      <div class="v-main"><div class="v-title" data-verdict="${s.verdict}">${title}${extra}</div>
        <div class="v-sub">${sub} ${plural(s.pass, "comprobación correcta", "comprobaciones correctas")} · ${plural(s.warn, "aviso", "avisos")} · ${plural(s.fail, "error", "errores")}.</div>
        ${list.length ? `<ul>${list.map((b) => `<li><b>${esc(b.name)}</b> <span>— ${esc(b.detail)}</span></li>`).join("")}</ul>` : ""}
        ${extraWarn.length ? `<div class="v-sub" style="margin-top:8px">Además, revisa estos avisos:</div><ul>${extraWarn.map((b) => `<li><b>${esc(b.name)}</b> <span>— ${esc(b.detail)}</span></li>`).join("")}</ul>` : ""}
      </div>
      ${initial && state.elapsed ? `<div class="v-time" title="Subida + análisis + comprobaciones">⏱ ${state.elapsed < 0.1 ? "< 0,1" : state.elapsed.toFixed(1).replace(".", ",")} s</div>` : ""}`;
  }

  function renderChecks() {
    const s = state.summary;
    renderVerdict($("#verdict4"), s);
    $("#cPass").textContent = s.pass; $("#cWarn").textContent = s.warn; $("#cFail").textContent = s.fail; $("#cInfo").textContent = s.info;
    const ring = $("#ringFg");
    ring.style.stroke = s.fail ? "var(--fail)" : s.warn ? "var(--warn)" : "var(--pass)";
    requestAnimationFrame(() => (ring.style.strokeDashoffset = 326.7 * (1 - s.score / 100)));
    animateNumber($("#scoreVal"), s.score);
    $("#scoreLabel").textContent = s.fail ? `${s.fail} error(es) bloquean el paquete` : s.warn ? "Listo, revisa los avisos" : "¡Todo perfecto!";
    $("#scoreLabel").style.color = s.fail ? "var(--fail)" : s.warn ? "var(--warn)" : "var(--pass)";
    $("#btnToBuild").disabled = s.blocking;
    $$(".count").forEach((c) => c.classList.toggle("active", c.dataset.filter === state.filter));

    const order = { fail: 0, warn: 1, pass: 2, info: 3 };
    const items = state.checks.filter((c) => !state.filter || c.status === state.filter);
    const groups = {};
    items.forEach((c) => (groups[c.category] ||= []).push(c));
    const sym = { pass: "✓", warn: "!", fail: "✕", info: "i" };
    let delay = 0;
    $("#checkList").innerHTML = Object.entries(groups)
      .sort((a, b) => Math.min(...a[1].map((c) => order[c.status])) - Math.min(...b[1].map((c) => order[c.status])))
      .map(([cat, list]) => `<div class="check-group"><div class="check-group-title">${esc(cat)}</div>${
        list.sort((a, b) => order[a.status] - order[b.status]).map((c) => `
          <div class="check-item ${c.status}" style="animation-delay:${(delay += 18)}ms">
            <span class="st ${c.status}">${sym[c.status]}</span>
            <div class="grow"><div class="cname">${esc(c.name)}</div>${c.detail ? `<div class="cdetail">${esc(c.detail)}</div>` : ""}</div>
          </div>`).join("")}</div>`).join("") || `<div class="empty">Sin resultados con este filtro</div>`;
  }
  function animateNumber(el, to) {
    const from = +el.textContent || 0; const t0 = performance.now();
    const tick = (t) => { const p = Math.min(1, (t - t0) / 900); el.textContent = Math.round(from + (to - from) * (1 - Math.pow(1 - p, 3))); if (p < 1) requestAnimationFrame(tick); };
    requestAnimationFrame(tick);
  }
  $$(".count").forEach((c) => (c.onclick = () => { state.filter = state.filter === c.dataset.filter ? null : c.dataset.filter; renderChecks(); }));
  $("#btnShowAll").onclick = () => { state.filter = null; renderChecks(); };
  $("#btnRecheck").onclick = runChecks;

  /* ------------------------------------------------------------ 5. empaquetado */
  async function runBuild() {
    readForm();
    goto(5, { force: true });
    $("#buildRunning").classList.remove("hidden"); $("#buildDone").classList.add("hidden");
    const phases = ["Copiando contenido", "Generando scripts", "Comprimiendo", "Cifrando con AES-256", "Verificando el paquete"];
    let i = 0; $("#buildPhase").textContent = phases[0];
    const timer = setInterval(() => { i = Math.min(i + 1, phases.length - 1); $("#buildPhase").textContent = phases[i]; }, 700);
    try {
      const d = await api(`/api/jobs/${state.job}/build`, { body: state.config });
      state.build = d; state.checks = d.checks; state.summary = d.summary;
      renderBuild();
    } catch (err) {
      if (err.status === 422 && err.data?.checks) {
        state.checks = err.data.checks; state.summary = err.data.summary;
        goto(4, { force: true }); renderChecks();
      } else goto(4, { force: true });
      toast(err.message, "error");
    } finally { clearInterval(timer); }
  }

  function renderBuild() {
    const b = state.build; const v = b.verification;
    $("#buildRunning").classList.add("hidden"); $("#buildDone").classList.remove("hidden");
    $(".success-card").classList.toggle("failed", !v.ok);
    $("#doneTitle").textContent = v.ok ? `${state.config.display_name} está listo para Intune` : "El paquete no ha superado la verificación";
    $("#doneSub").textContent = `${b.intunewin} · ${human(b.intunewin_size)} · generado en ${b.build_seconds}s · puntuación ${b.summary.score}/100`;
    const base = `/api/jobs/${state.job}/download/`;
    $("#dlBundle").href = base + "bundle"; $("#dlBundle").dataset.dl = "bundle";
    $("#dlIntunewin").href = base + encodeURIComponent(b.intunewin); $("#dlIntunewin").dataset.dl = b.intunewin;
    $("#verifyList").innerHTML = v.steps.map((s) => `<li><span class="st ${s.ok ? "pass" : "fail"}">${s.ok ? "✓" : "✕"}</span>${esc(s.name)}<span class="vd" title="${esc(s.detail)}">${esc(s.detail)}</span></li>`).join("");
    const ico = (n) => n.endsWith(".ps1") ? "⚡" : n.endsWith(".json") ? "{}" : n.endsWith(".md") ? "📄" : n.endsWith(".intunewin") ? "📦" : n.endsWith(".cmd") ? "▶" : n.endsWith(".wsb") ? "🧪" : "•";
    $("#outFiles").innerHTML = b.outputs.map((n) => `<a class="out-file" href="${base}${encodeURIComponent(n)}" data-dl="${esc(n)}" download>${ico(n)} <span>${esc(n)}</span></a>`).join("");
    const tenant = state.config.tenant_id || "contoso.onmicrosoft.com";
    $("#uploadCmd").textContent = `.\\Upload-ToIntune.ps1 -TenantId ${tenant}`;
    renderTest(null);
    refreshTest();
    renderPortal(b.intunewin);
    toast(v.ok ? "Paquete generado y verificado" : "Verificación fallida", v.ok ? "ok" : "error");
  }
  /* ------------------------------------------------------------ prueba real de instalación */
  function renderTest(st) {
    const r = st && st.result;
    const card = $("#testCard");
    card.classList.toggle("pass", r?.status === "passed");
    card.classList.toggle("fail", r?.status === "failed");
    let body = "";
    if (r) {
      const steps = r.steps.map((x) => `<li><span class="st ${x.ok ? "pass" : "fail"}">${x.ok ? "✓" : "✕"}</span>${esc(x.name)}
        <span class="vd">${esc(x.detail)}${x.seconds ? ` · ${Number(x.seconds).toFixed(0)} s` : ""}</span></li>`).join("");
      const cur = r.status === "running" && r.current ? `<li><span class="st run">…</span>${esc(r.current)}<span class="vd">en curso</span></li>` : "";
      const verdict = r.status === "passed"
        ? `<div class="test-result pass"><b>✓ Prueba superada</b>${esc(r.verdict)}</div>`
        : r.status === "failed"
          ? `<div class="test-result fail"><b>✕ ${esc(r.verdict)}</b>${esc(r.hint || "")}
             ${r.processes?.length ? `<pre>Procesos que se quedaron colgados:\n${r.processes.map(esc).join("\n")}</pre>` : ""}</div>`
          : `<div class="test-result" style="border-color:var(--border)"><b>Prueba en curso…</b>Se actualiza sola. Si Windows Sandbox no avanza, revisa su ventana.</div>`;
      body = verdict + `<ul class="test-steps">${steps}${cur}</ul>` + (r.warning ? `<div class="hint warn">${esc(r.warning)}</div>` : "");
      $("#testMeta").textContent = [r.run_as && `como ${r.run_as === "System" ? "SYSTEM" : "usuario"}`,
        r.timeout_minutes && `límite ${r.timeout_minutes} min`, r.computer].filter(Boolean).join(" · ");
    } else {
      body = state.system.sandbox ? "" : `<div class="hint">Este equipo no tiene Windows Sandbox activo. Descarga el ZIP en un Windows 10/11 Pro o Enterprise,
        ejecuta <code>Start-SandboxTest.cmd</code> y carga aquí el <code>sandbox-result.json</code> que genera.</div>`;
      $("#testMeta").textContent = "";
    }
    $("#testBody").innerHTML = body;
    const running = r?.status === "running";
    $("#testActions").innerHTML = `
      ${state.system.sandbox ? `<button class="btn ${r ? "" : "primary"}" id="btnSandbox" ${running ? "disabled" : ""}>🧪 ${r ? "Repetir prueba" : "Probar en Windows Sandbox"}</button>` : ""}
      <label class="btn small ghost"><input type="file" id="testImport" accept=".json,application/json" hidden>Cargar resultado (.json)</label>
      ${st?.logs && state.desktop ? `<button class="btn small ghost" id="btnTestLogs">Abrir logs</button>` : ""}`;
    const sb = $("#btnSandbox");
    if (sb) sb.onclick = startSandboxTest;
    $("#testImport").onchange = importTestResult;
    const lg = $("#btnTestLogs");
    if (lg) lg.onclick = () => nativeApi()?.open_folder(state.job);
  }
  async function refreshTest() {
    if (!state.job) return;
    try {
      const st = await api(`/api/jobs/${state.job}/sandbox`);
      renderTest(st);
      clearTimeout(state.testTimer);
      const r = st.result;
      const waiting = st.started && !r && Date.now() / 1000 - st.started < 1800;   // arrancando el Sandbox
      if (r?.status === "running" || waiting) state.testTimer = setTimeout(refreshTest, 3000);
      else if (r && r.status !== "running" && state.testWatching) {
        state.testWatching = false;
        toast(r.status === "passed" ? "Prueba de instalación superada" : "La prueba de instalación ha fallado", r.status === "passed" ? "ok" : "error");
      }
    } catch { /* trabajo eliminado o sin paquete */ }
  }
  async function startSandboxTest() {
    try {
      const d = await api(`/api/jobs/${state.job}/sandbox`, { body: {} });
      toast(d.message, "ok");
      state.testWatching = true;
      $("#testBody").innerHTML = `<div class="test-result" style="border-color:var(--border)"><b>Abriendo Windows Sandbox…</b>La prueba empezará sola en cuanto arranque (puede tardar un minuto).</div>`;
      setTimeout(refreshTest, 3000);
    } catch (err) { toast(err.message, "error"); }
  }
  async function importTestResult(e) {
    const f = e.target.files[0]; e.target.value = "";
    if (!f) return;
    const fd = new FormData(); fd.append("file", f);
    try {
      await api(`/api/jobs/${state.job}/sandbox/result`, { body: fd });
      toast("Resultado cargado", "ok");
      refreshTest();
    } catch (err) { toast(err.message, "error"); }
  }

  function renderPortal(intunewin) {
    const c = state.config, d = c.detection;
    const ctx = { system: "Sistema", user: "Usuario" };
    const rb = { suppress: "No hacer nada", allow: "Intune forzará un reinicio obligatorio del dispositivo",
                 basedOnReturnCode: "Determinar el comportamiento en función de los códigos de retorno", force: "Intune forzará un reinicio obligatorio" };
    const arch = { x64: "64 bits", x86: "32 bits", arm64: "ARM64", x64x86: "32 y 64 bits", all: "Todas" };
    const os = $('[name="min_os"]').selectedOptions[0]?.textContent || c.min_os;
    const det = {
      msi: `MSI · Código de producto ${d.product_code}${d.version_operator !== "notConfigured" ? ` · versión ${OPS[d.version_operator] || d.version_operator} ${d.product_version}` : ""}`,
      file: `Archivo · ${d.path} › ${d.file_or_folder} · ${d.file_detection === "exists" ? "existe" : "versión ≥ " + d.file_version}`,
      registry: `Registro · ${d.key_path}${d.value_name ? " › " + d.value_name : ""} · ${d.registry_detection}${d.registry_value ? " " + d.registry_value : ""}`,
      script: "Usar un script de detección personalizado · subir Detect.ps1 (ejecutar como 64 bits: Sí, comprobar firma: No)",
    }[d.type];
    const rows = [
      ["Archivo del paquete de la aplicación", intunewin],
      ["Nombre", c.display_name], ["Descripción", c.description], ["Editor", c.publisher], ["Versión de la aplicación", c.version],
      ["Categoría", c.category], ["Dirección URL de información", c.information_url], ["Dirección URL de privacidad", c.privacy_url],
      ["Desarrollador", c.developer], ["Propietario", c.owner], ["Notas", c.notes],
      ["Comando de instalación", c.install_command], ["Comando de desinstalación", c.uninstall_command],
      ["Permitir desinstalación disponible", c.allow_available_uninstall ? "Sí" : "No"],
      ["Comportamiento de instalación", ctx[c.install_context]],
      ["Tiempo de instalación necesario (minutos)", c.max_runtime],
      ["Comportamiento de reinicio del dispositivo", rb[c.restart_behavior]],
      ["Arquitectura del sistema operativo", arch[c.architecture]], ["Sistema operativo mínimo", os],
      ["Espacio en disco necesario (MB)", c.min_disk_mb], ["Memoria física necesaria (MB)", c.min_memory_mb],
      ["Reglas de detección", det],
      ["Códigos de retorno", c.return_codes.map((r) => `${r.code} = ${CODE_TYPES[r.type] || r.type}`).join(" · ")],
    ].filter((r) => r[1] !== null && r[1] !== undefined && String(r[1]).trim() !== "");
    $("#portalValues").innerHTML = rows.map(([k, v], i) => `<div class="pk">${esc(k)}</div><div class="pv" id="pv${i}">${esc(v)}</div>
      <div class="pc"><button class="btn small ghost" data-copy-pv="pv${i}" title="Copiar">
      <svg class="i" viewBox="0 0 24 24"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg></button></div>`).join("");
    $$("[data-copy-pv]").forEach((b) => (b.onclick = () => navigator.clipboard?.writeText($("#" + b.dataset.copyPv).textContent).then(() => toast("Copiado", "ok"))));
  }
  $$("[data-copy]").forEach((b) => (b.onclick = () => navigator.clipboard?.writeText($("#" + b.dataset.copy).textContent).then(() => toast("Copiado", "ok"))));

  /* ------------------------------------------------------------ historial */
  const drawer = $("#drawer"), scrim = $("#scrim");
  const closeDrawer = () => { drawer.classList.remove("open"); scrim.classList.remove("open"); };
  $("#btnCloseDrawer").onclick = closeDrawer; scrim.onclick = closeDrawer;
  $("#btnHistory").onclick = async () => {
    drawer.classList.add("open"); scrim.classList.add("open");
    const list = await api("/api/jobs").catch(() => []);
    $("#historyList").innerHTML = list.length ? list.map((j) => `
      <div class="h-item" data-id="${j.id}">
        <div class="h-main"><div class="h-name">${esc(j.name || j.id)} ${j.version ? `<span class="muted">${esc(j.version)}</span>` : ""}</div>
        <div class="h-meta">${esc(j.type || "")} · ${new Date((j.updated || j.created) * 1000).toLocaleString()}</div></div>
        <span class="h-badge ${j.status === "built" ? "built" : "other"}">${j.status === "built" ? "Listo" : esc(j.status || "")}</span>
        <button class="btn ghost icon-only small" data-del title="Eliminar"><svg class="i" viewBox="0 0 24 24"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/></svg></button>
      </div>`).join("") : `<div class="empty">Todavía no hay paquetes</div>`;
    $$("#historyList .h-item").forEach((el) => (el.onclick = async (e) => {
      const id = el.dataset.id;
      if (e.target.closest("[data-del]")) {
        if (!confirm("¿Eliminar este paquete y sus ficheros?")) return;
        await api(`/api/jobs/${id}`, { method: "DELETE" }); el.remove();
        if (state.job === id) reset();
        return;
      }
      await openJob(id); closeDrawer();
    }));
  };
  async function openJob(id) {
    try {
      const j = await api(`/api/jobs/${id}`);
      state.job = id; state.files = j.files;
      state.hasIcon = false; state.elapsed = null;
      if (!j.analysis) { toast("Este trabajo no llegó a analizarse", "error"); return; }
      applyAnalysis({ analysis: j.analysis, config: j.config, files: j.files });
      fetch(`/api/jobs/${id}/icon`).then((r) => { state.hasIcon = r.ok; renderIcon(); }).catch(() => {});
      if (j.checks) { state.checks = j.checks; state.summary = j.summary; renderVerdict($("#verdict2"), j.summary, true); }
      const tested = ["checked", "built", "verify_failed"].includes(j.status);
      state.maxStep = tested ? 4 : 3;
      goto(tested ? 4 : 2, { force: true });
      if (tested && j.checks) renderChecks();
    } catch (err) { toast(err.message, "error"); }
  }

  /* ------------------------------------------------------------ modo escritorio */
  const nativeApi = () => window.pywebview && window.pywebview.api;
  function enableDesktop() {
    if (!nativeApi() || state.desktop) return;
    state.desktop = true;
    document.body.classList.add("desktop");
  }
  window.addEventListener("pywebviewready", enableDesktop);
  enableDesktop();

  // En la ventana nativa las descargas usan el diálogo «Guardar como» de Windows
  document.addEventListener("click", async (e) => {
    const a = e.target.closest("a[data-dl]");
    if (!a || !nativeApi() || !state.job) return;
    e.preventDefault();
    try {
      const r = await nativeApi().save_file(state.job, a.dataset.dl);
      if (r.ok) toast(`Guardado en ${r.path}`, "ok");
      else if (!r.cancelled) toast(r.error || "No se pudo guardar", "error");
    } catch (err) { toast(String(err), "error"); }
  });
  $("#btnOpenFolder").onclick = async () => {
    if (!nativeApi() || !state.job) return;
    const r = await nativeApi().open_folder(state.job);
    if (!r.ok) toast(r.error || "No se pudo abrir la carpeta", "error");
  };

  goto(1, { force: true });
})();
