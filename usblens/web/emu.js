(() => {
  "use strict";

  const U = window.UL;
  const $ = (id) => document.getElementById(id);
  const esc = U.esc;

  const E = {
    status: null,
    list: [],
    prof: null,
    summary: null,
    saveTimer: null,
    loaded: false,
    editIdx: -1,
    hits: {},
    ruleQuery: "",
    live: [],
    liveFilter: "all",
    livePaused: false,
    liveSeen: 0,
  };

  const MODES = { exact: "genau", prefix: "beginnt", contains: "enthält", regex: "regex" };
  const TERMS = [["", "Keins – jedes Paket einzeln"], ["\\r", "CR (\\r)"], ["\\n", "LF (\\n)"], ["\\r\\n", "CR LF (\\r\\n)"], [";", "Semikolon (;)"]];
  const ENCS = [["utf-8", "UTF-8"], ["cp1252", "Windows-1252"], ["iso8859-15", "ISO-8859-15"], ["utf-16-le", "UTF-16 LE"], ["ascii", "ASCII"]];

  const hex4 = (v) => (v == null ? "" : Number(v).toString(16).padStart(4, "0").toUpperCase());

  function escText(bytes) {
    let s;
    try { s = new TextDecoder("utf-8", { fatal: true }).decode(bytes); } catch { s = null; }
    let out = "";
    const ch = (c) => ({ "\\": "\\\\", "\r": "\\r", "\n": "\\n", "\t": "\\t", "$": "\\$", "{": "\\{" }[c] ?? c);
    if (s === null) {
      for (const b of bytes) out += (b >= 32 && b < 127) || b === 9 || b === 10 || b === 13 ? ch(String.fromCharCode(b)) : "\\x" + b.toString(16).padStart(2, "0").toUpperCase();
      return out;
    }
    for (const c of s) {
      const code = c.codePointAt(0);
      if (code < 32 && !"\r\n\t".includes(c) || code === 127) out += "\\x" + code.toString(16).padStart(2, "0").toUpperCase();
      else out += ch(c);
    }
    return out;
  }
  const hexStr = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0").toUpperCase()).join(" ");
  function bytesView(hex) {
    const b = U.hexToBytes(hex);
    if (!b.length) return { fmt: "text", text: "" };
    return U.isText(b) ? { fmt: "text", text: escText(b) } : { fmt: "hex", text: hexStr(b) };
  }

  function setSave(cls, text) {
    const el = $("emuSave");
    el.className = "save-state " + cls;
    el.textContent = text;
  }

  async function loadList(prefer) {
    try {
      E.list = (await U.api("/api/emu/profiles")).items;
    } catch (e) {
      U.toast(e.message, true);
      return;
    }
    const want = prefer || (E.prof && E.prof.id) || U.store.get("emuProfile", null);
    const id = E.list.some((p) => p.id === want) ? want : E.list[0] && E.list[0].id;
    renderPicker(id);
    if (id && (!E.prof || E.prof.id !== id || prefer)) await loadProfile(id);
    if (!id) { E.prof = null; renderAll(); }
  }

  function renderPicker(id) {
    $("emuProfile").innerHTML = E.list.length
      ? E.list.map((p) => '<option value="' + p.id + '"' + (p.id === id ? " selected" : "") + ">" + esc(p.name || "Ohne Name") + (E.status && E.status.running && E.status.profileId === p.id ? "  ●" : "") + "</option>").join("")
      : '<option value="">Noch kein Profil</option>';
    $("emuProfile").disabled = !E.list.length;
  }

  async function loadProfile(id) {
    try {
      const r = await U.api("/api/emu/profiles/" + id);
      E.prof = r.profile;
      E.summary = r.summary;
      U.store.set("emuProfile", id);
      setSave("", "");
      renderAll();
    } catch (e) {
      U.toast(e.message, true);
    }
  }

  function scheduleSave() {
    setSave("busy", "Speichert …");
    clearTimeout(E.saveTimer);
    E.saveTimer = setTimeout(save, 450);
  }

  async function save() {
    if (!E.prof) return;
    try {
      const r = await U.api("/api/emu/profiles/" + E.prof.id, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(E.prof),
      });
      E.summary = r.summary;
      const item = E.list.find((p) => p.id === E.prof.id);
      if (item && item.name !== E.prof.name) { item.name = E.prof.name; renderPicker(E.prof.id); }
      setSave("", "Gespeichert");
      renderInfo();
    } catch (e) {
      setSave("err", "Nicht gespeichert");
      U.toast(e.message, true);
    }
  }

  function isActive() {
    return E.status && E.status.running && E.prof && E.status.profileId === E.prof.id;
  }

  function renderAll() {
    $("emuEmpty").hidden = !!E.prof;
    renderForm();
    renderConn();
    renderRules();
    renderPeriodic();
    renderUnmatched();
    renderLive();
  }

  function field(label, key, value, attrs) {
    return '<div class="f"><label>' + label + '</label><input type="text" data-k="' + key + '" value="' + esc(value ?? "") + '"' + (attrs || "") + "></div>";
  }

  function renderForm() {
    const p = E.prof;
    const box = $("emuForm");
    if (!p) { box.innerHTML = ""; return; }
    const st = p.settings || {};
    const termKnown = TERMS.some(([v]) => v === (st.terminator || ""));
    let h = '<div class="grp">';
    h += field("Name", "name", p.name);
    if (p.source) h += '<div class="src-note">Geklont aus „' + esc(p.source.label) + "“ · " + U.fmtNum(p.rules.filter((r) => r.learned).length) + " gelernte Regeln</div>";
    h += '<div class="f-row">' + field("Vendor-ID", "vid", hex4(p.vid), ' class="mono" maxlength="4"') + field("Product-ID", "pid", hex4(p.pid), ' class="mono" maxlength="4"') + field("Version", "bcdDevice", hex4(p.bcdDevice), ' class="mono" maxlength="4"') + "</div>";
    h += field("Hersteller", "manufacturer", p.manufacturer);
    h += field("Produkt", "product", p.product);
    h += field("Seriennummer", "serial", p.serial);
    h += '<div class="f"><label>Geschwindigkeit</label><select data-k="speed">' +
      [["low", "Low-Speed (1,5 Mbit/s)"], ["full", "Full-Speed (12 Mbit/s)"], ["high", "High-Speed (480 Mbit/s)"]].map(([v, l]) => '<option value="' + v + '"' + (p.speed === v ? " selected" : "") + ">" + l + "</option>").join("") + "</select></div>";
    h += '<div id="emuInfo"></div></div>';

    h += '<div class="grp"><div class="grp-title">Verhalten</div>';
    h += '<div class="f-row"><div class="f"><label>Zeichensatz</label><select data-k="s.encoding">' + ENCS.map(([v, l]) => '<option value="' + v + '"' + (st.encoding === v ? " selected" : "") + ">" + l + "</option>").join("") + "</select></div>";
    h += '<div class="f"><label>Nachricht endet mit</label><select data-k="s.termSel">' + TERMS.map(([v, l]) => '<option value="' + esc(v) + '"' + (termKnown && (st.terminator || "") === v ? " selected" : "") + ">" + esc(l) + "</option>").join("") + '<option value="__custom"' + (termKnown ? "" : " selected") + ">Eigenes …</option></select></div></div>";
    if (!termKnown) h += field("Eigenes Trennzeichen", "s.terminator", st.terminator, ' class="mono"');
    h += '<div class="f"><label>Daten ohne passende Regel</label><select data-k="s.unmatched">' +
      [["ignore", "Ignorieren"], ["echo", "Zurücksenden (Echo)"], ["fixed", "Standardantwort senden"]].map(([v, l]) => '<option value="' + v + '"' + (st.unmatched === v ? " selected" : "") + ">" + l + "</option>").join("") + "</select></div>";
    if (st.unmatched === "fixed") h += field("Standardantwort", "s.unmatchedData", st.unmatchedData, ' class="mono" placeholder="z. B. ?;"');
    h += '<label class="switch"><input type="checkbox" data-k="s.controlFallback"' + (st.controlFallback !== false ? " checked" : "") + '><span class="switch-ui"></span><span class="switch-text">Control-Befehle mit neuen wValue/wIndex über die Regel desselben Befehls beantworten</span></label>';
    h += '<div class="f"><label>Control-Anfragen ohne Regel (IN)</label><select data-k="s.controlDefault">' +
      [["zeros", "Mit Nullbytes beantworten"], ["stall", "Ablehnen (STALL)"]].map(([v, l]) => '<option value="' + v + '"' + (st.controlDefault === v ? " selected" : "") + ">" + l + "</option>").join("") + "</select></div>";
    h += '<label class="switch"><input type="checkbox" data-k="s.ftdi"' + (st.ftdi ? " checked" : "") + '><span class="switch-ui"></span><span class="switch-text">FTDI-Statusbytes voranstellen</span></label>';
    h += '<label class="switch"><input type="checkbox" data-k="s.winusb"' + (st.winusb ? " checked" : "") + '><span class="switch-ui"></span><span class="switch-text">WinUSB automatisch zuweisen (MS-OS-Deskriptor)</span></label>';
    h += "</div>";
    const m = st.msc || {};
    const hasMsc = (E.summary && E.summary.interfaces || []).includes("Mass Storage");
    if (hasMsc || m.enabled) {
      h += '<div class="grp"><div class="grp-title">Massenspeicher</div>';
      h += '<label class="switch"><input type="checkbox" data-k="m.enabled"' + (m.enabled ? " checked" : "") + '><span class="switch-ui"></span><span class="switch-text">Als USB-Laufwerk antworten (SCSI)</span></label>';
      h += field("Image-Datei (leer = RAM-Laufwerk)", "m.image", m.image, ' class="mono" placeholder="C:\\Pfad\\stick.img"');
      if (!m.image) h += field("Größe des RAM-Laufwerks (MB)", "m.sizeMB", m.sizeMB, ' class="mono"');
      h += '<label class="switch"><input type="checkbox" data-k="m.readonly"' + (m.readonly ? " checked" : "") + '><span class="switch-ui"></span><span class="switch-text">Schreibgeschützt</span></label>';
      h += '<div class="f-row">' + field("Hersteller", "m.vendor", m.vendor, ' maxlength="8"') + field("Produkt", "m.product", m.product, ' maxlength="16"') + field("Rev.", "m.revision", m.revision, ' maxlength="4"') + "</div>";
      h += '<div class="hint">Ein RAM-Laufwerk ist leer – Windows bietet beim ersten Einstecken an, es zu formatieren. Änderungen an Image und Größe wirken nach erneutem Einstecken.</div></div>';
    }

    h += '<div class="grp"><div class="side-actions">' +
      '<button class="btn sm" type="button" data-act="program">Als Programm exportieren</button>' +
      '<button class="btn sm" type="button" data-act="export">Profil exportieren</button>' +
      '<button class="btn sm" type="button" data-act="duplicate">Duplizieren</button>' +
      '<button class="btn ghost sm" type="button" data-act="delete">Löschen</button></div></div>';
    box.innerHTML = h;
    renderInfo();
  }

  function renderInfo() {
    const el = $("emuInfo");
    if (!el || !E.summary) return;
    const s = E.summary;
    if (s.error) { el.innerHTML = '<div class="form-error">' + esc(s.error) + "</div>"; return; }
    el.innerHTML = '<div class="f"><label>Interfaces · USB ' + esc(s.usb || "") + '</label><div class="chipline">' + (s.interfaces.length ? s.interfaces.map((i) => "<span>" + esc(i) + "</span>").join("") : "<span>–</span>") + "</div>" +
      '<div class="eplist">' + s.endpoints.map((e) => "<div><span>EP " + esc(e.label) + "</span><span>" + esc(e.type) + "</span><span>" + e.maxPacket + " B</span></div>").join("") + "</div></div>";
  }

  function onFormInput(e) {
    const el = e.target.closest("[data-k]");
    if (!el || !E.prof) return;
    const k = el.dataset.k;
    const p = E.prof;
    const v = el.type === "checkbox" ? el.checked : el.value;
    if (["vid", "pid", "bcdDevice"].includes(k)) {
      const ok = /^[0-9a-fA-F]{1,4}$/.test(v);
      el.classList.toggle("bad", !ok);
      if (!ok) return;
      p[k] = parseInt(v, 16);
    } else if (k.startsWith("m.")) {
      const mk = k.slice(2);
      p.settings.msc = p.settings.msc || {};
      p.settings.msc[mk] = mk === "sizeMB" ? Math.max(1, parseInt(v, 10) || 64) : v;
      if (mk === "image" && (!v) !== (!E.lastImg)) { E.lastImg = v; renderForm(); }
      E.lastImg = p.settings.msc.image;
    } else if (k.startsWith("s.")) {
      const sk = k.slice(2);
      if (sk === "controlFallback") $("liveFallback").checked = v;
      if (sk === "termSel") {
        if (v === "__custom") { p.settings.terminator = p.settings.terminator || ""; renderForm(); return; }
        p.settings.terminator = v;
        renderForm();
      } else {
        p.settings[sk] = v;
        if (sk === "unmatched") renderForm();
      }
    } else {
      p[k] = v;
    }
    scheduleSave();
    if (isActive() && ["vid", "pid", "bcdDevice", "manufacturer", "product", "serial", "speed"].includes(k)) {
      setSave("busy", "Wirksam nach erneutem Einstecken");
    }
  }

  async function formAction(act) {
    const p = E.prof;
    if (!p) return;
    if (act === "program") {
      $("exportModal").hidden = false;
      renderBuild();
      return;
    }
    if (act === "export") {
      const a = document.createElement("a");
      a.href = "/api/emu/profiles/" + p.id + "/export";
      a.download = "";
      document.body.appendChild(a);
      a.click();
      a.remove();
    } else if (act === "duplicate") {
      const copy = JSON.parse(JSON.stringify(p));
      copy.name = (p.name || "Profil") + " (Kopie)";
      const r = await U.api("/api/emu/profiles", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ profile: copy }) });
      await loadList(r.profile.id);
      U.toast("Profil dupliziert");
    } else if (act === "delete") {
      if (!confirm("Profil „" + (p.name || "") + "“ wirklich löschen?")) return;
      await U.api("/api/emu/profiles/" + p.id, { method: "DELETE" });
      E.prof = null;
      U.store.set("emuProfile", null);
      await loadList();
    }
  }

  function renderConn() {
    const box = $("emuConn");
    const st = E.status || {};
    const env = U.S.env || {};
    if (!E.prof) { box.innerHTML = ""; return; }
    const active = isActive();
    const other = st.running && !active;
    let led = "", title, sub;
    if (!st.running) {
      title = "Nicht eingesteckt";
      sub = "Das virtuelle Gerät ist für Windows noch nicht sichtbar.";
    } else if (other) {
      led = "wait";
      title = "Anderes Profil eingesteckt";
      sub = "Aktiv: " + (st.profileName || "");
    } else if (!st.client) {
      led = "wait";
      title = "Bereit – wartet auf Windows";
      sub = "USB/IP-Server 127.0.0.1:" + st.port + " · Bus-ID " + st.busid;
    } else {
      led = "live";
      title = "Mit Windows verbunden";
      sub = (st.configured ? "Treiber aktiv" : "Wird eingerichtet …") + " · " + st.client;
    }
    let meta = "";
    if (active && st.client) {
      let baud = "–";
      if (st.lineCoding) {
        const b = U.hexToBytes(st.lineCoding);
        baud = (b[0] | b[1] << 8 | b[2] << 16 | b[3] << 24) >>> 0;
        baud = U.fmtNum(baud) + " Bd";
      }
      const q = Object.values(st.queued || {}).reduce((a, b) => a + b, 0);
      meta = '<div class="conn-meta"><div><span>Baudrate</span><b>' + baud + '</b></div><div><span>DTR / RTS</span><b>' + (st.controlLines & 1 ? "an" : "aus") + " / " + (st.controlLines & 2 ? "an" : "aus") + '</b></div><div><span>Wartend</span><b>' + U.fmtBytes(q) + "</b></div></div>";
    }
    let actions = "";
    if (!st.running || other) actions = '<button class="btn plug" type="button" data-conn="start">Einstecken</button>';
    else {
      if (!st.client && st.usbip) actions += '<button class="btn" type="button" data-conn="attach">Mit Windows verbinden</button>';
      actions += '<button class="btn unplug" type="button" data-conn="stop">Abziehen</button>';
    }
    let warn = "";
    if (env.platform === "win32" && !st.usbip) {
      warn = '<div class="conn-warn"><b>usbip-win2 fehlt.</b> Damit Windows das virtuelle Gerät sieht, wird der Client <b>usbip-win2</b> benötigt (GitHub: vadimgrn/usbip-win2, Releases → Installer). Die Treiber sind von Microsoft signiert, der Testmodus ist nicht nötig. Danach USB Lens neu starten.</div>';
    } else if (st.running && !st.client && !st.usbip) {
      warn = '<div class="conn-warn">Verbinden mit einem USB/IP-Client: <b>usbip attach -r 127.0.0.1 -b ' + esc(st.busid) + "</b></div>";
    }
    if (st.error) warn += '<div class="conn-warn"><b>Fehler:</b> ' + esc(st.error) + "</div>";
    warn += '<div class="conn-opts"><label class="switch compact"><input type="checkbox" data-jump' + (U.store.get("emuJump", true) ? " checked" : "") + '><span class="switch-ui"></span><span class="switch-text">Nach dem Einstecken zur Paketliste wechseln</span></label>' +
      (st.running && !other ? '<span class="hint">' + (U.S.status && U.S.status.emuLogging ? "Der Verkehr wird aufgezeichnet." : "Aufzeichnung pausiert – oben mit Aufzeichnen fortsetzen.") + "</span>" : '<span class="hint">Der Verkehr des virtuellen Geräts wird automatisch aufgezeichnet.</span>') + "</div>";
    box.className = "card conn-wrap";
    box.innerHTML = '<div class="conn"><div class="conn-state"><span class="conn-led ' + led + '"></span><div class="conn-text"><b>' + esc(title) + "</b><span>" + esc(sub) + "</span></div></div>" + meta + '<div class="conn-actions">' + actions + "</div></div>" + warn;
  }

  async function connAction(a) {
    try {
      if (a === "start") {
        if (E.saveTimer) { clearTimeout(E.saveTimer); await save(); }
        await U.api("/api/emu/start", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id: E.prof.id, attach: true }) });
        U.toast("Virtuelles Gerät eingesteckt – Aufzeichnung läuft");
        if (U.store.get("emuJump", true)) setTimeout(() => U.focusVirtual(), 250);
      } else if (a === "stop") {
        await U.api("/api/emu/stop", { method: "POST" });
      } else if (a === "attach") {
        await U.api("/api/emu/attach", { method: "POST" });
      }
    } catch (e) {
      U.toast(e.message, true);
    }
  }

  function ruleText(r) {
    if (r.kind === "control") {
      const c = r.control || {};
      const parts = [c.bmRequestType || "*", c.bRequest || "*"];
      parts.push("wValue " + (c.wValue || "*"));
      parts.push("wIndex " + (c.wIndex || "*"));
      if (r.match && r.match.pattern) parts.push((r.match.format === "hex" ? "" : "„") + r.match.pattern + (r.match.format === "hex" ? "" : "“"));
      return { mode: "ctrl", text: parts.join(" / ") };
    }
    if (r.memory) {
      const n = Object.keys(r.memory.cells || {}).length;
      const k = (r.memory.key || [(r.memory.address || "wValue")]).map((x) => x.replace("self:", "")).join(" + ");
      return { mode: "Speicher", text: k + " → " + U.fmtNum(n) + " Werte" };
    }
    const m = r.match || {};
    return { mode: (m.format === "hex" ? "hex " : "") + (MODES[m.mode] || m.mode), text: m.pattern || "" };
  }

  function renderRules() {
    const box = $("rules");
    const p = E.prof;
    if (!p) { box.innerHTML = ""; return; }
    const q = E.ruleQuery.toLowerCase();
    const hits = isActive() ? E.status.hits || {} : {};
    $("ruleCount").textContent = p.rules.length ? "· " + p.rules.length : "";
    if (!p.rules.length) {
      box.innerHTML = '<div class="rules-empty">Noch keine Regeln. Über <b>Regel hinzufügen</b> festlegen, welche Antwort auf welche Anfrage kommt – oder ein aufgezeichnetes Gerät klonen.</div>';
      return;
    }
    let h = "";
    p.rules.forEach((r, i) => {
      const w = ruleText(r);
      const resp = r.response || {};
      const respText = r.memory ? "aus Speichertabelle (Standard " + (r.memory.default || "").slice(0, 23) + "…)" : r.kind === "control" && resp.stall ? "STALL" : resp.data || "";
      if (q && !((r.name || "") + " " + w.text + " " + respText).toLowerCase().includes(q)) return;
      const n = hits[r.id] || 0;
      const flash = n > (E.hits[r.id] || 0);
      const ep = r.kind === "data" && r.match && r.match.ep != null ? " · EP " + U.epLabel(+r.match.ep) : "";
      h += '<div class="rule' + (r.enabled === false ? " off" : "") + (flash ? " flash" : "") + '" data-i="' + i + '">' +
        '<label class="switch r-tog"><input type="checkbox" data-tog' + (r.enabled === false ? "" : " checked") + '><span class="switch-ui"></span></label>' +
        '<div class="r-name">' + esc(r.name || "Ohne Name") + "<small>" + (r.kind === "control" ? "Control-Request" : "Daten") + esc(ep) + (resp.delay ? " · " + resp.delay + " ms" : "") + "</small></div>" +
        '<div class="r-io r-when"><span class="mode">' + esc(w.mode) + "</span><code>" + esc(w.text) + "</code></div>" +
        '<div class="r-io r-then"><span class="mode">→</span><code class="' + (respText ? "" : "none") + '">' + esc(respText || "keine Antwort") + "</code></div>" +
        '<div class="r-hits">' + (isActive() ? (n ? "<b>" + U.fmtNum(n) + "</b>×" : "0×") : "") + "</div>" +
        '<div class="r-act">' +
        '<button class="btn ghost icon sm" type="button" data-ract="up" title="Nach oben"><svg viewBox="0 0 20 20"><path d="M6 12l4-4 4 4"/></svg></button>' +
        '<button class="btn ghost icon sm" type="button" data-ract="down" title="Nach unten"><svg viewBox="0 0 20 20"><path d="M6 8l4 4 4-4"/></svg></button>' +
        '<button class="btn ghost icon sm" type="button" data-ract="dup" title="Duplizieren"><svg viewBox="0 0 20 20"><rect x="7" y="7" width="9" height="9" rx="2"/><path d="M4 13V5.5A1.5 1.5 0 0 1 5.5 4H13"/></svg></button>' +
        '<button class="btn ghost icon sm" type="button" data-ract="del" title="Löschen"><svg viewBox="0 0 20 20"><path d="M5 5l10 10M15 5L5 15"/></svg></button>' +
        "</div></div>";
    });
    box.innerHTML = h || '<div class="rules-empty">Keine Regel passt zum Filter.</div>';
    E.hits = Object.assign({}, hits);
  }

  function onRulesClick(e) {
    const row = e.target.closest(".rule");
    if (!row) return;
    const i = +row.dataset.i;
    const rules = E.prof.rules;
    if (e.target.matches("input[data-tog]")) {
      rules[i].enabled = e.target.checked;
      row.classList.toggle("off", !e.target.checked);
      scheduleSave();
      return;
    }
    if (e.target.closest(".r-tog")) return;
    if (!window.getSelection().isCollapsed) return;
    const b = e.target.closest("[data-ract]");
    if (b) {
      const a = b.dataset.ract;
      if (a === "up" && i > 0) [rules[i - 1], rules[i]] = [rules[i], rules[i - 1]];
      else if (a === "down" && i < rules.length - 1) [rules[i + 1], rules[i]] = [rules[i], rules[i + 1]];
      else if (a === "dup") { const c = JSON.parse(JSON.stringify(rules[i])); delete c.id; c.name = (c.name || "") + " (Kopie)"; rules.splice(i + 1, 0, c); }
      else if (a === "del") rules.splice(i, 1);
      else return;
      renderRules();
      scheduleSave();
      return;
    }
    openRule(i);
  }

  function epOptions(kind, value) {
    const eps = (E.summary && E.summary.endpoints) || [];
    const list = eps.filter((e) => (kind === "in" ? e.address & 0x80 : !(e.address & 0x80)));
    let h = '<option value="">' + (kind === "in" ? "Automatisch" : "Alle") + "</option>";
    for (const e of list) h += '<option value="' + e.address + '"' + (String(value) === String(e.address) ? " selected" : "") + ">EP " + esc(e.label) + " · " + esc(e.type) + "</option>";
    return h;
  }

  function segSet(form, field, v) {
    form.querySelectorAll('[data-field="' + field + '"] button').forEach((b) => b.classList.toggle("on", b.dataset.v === v));
  }
  function segGet(form, field) {
    const b = form.querySelector('[data-field="' + field + '"] .on');
    return b ? b.dataset.v : null;
  }

  function updatePatternHint(form) {
    const fmt = segGet(form, "format");
    const mode = form.elements.mode.value;
    let t;
    if (mode === "regex") t = "Regulärer Ausdruck (Python-Syntax) auf die Rohbytes, z. B. FA(\\d{11});  – Gruppen sind in der Antwort als $1 … $9 verfügbar.";
    else if (fmt === "hex") t = "Hex-Bytes, ?? steht für ein beliebiges Byte, z. B. 46 41 ?? 3B";
    else t = "Text mit Escapes \\r \\n \\t \\xNN. Bei gesetztem Trennzeichen gehört es zur Nachricht dazu.";
    $("patternHint").textContent = t;
  }

  function openRule(i, preset) {
    if (!E.prof) return;
    E.editIdx = i;
    const r = i >= 0 ? E.prof.rules[i] : Object.assign({
      name: "", enabled: true, kind: "data",
      match: { format: "text", mode: "exact", pattern: "", ep: null },
      control: { bmRequestType: "", bRequest: "", wValue: "", wIndex: "" },
      response: { format: "text", data: "", delay: 0, ep: null, stall: false },
    }, preset || {});
    const f = $("ruleForm");
    $("ruleTitle").textContent = i >= 0 ? "Regel bearbeiten" : "Neue Regel";
    f.elements.name.value = r.name || "";
    segSet(f, "kind", r.kind || "data");
    f.classList.toggle("ctrl", r.kind === "control");
    $("patternLabel").textContent = r.kind === "control" ? "Daten der Anfrage (optional)" : "Anfrage";
    const m = r.match || {};
    f.elements.mode.value = m.mode || "exact";
    segSet(f, "format", m.format || "text");
    f.elements.ep.innerHTML = epOptions("out", m.ep);
    f.elements.pattern.value = m.pattern || "";
    const c = r.control || {};
    f.elements.bmRequestType.value = c.bmRequestType ?? "";
    f.elements.bRequest.value = c.bRequest ?? "";
    f.elements.wValue.value = c.wValue ?? "";
    f.elements.wIndex.value = c.wIndex ?? "";
    f.elements.anyValue.checked = !c.wValue;
    f.elements.anyIndex.checked = !c.wIndex;
    f.elements.wValue.disabled = f.elements.anyValue.checked;
    f.elements.wIndex.disabled = f.elements.anyIndex.checked;
    f.classList.toggle("memrule", !!r.memory);
    const memNote = $("ruleMemNote");
    if (memNote) {
      if (r.memory) {
        const k = (r.memory.key || [(r.memory.address || "wValue")]).map((x) => x.replace("self:", "diese Abfrage ").replace(/^0x..\/0x(..):/, "Befehl 0x$1 ")).join(" + ");
        memNote.textContent = "Speichertabelle: Die Antwort wird nachgeschlagen über " + k + " – " + U.fmtNum(Object.keys(r.memory.cells || {}).length) + " abweichende Werte, sonst der Standardwert " + (r.memory.default || "") + ". Entstand beim Klonen; die einzelnen Werte sind hier nicht editierbar.";
      } else memNote.textContent = "";
    }
    E.editMem = r.memory || null;
    const rs = r.response || {};
    f.elements.stall.checked = !!rs.stall;
    segSet(f, "rformat", rs.format || "text");
    f.elements.delay.value = rs.delay || 0;
    f.elements.rep.innerHTML = epOptions("in", rs.ep);
    f.elements.response.value = rs.data || "";
    f.elements.enabled.checked = r.enabled !== false;
    $("ruleError").textContent = "";
    updatePatternHint(f);
    $("ruleModal").hidden = false;
    setTimeout(() => (r.kind === "control" ? f.elements.bmRequestType : f.elements.pattern).focus(), 30);
  }

  async function submitRule(e) {
    e.preventDefault();
    const f = $("ruleForm");
    const kind = segGet(f, "kind");
    const old = E.editIdx >= 0 ? E.prof.rules[E.editIdx] : {};
    const r = {
      id: old.id,
      name: f.elements.name.value.trim(),
      enabled: f.elements.enabled.checked,
      kind,
      match: { format: segGet(f, "format"), mode: f.elements.mode.value, pattern: f.elements.pattern.value, ep: f.elements.ep.value === "" ? null : +f.elements.ep.value },
      control: { bmRequestType: f.elements.bmRequestType.value.trim(), bRequest: f.elements.bRequest.value.trim(), wValue: f.elements.anyValue.checked ? "" : f.elements.wValue.value.trim(), wIndex: f.elements.anyIndex.checked ? "" : f.elements.wIndex.value.trim() },
      response: { format: segGet(f, "rformat"), data: f.elements.response.value, delay: Math.max(0, parseInt(f.elements.delay.value, 10) || 0), ep: f.elements.rep.value === "" ? null : +f.elements.rep.value, stall: f.elements.stall.checked },
    };
    if (kind !== "control" && !r.match.pattern) {
      $("ruleError").textContent = "Bitte eine Anfrage angeben.";
      return;
    }
    if (kind === "control") {
      for (const k of ["bmRequestType", "bRequest", "wValue", "wIndex"]) {
        const v = r.control[k];
        if (v && !/^(0x[0-9a-f]+|\d+)$/i.test(v)) { $("ruleError").textContent = k + ": Zahl oder 0x-Hexwert erwartet"; return; }
      }
      if (!r.control.bRequest) { $("ruleError").textContent = "bRequest angeben"; return; }
    }
    if (!r.name) r.name = kind === "control" ? "Control " + (r.control.bmRequestType || "*") + "/" + r.control.bRequest : r.match.pattern.slice(0, 32);
    if (old.learned) r.learned = true;
    if (old.memory) r.memory = old.memory;
    if (!r.id) r.id = Math.random().toString(16).slice(2, 12);
    try {
      const t = await U.api("/api/emu/test", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ profile: { settings: E.prof.settings, rules: [r] }, data: "" }) });
      if (t.errors && t.errors[r.id]) { $("ruleError").textContent = t.errors[r.id]; return; }
    } catch (ex) {
      $("ruleError").textContent = ex.message;
      return;
    }
    if (E.editIdx >= 0) E.prof.rules[E.editIdx] = r; else E.prof.rules.push(r);
    $("ruleModal").hidden = true;
    renderRules();
    scheduleSave();
  }

  function renderUnmatched() {
    const box = $("unmatched");
    const list = isActive() ? E.status.unmatched || [] : [];
    if (!list.length) {
      box.innerHTML = '<div class="um-empty">' + (isActive() ? "Alle Anfragen wurden beantwortet." : "Erscheint, sobald das Gerät eingesteckt ist und Anfragen ohne passende Regel eintreffen.") + "</div>";
      return;
    }
    box.innerHTML = list.slice(0, 30).map((u, k) => {
      const v = bytesView(u.hex);
      const t = new Date(u.t * 1000).toLocaleTimeString("de-DE");
      return '<div class="um"><code title="' + esc(v.text) + '">' + esc(v.text) + "</code><span>EP " + U.epLabel(u.ep) + " · " + t + '</span><button class="btn ghost sm" type="button" data-um="' + k + '">Regel anlegen</button></div>';
    }).join("");
  }

  function onUnmatchedClick(e) {
    const b = e.target.closest("[data-um]");
    if (!b) return;
    const u = (E.status.unmatched || [])[+b.dataset.um];
    if (!u) return;
    const v = bytesView(u.hex);
    openRule(-1, {
      name: "",
      match: { format: v.fmt, mode: "exact", pattern: v.text, ep: u.ep },
      response: { format: v.fmt, data: "", delay: 0, ep: null, stall: false },
    });
  }

  function renderPeriodic() {
    const box = $("periodic");
    const p = E.prof;
    if (!p) { box.innerHTML = ""; return; }
    if (!p.periodic.length) {
      box.innerHTML = '<div class="um-empty">Nachrichten, die das Gerät von selbst in festen Abständen sendet – z. B. Status- oder Messwertmeldungen.</div>';
      return;
    }
    box.innerHTML = p.periodic.map((q, i) =>
      '<div class="per" data-i="' + i + '">' +
      '<label class="switch"><input type="checkbox" data-pk="enabled"' + (q.enabled === false ? "" : " checked") + '><span class="switch-ui"></span></label>' +
      '<div class="tester-row"><select data-pk="format" class="sm"><option value="text"' + (q.format !== "hex" ? " selected" : "") + '>Text</option><option value="hex"' + (q.format === "hex" ? " selected" : "") + '>Hex</option></select>' +
      '<input type="text" class="mono" data-pk="data" value="' + esc(q.data || "") + '" placeholder="z. B. STATUS OK\\r\\n" style="flex:1"></div>' +
      '<div class="iv"><input type="number" min="10" step="10" data-pk="interval" value="' + (q.interval || 1000) + '"><span class="unit">ms</span></div>' +
      '<select data-pk="ep">' + epOptions("in", q.ep) + "</select>" +
      '<button class="btn ghost icon sm" type="button" data-pdel title="Entfernen"><svg viewBox="0 0 20 20"><path d="M5 5l10 10M15 5L5 15"/></svg></button></div>'
    ).join("");
  }

  function onPeriodicInput(e) {
    const row = e.target.closest(".per");
    if (!row || !e.target.dataset.pk) return;
    const q = E.prof.periodic[+row.dataset.i];
    const k = e.target.dataset.pk;
    if (k === "enabled") q.enabled = e.target.checked;
    else if (k === "interval") q.interval = Math.max(10, parseInt(e.target.value, 10) || 1000);
    else if (k === "ep") q.ep = e.target.value === "" ? null : +e.target.value;
    else q[k] = e.target.value;
    scheduleSave();
  }

  async function runTest(send) {
    if (!E.prof) return;
    const fmt = document.querySelector("#testFmt .on").dataset.v;
    const data = $("testInput").value;
    if (!data) return;
    if (send) {
      try {
        const r = await U.api("/api/emu/send", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ format: fmt, data }) });
        U.toast(r.bytes + " Bytes an Windows gesendet");
      } catch (e) {
        U.toast(e.message, true);
      }
      return;
    }
    try {
      const r = await U.api("/api/emu/test", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ profile: E.prof, format: fmt, data }) });
      let h = "";
      for (const res of r.results) {
        const q = bytesView(res.request);
        if (res.match) {
          const a = bytesView(res.match.response);
          h += '<div class="test-res"><div class="q">→ ' + esc(q.text) + '</div><div class="a">← ' + esc(a.text || "(keine Antwort)") + '</div><div class="r">Regel „' + esc(res.match.name || "Ohne Name") + "“" + (res.match.delay ? " · nach " + res.match.delay + " ms" : "") + "</div></div>";
        } else {
          h += '<div class="test-res miss"><div class="q">→ ' + esc(q.text) + '</div><div class="r">Keine passende Regel</div></div>';
        }
      }
      if (r.rest) h += '<div class="test-res miss"><div class="q">' + esc(bytesView(r.rest).text) + '</div><div class="r">Wartet noch auf das Trennzeichen</div></div>';
      $("testOut").innerHTML = h || '<div class="hint">Keine vollständige Nachricht.</div>';
    } catch (e) {
      U.toast(e.message, true);
    }
  }

  function renderCloneList() {
    const box = $("emuCloneList");
    const devs = [...U.S.devices.values()].filter((d) => d.vid != null && !d.virtual);
    box.innerHTML = devs.length
      ? devs.map((d) => '<button data-clone="' + d.key + '"><b>' + esc(d.label) + "</b><span>" + hex4(d.vid) + ":" + hex4(d.pid) + " · Bus " + d.bus + ", Adresse " + d.address + "</span></button>").join("")
      : '<div class="menu-empty">Noch kein Gerät mit Deskriptoren im Mitschnitt. Erst aufzeichnen, dann klonen.</div>';
  }

  async function createProfile(body) {
    try {
      const r = await U.api("/api/emu/profiles", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      await loadList(r.profile.id);
      if (body.clone) U.toast("Gerät geklont · " + r.profile.rules.length + " Regeln übernommen");
    } catch (e) {
      U.toast(e.message, true);
    }
  }

  function renderBuild() {
    const b = (E.status && E.status.build) || { state: "idle" };
    const st = $("xpStatus");
    const running = b.state === "running";
    document.querySelectorAll(".xp-opt").forEach((x) => (x.disabled = running && x.dataset.xp === "exe"));
    if (b.state === "running") st.innerHTML = '<span class="spin"></span>EXE wird gebaut' + (b.name ? " – " + esc(b.name) : "") + " …";
    else if (b.state === "done") st.innerHTML = "✓ Fertig: " + esc(b.exe || "");
    else if (b.state === "failed") st.innerHTML = "Build fehlgeschlagen – Details im Protokoll.";
    else if (b.state === "exported") st.innerHTML = esc(b.log || "Exportiert.");
    else st.innerHTML = "";
    st.className = "xp-status" + (b.state === "done" ? " ok" : b.state === "failed" ? " err" : "");
    const log = $("xpLog");
    log.hidden = !b.log || b.state === "exported";
    if (!log.hidden) { log.textContent = b.log; log.scrollTop = log.scrollHeight; }
    $("xpPath").textContent = b.path || "";
    $("xpPath").title = b.path || "";
  }

  async function loadActivity() {
    try {
      const r = await U.api("/api/emu/activity");
      E.live = r.items || [];
      E.liveSeen = E.live.length ? E.live[E.live.length - 1].id : 0;
    } catch {
      E.live = [];
    }
    renderLive();
  }

  function liveRow(e, fresh) {
    const t = new Date(e.t * 1000).toLocaleTimeString("de-DE") + "." + String(Math.floor((e.t % 1) * 1000)).padStart(3, "0");
    const hx = (v, n) => v.toString(16).padStart(n, "0").toUpperCase();
    let kind, req, sub;
    if (e.kind === "control") {
      const [bm, rq, wv, wi, wl] = e.setup;
      kind = "CTRL<small>" + (bm & 0x80 ? "IN" : "OUT") + " · " + ["Std", "Klasse", "Hersteller", "?"][(bm >> 5) & 3] + "</small>";
      req = e.req ? bytesView(e.req).text : hx(bm, 2) + " " + hx(rq, 2) + " " + hx(wv, 4) + " " + hx(wi, 4);
      sub = e.text;
    } else {
      kind = "DATEN<small>EP " + (e.ep & 0x0F) + " OUT · " + e.reqLen + " B</small>";
      req = bytesView(e.req).text;
      sub = e.status === "unmatched" ? "Keine passende Regel – " + e.text : e.text;
    }
    const badge = e.status === "rule" ? "Regel „" + esc(e.ruleName) + "“" : e.status === "partial" ? "„" + esc(e.ruleName) + "“ · andere Werte" : e.status === "auto" ? "Automatisch" : "Keine Regel";
    const resp = e.respLen ? bytesView(e.resp).text : "";
    const act = e.status === "unmatched"
      ? '<button class="btn ghost sm" type="button" data-lv="new" data-id="' + e.id + '">Regel anlegen</button>'
      : e.status === "partial" ? '<button class="btn ghost sm" type="button" data-lv="generalize" data-id="' + e.id + '" title="wValue/wIndex in der Regel auf „beliebig“ setzen">Werte ignorieren</button><button class="btn ghost sm" type="button" data-lv="new" data-id="' + e.id + '" title="Eigene Regel genau für diese Werte">Eigene Regel</button>'
      : e.status === "rule" ? '<button class="btn ghost sm" type="button" data-lv="edit" data-id="' + e.id + '">Regel öffnen</button>' : "";
    return '<div class="lv ' + e.status + (fresh ? " new" : "") + '">' +
      '<span class="ts">' + t + "</span>" +
      '<span class="kd">' + kind + "</span>" +
      '<code class="rq" title="' + esc(req) + '">' + esc(req || "–") + (sub ? "<small>" + esc(sub) + "</small>" : "") + "</code>" +
      '<span class="st ' + e.status + '" title="' + esc(badge) + '">' + badge + "</span>" +
      '<code class="rs' + (resp ? "" : " none") + '" title="' + esc(resp) + '">' + (resp ? "← " + esc(resp) : e.status === "unmatched" ? "keine Antwort" : "–") + (e.respLen ? "<small>" + e.respLen + " B</small>" : "") + "</code>" +
      '<span class="act">' + act + "</span></div>";
  }

  function renderLive() {
    const box = $("live");
    $("liveFallback").checked = !E.prof || E.prof.settings.controlFallback !== false;
    $("liveFallback").disabled = !E.prof;
    const st = (E.status && E.status.stats) || null;
    $("liveStats").innerHTML = st
      ? '<span>Gesamt <b>' + U.fmtNum(st.total) + '</b></span><span class="s-rule">Regel <b>' + U.fmtNum(st.rule || 0) + '</b></span><span class="s-part">Andere Werte <b>' + U.fmtNum(st.partial || 0) + '</b></span><span class="s-auto">Automatisch <b>' + U.fmtNum(st.auto || 0) + '</b></span><span class="s-un">Unbeantwortet <b>' + U.fmtNum(st.unmatched || 0) + "</b></span>"
      : "";
    if (!isActive()) {
      box.innerHTML = '<div class="live-empty">Sobald das Gerät eingesteckt ist, erscheint hier jede Anfrage, die Windows oder die Software an das Gerät stellt – und ob eine Regel sie beantwortet hat.</div>';
      return;
    }
    const f = E.liveFilter;
    const list = E.live.filter((e) => f === "all" || (f === "nostd" ? !(e.kind === "control" && e.setup && ((e.setup[0] >> 5) & 3) === 0) : f === "unmatched" ? e.status === "unmatched" || e.status === "partial" : e.status === f));
    if (!list.length) {
      box.innerHTML = '<div class="live-empty">' + (E.live.length ? "Keine Anfragen für diesen Filter." : "Noch keine Anfragen.") + "</div>";
      return;
    }
    const lastSeen = E.liveRendered || 0;
    let h = "";
    for (let k = list.length - 1, n = 0; k >= 0 && n < 300; k--, n++) h += liveRow(list[k], list[k].id > lastSeen && lastSeen > 0);
    box.innerHTML = h;
    E.liveRendered = E.live.length ? E.live[E.live.length - 1].id : 0;
  }

  function onLiveClick(e) {
    const b = e.target.closest("[data-lv]");
    if (!b) return;
    const ev = E.live.find((x) => x.id === +b.dataset.id);
    if (!ev) return;
    if (b.dataset.lv === "generalize") {
      const r = E.prof.rules.find((x) => x.id === ev.rule);
      if (!r) { U.toast("Die Regel gibt es nicht mehr.", true); return; }
      r.control = Object.assign({}, r.control, { wValue: "", wIndex: "" });
      renderRules();
      scheduleSave();
      U.toast("„" + (r.name || "Regel") + "“ gilt jetzt für alle wValue/wIndex");
      return;
    }
    if (b.dataset.lv === "edit") {
      const i = E.prof.rules.findIndex((r) => r.id === ev.rule);
      if (i >= 0) openRule(i);
      else U.toast("Die Regel gibt es nicht mehr.", true);
      return;
    }
    const hx = (v, n) => "0x" + v.toString(16).padStart(n, "0").toUpperCase();
    if (ev.kind === "control") {
      const [bm, rq, wv, wi] = ev.setup;
      const v = ev.req ? bytesView(ev.req) : { fmt: "hex", text: "" };
      openRule(-1, {
        kind: "control",
        match: { format: v.fmt, mode: "exact", pattern: v.text, ep: null },
        control: { bmRequestType: hx(bm, 2), bRequest: hx(rq, 2), wValue: hx(wv, 4), wIndex: hx(wi, 4) },
        response: { format: "hex", data: "", delay: 0, ep: null, stall: false },
      });
    } else {
      const v = bytesView(ev.req);
      openRule(-1, {
        match: { format: v.fmt, mode: "exact", pattern: v.text, ep: ev.ep },
        response: { format: v.fmt, data: "", delay: 0, ep: null, stall: false },
      });
    }
  }

  function updateTabDot() {
    const d = $("emuDot");
    const st = E.status || {};
    d.className = "tab-dot" + (st.client ? " live" : st.running ? " run" : "");
  }

  function wire() {
    $("emuProfile").addEventListener("change", (e) => loadProfile(e.target.value));
    $("emuForm").addEventListener("input", onFormInput);
    $("emuForm").addEventListener("change", (e) => { if (e.target.matches("select, input[type=checkbox]")) onFormInput(e); });
    $("emuForm").addEventListener("click", (e) => { const b = e.target.closest("[data-act]"); if (b) formAction(b.dataset.act).catch((x) => U.toast(x.message, true)); });
    $("emuConn").addEventListener("click", (e) => { const b = e.target.closest("[data-conn]"); if (b) connAction(b.dataset.conn); });
    $("emuConn").addEventListener("change", (e) => { if (e.target.matches("[data-jump]")) U.store.set("emuJump", e.target.checked); });
    $("rules").addEventListener("click", onRulesClick);
    $("ruleAdd").addEventListener("click", () => openRule(-1));
    $("ruleSearch").addEventListener("input", (e) => { E.ruleQuery = e.target.value; renderRules(); });
    $("unmatched").addEventListener("click", onUnmatchedClick);
    $("periodic").addEventListener("input", onPeriodicInput);
    $("periodic").addEventListener("change", onPeriodicInput);
    $("periodic").addEventListener("click", (e) => {
      if (!e.target.closest("[data-pdel]")) return;
      E.prof.periodic.splice(+e.target.closest(".per").dataset.i, 1);
      renderPeriodic();
      scheduleSave();
    });
    $("periodicAdd").addEventListener("click", () => {
      if (!E.prof) return;
      E.prof.periodic.push({ enabled: true, format: "text", data: "", interval: 1000, ep: null });
      renderPeriodic();
      scheduleSave();
    });
    $("testFmt").addEventListener("click", (e) => {
      const b = e.target.closest("button");
      if (!b) return;
      $("testFmt").querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b));
    });
    $("live").addEventListener("click", onLiveClick);
    $("liveFallback").addEventListener("change", (e) => {
      if (!E.prof) return;
      E.prof.settings.controlFallback = e.target.checked;
      renderForm();
      scheduleSave();
      U.toast(e.target.checked ? "Bekannte Befehle mit anderen Werten werden beantwortet" : "Nur noch exakt passende wValue/wIndex werden beantwortet");
    });
    $("liveFilter").addEventListener("click", (e) => {
      const b = e.target.closest("button");
      if (!b) return;
      $("liveFilter").querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b));
      E.liveFilter = b.dataset.v;
      renderLive();
    });
    $("livePause").addEventListener("click", () => {
      E.livePaused = !E.livePaused;
      $("livePause").textContent = E.livePaused ? "Fortsetzen" : "Pause";
      if (!E.livePaused) renderLive();
    });
    $("liveClear").addEventListener("click", async () => {
      await U.api("/api/emu/activity/clear", { method: "POST" }).catch(() => {});
      E.live = [];
      E.liveRendered = 0;
      renderLive();
    });
    $("testRun").addEventListener("click", () => runTest(false));
    $("testSend").addEventListener("click", () => runTest(true));
    $("testInput").addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); runTest(false); } });

    const menu = $("emuNewMenu");
    $("emuNew").addEventListener("click", (e) => { e.stopPropagation(); renderCloneList(); menu.classList.toggle("open"); });
    document.addEventListener("click", (e) => { if (!menu.contains(e.target)) menu.classList.remove("open"); });
    menu.querySelector(".menu-pop").addEventListener("click", (e) => {
      const b = e.target.closest("button");
      if (!b) return;
      menu.classList.remove("open");
      if (b.dataset.clone) createProfile({ clone: b.dataset.clone });
      else if (b.dataset.template) createProfile({ template: b.dataset.template });
      else if (b.dataset.action === "import") $("profileInput").click();
    });
    $("profileInput").addEventListener("change", async (e) => {
      const f = e.target.files[0];
      e.target.value = "";
      if (!f) return;
      try {
        const prof = JSON.parse(await f.text());
        await createProfile({ profile: prof });
        U.toast("Profil importiert");
      } catch (ex) {
        U.toast("Import fehlgeschlagen: " + ex.message, true);
      }
    });

    $("exportModal").addEventListener("click", async (e) => {
      if (e.target === $("exportModal") || e.target.closest("[data-xclose]")) { $("exportModal").hidden = true; return; }
      const o = e.target.closest("[data-xp]");
      if (!o || !E.prof) return;
      if (E.saveTimer) { clearTimeout(E.saveTimer); await save(); }
      if (o.dataset.xp === "zip") {
        const a = document.createElement("a");
        a.href = "/api/emu/profiles/" + E.prof.id + "/standalone.zip";
        a.download = "";
        document.body.appendChild(a);
        a.click();
        a.remove();
        return;
      }
      try {
        const st = await U.api("/api/emu/profiles/" + E.prof.id + "/build", { method: "POST" });
        E.status = st;
        renderBuild();
      } catch (ex) {
        U.toast(ex.message, true);
      }
    });
    $("xpReveal").addEventListener("click", () => U.api("/api/emu/reveal-export", { method: "POST" }).catch(() => {}));

    const f = $("ruleForm");
    f.addEventListener("submit", submitRule);
    f.addEventListener("click", (e) => {
      const sb = e.target.closest("[data-field] button");
      if (sb) {
        const field = sb.closest("[data-field]").dataset.field;
        segSet(f, field, sb.dataset.v);
        if (field === "kind") {
          f.classList.toggle("ctrl", sb.dataset.v === "control");
          $("patternLabel").textContent = sb.dataset.v === "control" ? "Daten der Anfrage (optional)" : "Anfrage";
        }
        updatePatternHint(f);
      }
      if (e.target.closest("[data-close]")) $("ruleModal").hidden = true;
    });
    f.elements.mode.addEventListener("change", () => updatePatternHint(f));
    f.elements.anyValue.addEventListener("change", () => { f.elements.wValue.disabled = f.elements.anyValue.checked; });
    f.elements.anyIndex.addEventListener("change", () => { f.elements.wIndex.disabled = f.elements.anyIndex.checked; });
    $("ruleModal").addEventListener("mousedown", (e) => { if (e.target === $("ruleModal")) $("ruleModal").hidden = true; });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") { $("ruleModal").hidden = true; $("exportModal").hidden = true; } });
  }

  window.ULEmu = {
    show() {
      if (!E.loaded) { E.loaded = true; loadList(); }
      else { renderConn(); renderRules(); renderUnmatched(); }
      loadActivity();
    },
    onActivity(items, stats) {
      if (stats && E.status) E.status.stats = stats;
      for (const e of items) E.live.push(e);
      if (E.live.length > 1500) E.live.splice(0, E.live.length - 1000);
      if (U.S.tab === "emu" && !E.livePaused) {
        clearTimeout(E.liveTimer);
        E.liveTimer = setTimeout(renderLive, 120);
      }
    },
    onStatus(st) {
      if (!st) return;
      const prevRun = E.status && E.status.running;
      E.status = st;
      updateTabDot();
      if (!$("exportModal").hidden) renderBuild();
      if (U.S.tab !== "emu") return;
      if (prevRun !== st.running) {
        renderPicker(E.prof && E.prof.id);
        if (st.running) { E.live = []; E.liveRendered = 0; }
      }
      renderConn();
      if (!E.livePaused) renderLive(); 
      renderRules();
      renderUnmatched();
    },
  };

  wire();
})();
