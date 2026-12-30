(() => {
  "use strict";

  const U = window.UL;
  const $ = (id) => document.getElementById(id);
  const esc = U.esc;
  const P = { devices: [], available: null, sel: null, info: null, loading: false, queries: null, open: {}, listen: {}, logs: {}, relay: null, q: "", vols: null, cap: null };

  const hex4 = (v) => v.toString(16).padStart(4, "0").toUpperCase();
  const hexb = (h) => (h.match(/../g) || []).join(" ").toUpperCase();
  const post = (url, body) => U.api(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });

  function preview(hex) {
    const b = U.hexToBytes(hex || "");
    if (!b.length) return "";
    if (U.isText(b)) return U.decodeBytes(b).replace(/\r/g, "\\r").replace(/\n/g, "\\n").replace(/\t/g, "\\t");
    return hexb(hex);
  }

  async function loadDevices() {
    const list = $("prList");
    list.innerHTML = '<div class="empty-note" style="padding:12px">Geräte werden gelesen …</div>';
    try {
      const r = await U.api("/api/probe/devices");
      P.available = r.available;
      P.reason = r.reason;
      P.devices = r.devices || [];
      if (r.error) U.toast(r.error, true);
    } catch (e) {
      P.devices = [];
      U.toast(e.message, true);
    }
    renderList();
    if (!P.sel) renderMain();
  }

  function tags(d) {
    const t = [];
    if (d.isHub) t.push("Hub");
    const n = (d.name || "").toLowerCase();
    if (/\(com\d+\)/.test(n) || /serial|seriell|ch340|cp210|ftdi|uart/.test(n)) t.push("Seriell");
    if (/hid|eingabe|tastatur|maus|keyboard|mouse/.test(n)) t.push("HID");
    if (/massen|storage|disk/.test(n)) t.push("Speicher");
    if (/verbund|composite/.test(n)) t.push("Verbund");
    return t;
  }

  function renderList() {
    const box = $("prList");
    if (P.available === false) {
      box.innerHTML = '<div class="empty-note" style="padding:12px">' + esc(P.reason || "Nicht verfügbar") + "</div>";
      return;
    }
    const q = P.q.toLowerCase();
    const hubs = $("prHubs").checked;
    const list = P.devices.filter((d) => (hubs || !d.isHub) && (!q || [d.name, d.manufacturer, d.vendor, hex4(d.vid) + ":" + hex4(d.pid)].join(" ").toLowerCase().includes(q)));
    if (!list.length) {
      box.innerHTML = '<div class="empty-note" style="padding:12px">' + (P.devices.length ? "Kein Gerät passt." : "Keine USB-Geräte gefunden.") + "</div>";
      return;
    }
    box.innerHTML = list.map((d) => {
      const mine = matchedVols(d);
      const drive = mine.length ? '<span class="pr-drive">' + mine.map((v) => esc(v.letter) + ": " + (v.label ? esc(v.label) : "ohne Namen") + " · " + hbytes(v.total)).join(", ") + "</span>" : "";
      return '<div class="pr-dev' + (P.sel === d.id ? " on" : "") + '" data-id="' + esc(d.id) + '"><b>' + esc(d.name || "USB-Gerät") + "</b>" +
        "<span>" + hex4(d.vid) + ":" + hex4(d.pid) + (d.vendor ? " · " + esc(d.vendor) : "") + " · " + esc(d.speed) + "</span>" + drive +
        '<div class="pr-tags">' + tags(d).map((t) => "<i>" + t + "</i>").join("") + "</div></div>";
    }).join("");
  }

  async function select(id) {
    P.sel = id;
    P.info = null;
    P.relay = null;
    renderList();
    renderMain();
    P.loading = true;
    try {
      P.info = await U.api("/api/probe/describe?id=" + encodeURIComponent(id));
    } catch (e) {
      P.info = { error: e.message };
    }
    P.loading = false;
    renderMain();
    const k = P.info && P.info.known;
    if (k && k.kind === "hid_relay" && P.info.hid && P.info.hid[0]) relayStatus();
  }

  function logHtml(key) {
    const lines = P.logs[key] || [];
    if (!lines.length) return '<div class="hint">Noch kein Austausch.</div>';
    return lines.slice(-300).map((e) => {
      const t = new Date(e.t * 1000).toLocaleTimeString("de-DE");
      return '<div><span class="ts">' + t + '</span><span class="' + (e.dir === "out" ? "o" : "i") + '">' + (e.dir === "out" ? "→ " : "← ") + (e.what ? e.what + " " : "") + (e.label ? "[" + esc(e.label) + "] " : "") + esc(preview(e.hex) || "(leer)") + (e.decoded ? " <small>" + esc(e.decoded) + "</small>" : "") + "</span></div>";
    }).join("");
  }

  function relayHtml(k, hidPath) {
    const n = k.channels;
    const st = P.relay;
    let h = '<div class="relays">';
    for (let i = 1; i <= n; i++) {
      const on = st && st.relays[i - 1];
      h += '<div class="relay' + (on ? " on" : "") + '"><div class="lamp"></div><b>Relais ' + i + '</b><div class="btns">' +
        '<button class="btn sm" type="button" data-relay="' + i + '" data-on="1">Ein</button><button class="btn ghost sm" type="button" data-relay="' + i + '" data-on="0">Aus</button></div></div>';
    }
    h += "</div>";
    h += '<div class="pr-row"><button class="btn sm" type="button" data-relayall="1">Alle ein</button><button class="btn ghost sm" type="button" data-relayall="0">Alle aus</button><button class="btn ghost sm" type="button" data-relaystatus>Status lesen</button>' +
      (st ? '<span class="hint">Seriennummer <b>' + esc(st.serial || "–") + "</b> · Rohdaten " + esc(st.raw) + "</span>" : "") + "</div>";
    h += '<div class="an-sub">Befehle dieser Platine</div><table class="pr-table"><thead><tr><th>Befehl</th><th>Art</th><th>Daten</th></tr></thead><tbody>' +
      k.commands.map((c) => "<tr><td class=\"txt\">" + esc(c.label) + "</td><td class=\"txt\">" + (c.type === "feature_get" ? "GET_FEATURE (Report " + c.reportId + ")" : "SET_FEATURE") + "</td><td>" + esc(c.data || "–") + "</td></tr>").join("") +
      "</tbody></table>";
    return h;
  }

  function hidCard(h, idx) {
    const items = h.items || [];
    const feats = [...new Set(items.filter((i) => i.type === "feature").map((i) => i.reportId))];
    const ins = [...new Set(items.filter((i) => i.type === "input").map((i) => i.reportId))];
    let s = '<div class="card"><div class="card-head"><h3>HID-Schnittstelle ' + (h.interface ?? idx) + (h.collection != null ? " · Collection " + h.collection : "") + '</h3><span class="hint">' + esc(h.product || "") + "</span></div><div class=\"pr-section\">";
    if (h.error) return s + '<div class="form-error">' + esc(h.error) + "</div></div></div>";
    s += '<div class="pr-kv"><span>Usage</span><span>' + esc(usageText(h.usagePage, h.usage)) + "</span>" +
      "<span>Input-Report</span><span>" + (h.inputLength ? h.inputLength + " Bytes" : "–") + "</span>" +
      "<span>Output-Report</span><span>" + (h.outputLength ? h.outputLength + " Bytes" : "–") + "</span>" +
      "<span>Feature-Report</span><span>" + (h.featureLength ? h.featureLength + " Bytes" : "–") + "</span>" +
      "<span>Zugriff</span><span>" + (h.access === "rw" ? "Lesen und Schreiben" : "nur Infos – Windows hält das Gerät exklusiv (Tastatur/Maus)") + "</span></div>";
    if (items.length) {
      s += '<table class="pr-table"><thead><tr><th>Report</th><th>Typ</th><th>Inhalt</th><th>Größe</th></tr></thead><tbody>' +
        items.map((i) => "<tr><td>" + i.reportId + '</td><td class="txt">' + ({ input: "Input", output: "Output", feature: "Feature" }[i.type]) + '</td><td class="txt">' + esc(usageRange(i)) + "</td><td>" + (i.kind === "value" ? i.count + " × " + i.bits + " Bit" : "Tasten") + "</td></tr>").join("") + "</tbody></table>";
    }
    const pathAttr = ' data-path="' + esc(h.path) + '"';
    s += '<div class="pr-row">';
    if (h.featureLength) s += feats.map((r) => '<button class="btn sm" type="button" data-hid="feature-get" data-rid="' + r + '" data-len="' + h.featureLength + '"' + pathAttr + ">Feature-Report " + r + " lesen</button>").join("") || '<button class="btn sm" type="button" data-hid="feature-get" data-rid="0" data-len="' + h.featureLength + '"' + pathAttr + ">Feature-Report lesen</button>";
    if (h.inputLength) {
      s += (ins.length ? ins : [0]).map((r) => '<button class="btn sm" type="button" data-hid="input-get" data-rid="' + r + '" data-len="' + h.inputLength + '"' + pathAttr + ">Input " + r + " abfragen</button>").join("");
      s += '<label class="switch compact"><input type="checkbox" data-hidlisten data-len="' + h.inputLength + '"' + pathAttr + (P.listen[h.path] ? " checked" : "") + '><span class="switch-ui"></span><span class="switch-text">Live mitlesen</span></label>';
    }
    s += "</div>";
    if (h.featureLength || h.outputLength) {
      s += '<div class="pr-row"><select data-sendtype' + pathAttr + ">" + (h.outputLength ? '<option value="output">Output-Report</option>' : "") + (h.featureLength ? '<option value="feature-set">Feature-Report (SET)</option>' : "") +
        '</select><input type="text" class="mono grow" data-senddata' + pathAttr + ' placeholder="Hex, erstes Byte = Report-ID, z. B. 00 FF 01"><button class="btn sm" type="button" data-hidsend data-out="' + (h.outputLength || 0) + '" data-feat="' + (h.featureLength || 0) + '"' + pathAttr + ">Senden</button></div>";
    }
    s += '<div class="pr-log" data-log="' + esc(h.path) + '">' + logHtml(h.path) + "</div></div></div>";
    return s;
  }

  function usageText(page, usage) {
    if (page == null) return "–";
    const names = { 1: "Generic Desktop", 0x0C: "Consumer", 0x0D: "Digitizer", 0x07: "Tastatur", 0x09: "Button", 0x20: "Sensor", 0x84: "Power Device" };
    const gd = { 1: "Pointer", 2: "Maus", 4: "Joystick", 5: "Gamepad", 6: "Tastatur", 0x80: "System Control" };
    if (page >= 0xFF00) return "Herstellerspezifisch (0x" + hex4(page) + ") – Usage 0x" + usage.toString(16).toUpperCase();
    return (names[page] || "Page 0x" + page.toString(16).toUpperCase()) + (page === 1 && gd[usage] ? " · " + gd[usage] : " · Usage 0x" + usage.toString(16).toUpperCase());
  }

  function usageRange(i) {
    const p = i.page >= 0xFF00 ? "Vendor" : ({ 1: "Generic Desktop", 7: "Tasten", 8: "LED", 9: "Button", 0x0C: "Consumer", 0x0D: "Digitizer" }[i.page] || "Page 0x" + i.page.toString(16));
    return p + " " + (i.usageMin === i.usageMax ? "0x" + i.usageMin.toString(16).toUpperCase() : "0x" + i.usageMin.toString(16).toUpperCase() + "–0x" + i.usageMax.toString(16).toUpperCase()) + (i.kind === "value" ? " · " + i.logicalMin + " … " + i.logicalMax : "");
  }

  function serialCard(sp) {
    const port = sp.port;
    const open = !!P.open[port];
    const qs = (P.queries && P.queries.items) || [];
    const defs = new Set((P.queries && P.queries.defaults) || []);
    const groups = {};
    for (const q of qs) (groups[q.group] = groups[q.group] || []).push(q);
    let s = '<div class="card"><div class="card-head"><h3>Serielle Schnittstelle ' + esc(port) + '</h3><span class="hint">' + esc(sp.name) + '</span></div><div class="pr-section">';
    s += '<div class="pr-row"><label class="inline">Baudrate <select data-baud="' + port + '">' + [1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 250000, 460800, 921600].map((b) => '<option value="' + b + '"' + (b === (P.baud && P.baud[port] || 9600) ? " selected" : "") + ">" + b + "</option>").join("") + "</select></label>" +
      (open ? '<button class="btn sm" type="button" data-sclose="' + port + '">Schließen</button>' : '<button class="btn primary sm" type="button" data-sopen="' + port + '">Öffnen</button>') +
      (open ? '<label class="switch compact"><input type="checkbox" data-dtr="' + port + '"><span class="switch-ui"></span><span class="switch-text">DTR</span></label><label class="switch compact"><input type="checkbox" data-rts="' + port + '"><span class="switch-ui"></span><span class="switch-text">RTS</span></label>' : "") +
      '<span class="hint">Andere Programme dürfen den Port dabei nicht geöffnet haben.</span></div>';
    s += '<div class="an-sub">Standard-Abfragen (nur lesende Befehle)</div><div class="pr-qgroups">';
    for (const [g, list] of Object.entries(groups)) {
      for (const q of list) s += '<label class="pr-q"><input type="checkbox" class="check" data-q="' + q.id + '"' + (defs.has(q.id) ? " checked" : "") + "><span>" + esc(q.label) + "<small>" + esc(g) + " – " + esc(q.info) + "</small></span></label>";
    }
    s += '</div><div class="pr-row"><button class="btn sm" type="button" data-srun="' + port + '"' + (open ? "" : " disabled") + '>Abfragen ausführen</button><span class="hint" data-sruninfo="' + port + '"></span></div>';
    const res = P.results && P.results[port];
    if (res) {
      s += '<table class="pr-table"><thead><tr><th>Abfrage</th><th>Antwort</th><th>Bedeutung</th><th>ms</th></tr></thead><tbody>' +
        res.map((r) => '<tr><td class="txt">' + esc(r.label) + '</td><td class="' + (r.response ? "resp" : "none") + '">' + esc(preview(r.response) || "keine Antwort") + '</td><td class="' + (r.interpretation ? "ok" : "none") + '">' + esc(r.interpretation || (r.response ? "unbekannt" : "–")) + "</td><td>" + r.ms + "</td></tr>").join("") + "</tbody></table>";
    }
    s += '<div class="an-sub">Terminal</div><div class="pr-row"><select data-sfmt="' + port + '"><option value="text">Text</option><option value="hex">Hex</option></select>' +
      '<select data-seol="' + port + '"><option value="">ohne Zeilenende</option><option value="\\r">CR</option><option value="\\n" selected>LF</option><option value="\\r\\n">CR LF</option></select>' +
      '<input type="text" class="mono grow" data-sinput="' + port + '" placeholder="Befehl eingeben und Enter drücken"' + (open ? "" : " disabled") + '><button class="btn sm" type="button" data-ssend="' + port + '"' + (open ? "" : " disabled") + ">Senden</button></div>";
    s += '<div class="pr-log" data-log="' + esc(port) + '">' + logHtml(port) + "</div></div></div>";
    return s;
  }

  function hbytes(n) {
    const u = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(1) : n) + " " + u[i];
  }

  function capLabel(c) {
    const names = { fill: "Schreiben", verify: "Zwischenprüfung", probe: "Stichproben schreiben", read: "Stichproben lesen", raw: "Sektor-Stichproben" };
    const name = names[c.phase] || "Schreiben";
    const pct = c.total ? Math.round(c.done / c.total * 100) : 0;
    return name + " … " + hbytes(c.done || 0) + " (" + pct + "%)";
  }

  function capResultHtml(r) {
    if (!r) return "";
    if (r.error) return '<div class="pr-warn">' + esc(r.error) + "</div>";
    if (r.verdict === "stopped") {
      return '<div class="cap-res cap-stop"><b>Abgebrochen – kein Urteil.</b> Bis zum Stopp geprüft: ' + hbytes(r.tested_bytes || r.real_usable_bytes || 0) + ". Für eine Aussage den Test durchlaufen lassen.</div>";
    }
    const fake = r.verdict === "fake";
    let msg;
    if (fake) {
      msg = "<b>Verdacht auf gefälschte Kapazität.</b> Echt nutzbar nur rund <b>" + hbytes(r.real_usable_bytes) + "</b> von getesteten " + hbytes(r.tested_bytes) + "." + (r.wrapped ? " Wrap-around erkannt – die Daten überschreiben sich selbst." : "") +
        (r.real_usable_bytes ? '<div class="cap-fix"><button class="btn sm" id="capFix" type="button" data-bytes="' + r.real_usable_bytes + '">Auf echte Größe kappen</button><span>Legt eine Partition nur über die echten ' + hbytes(r.real_usable_bytes) + " an (wie f3fix) – löscht den Stick, macht ihn aber sicher nutzbar. Ändert nicht, was der Controller meldet.</span></div>" : "");
    } else if (r.verdict === "ok") {
      msg = "<b>Keine Auffälligkeiten.</b> Der gesamte freie Platz (" + hbytes(r.tested_bytes) + ") ließ sich schreiben und fehlerfrei zurücklesen.";
    } else {
      msg = "<b>Soweit getestet in Ordnung.</b> " + hbytes(r.tested_bytes) + " fehlerfrei geschrieben und zurückgelesen. Für ein endgültiges Urteil den freien Platz ganz füllen (Limit auf „freien Platz füllen“).";
    }
    return '<div class="cap-res ' + (fake ? "cap-bad" : "cap-good") + '">' + msg + "</div>";
  }

  function matchedVols(d) {
    if (!P.vols || !d) return [];
    const inst = (d.instance || "").toUpperCase();
    if (inst) {
      const byInst = P.vols.filter((v) => v.instance && v.instance.toUpperCase() === inst);
      if (byInst.length) return byInst;
    }
    return [];
  }

  function volInq(v) {
    const p = [v.inqVendor, v.inqProduct].filter(Boolean).join(" ");
    const bits = [];
    if (p) bits.push(esc(p));
    if (v.inqRevision) bits.push("Rev. " + esc(v.inqRevision));
    if (v.inqSerial) bits.push("S/N " + esc(v.inqSerial));
    return bits.join(" · ");
  }

  function driveIdentity(d) {
    const mine = matchedVols(d);
    if (!mine.length) return "";
    return '<div class="cap-id"><svg viewBox="0 0 20 20"><rect x="2.5" y="5" width="15" height="10" rx="2"/><circle cx="14" cy="10" r="1.2"/></svg><span>Dieses Gerät ist ' +
      mine.map((v) => "<b>Laufwerk " + esc(v.letter) + ":</b> " + (v.label ? esc(v.label) : "ohne Namen") + " · " + hbytes(v.total) + (v.fs ? " · " + esc(v.fs) : "") + (volInq(v) ? '<br><span class="cap-inq">' + volInq(v) + "</span>" : "")).join(" und ") + "</span></div>";
  }

  function volChip(v, own) {
    return '<button class="cap-vol' + (own ? " own" : "") + '" type="button" data-vol="' + esc(v.root) + '"><b>' + esc(v.letter) + ":</b> " +
      (v.label ? esc(v.label) : "ohne Namen") + "<span>" + hbytes(v.total) + (v.fs ? " · " + esc(v.fs) : "") + (v.usb ? " · USB" : v.removable ? " · Wechsel" : "") + "</span></button>";
  }

  function volumeChips(d) {
    const reload = '<button class="btn ghost icon sm" id="capVolReload" type="button" title="Neu suchen"><svg viewBox="0 0 20 20"><path d="M15.5 9.5A5.5 5.5 0 1 1 13.8 5.6M15.5 3.5v3.2h-3.2"/></svg></button>';
    if (P.vols === null) return '<div class="cap-vols"><span class="hint">Laufwerke werden gesucht …</span></div>';
    if (!P.vols.length) return '<div class="cap-vols"><span class="hint">Keine Wechsel-/USB-Laufwerke gefunden – Pfad unten eintippen.</span>' + reload + "</div>";
    const mine = matchedVols(d);
    const others = P.vols.filter((v) => !mine.includes(v));
    let h = "";
    if (mine.length) h += '<div class="cap-vol-grp"><label>Zu diesem Gerät</label>' + mine.map((v) => volChip(v, true)).join("") + "</div>";
    h += '<div class="cap-vol-grp"><label>' + (mine.length ? "Andere Laufwerke" : "Laufwerk wählen") + "</label>" + others.map((v) => volChip(v, false)).join("") + reload + "</div>";
    return '<div class="cap-vols">' + h + "</div>";
  }

  async function loadVolumes() {
    try {
      const r = await U.api("/api/probe/storage");
      P.vols = r.volumes || [];
    } catch {
      P.vols = [];
    }
    if (U.S.tab === "probe") { renderList(); renderMain(); }
  }

  function isStorageDev(d, info) {
    return /massen|storage|disk|speicher|scsi|bulk-only/i.test((d.name || "") + " " + (((info && info.capabilities) || []).join(" ")));
  }

  function mptoolBtn(d) {
    return '<button class="btn sm" id="capMptool" type="button" data-vid="' + (d.vid || 0) + '" data-pid="' + (d.pid || 0) + '" title="iFlash-Datenbank mit VID/PID öffnen – zeigt Controller-Chip und passendes MPTool"><svg viewBox="0 0 20 20" style="width:13px;height:13px;fill:none;stroke:currentColor;stroke-width:1.8;vertical-align:-2px;margin-right:5px"><circle cx="9" cy="9" r="5.5"/><path d="M13.2 13.2 17 17"/></svg>Controller / MPTool suchen</button>';
  }

  function capacityCard(d) {
    if (P.vols === null && !P.volsLoading) { P.volsLoading = true; loadVolumes().finally(() => { P.volsLoading = false; }); }
    const c = P.cap || (P.cap = {});
    if (!c.running && c.dev !== (d && d.id)) {
      const mine = matchedVols(d);
      c.dev = d && d.id;
      c.path = mine.length ? mine[0].root : (c.path || "");
    }
    const running = !!c.running;
    const pct = c.total ? Math.min(100, c.done / c.total * 100) : 0;
    const mode = c.mode || "thorough";
    const limits = [[0, "freien Platz füllen"], [1024, "1 GB"], [4096, "4 GB"], [16384, "16 GB"], [65536, "64 GB"]];
    const ckpts = [[4, "4 GB"], [8, "8 GB"], [16, "16 GB"], [32, "32 GB"]];
    const opt = (list, cur) => list.map(([v, l]) => '<option value="' + v + '"' + (cur === v ? " selected" : "") + ">" + l + "</option>").join("");
    return '<div class="card"><div class="card-head"><h3>Fake-Kapazität prüfen</h3><span class="hint">echte nutzbare Größe messen</span></div><div class="pr-section">' +
      driveIdentity(d) +
      '<div class="cap-modes cap-modes-3"><label class="cap-mode' + (mode === "thorough" ? " on" : "") + '"><input type="radio" name="capMode" value="thorough"' + (mode === "thorough" ? " checked" : "") + "><b>Gründlich</b><span>schreibt &amp; liest zurück, prüft in Abständen, bricht beim ersten Fehler ab</span></label>" +
      '<label class="cap-mode' + (mode === "fast" ? " on" : "") + '"><input type="radio" name="capMode" value="fast"' + (mode === "fast" ? " checked" : "") + "><b>Schnell</b><span>Stichproben über Datei, kein Vollschreiben – nur NTFS</span></label>" +
      '<label class="cap-mode' + (mode === "raw" ? " on" : "") + '"><input type="radio" name="capMode" value="raw"' + (mode === "raw" ? " checked" : "") + "><b>Schnell (roh)</b><span>Stichproben direkt auf den Datenträger – auch FAT/exFAT, braucht Admin</span></label></div>" +
      (mode === "raw"
        ? '<div class="pr-warn cap-warn-raw">Roh-Modus: schreibt <b>direkt in Sektoren</b> am Dateisystem vorbei (wie ValiDrive/f3probe). USB Lens sichert jeden angefassten Sektor vorher und schreibt ihn danach zurück, und sperrt das Laufwerk währenddessen – trotzdem nur bei USB-/Wechseldatenträgern, am besten an einem <b>leeren</b> Stick testen. Braucht Administratorrechte.</div>'
        : '<div class="pr-warn">Schreibt Prüfdaten in den <b>freien</b> Speicher und liest sie zurück. Vorhandene Dateien bleiben erhalten, aber sichere vorher wichtige Daten. Geprüft wird das Laufwerk, dessen Buchstabe unten steht.</div>') +
      volumeChips(d) +
      '<div class="cap-row"><input type="text" id="capPath" class="inp" placeholder="Laufwerk/Ordner, z. B. E:\\" value="' + esc(c.path || "") + '">' +
      '<select id="capLimit" class="inp" title="Testumfang">' + opt(limits, c.limit || 0) + "</select>" +
      '<select id="capCkpt" class="inp' + (mode !== "thorough" ? " hidden" : "") + '" title="Zwischenprüfung alle…">' + opt(ckpts, c.ckpt || 16) + "</select>" +
      '<button class="btn" id="capStart" type="button"' + (running ? ' style="display:none"' : "") + ">Prüfen</button>" +
      '<button class="btn ghost" id="capStop" type="button"' + (running ? "" : ' style="display:none"') + ">Stopp</button></div>" +
      '<div class="cap-hint">Gründlich: bricht ab, sobald ein Abschnitt fehlschlägt – ein 1-TB-Fake mit echten 64 GB ist nach rund einer Zwischenprüfung entlarvt, ohne 1 TB zu schreiben.</div>' +
      '<div class="cap-prog' + (running ? " run" : " hidden") + '" id="capProg"><div class="cap-bar"><i id="capBar" style="width:' + pct + '%"></i></div><span id="capPct">' + capLabel(c) + "</span></div>" +
      '<div id="capResult">' + capResultHtml(c.result) + "</div>" +
      "</div></div>";
  }

  async function startCap() {
    const path = $("capPath").value.trim();
    const limit = +$("capLimit").value;
    const ckpt = +$("capCkpt").value;
    const mode = (document.querySelector('input[name="capMode"]:checked') || {}).value || "thorough";
    if (!path) { U.toast("Bitte Laufwerk oder Ordner angeben.", true); return; }
    if (mode === "raw") {
      const v = (P.vols || []).find((x) => x.root === path || x.letter + ":" === path.replace(/\\$/, ""));
      const what = v ? (v.letter + ": " + (v.label || "ohne Namen") + " · " + hbytes(v.total)) : path;
      if (!window.confirm("Roh-Modus: direkt auf den Datenträger schreiben (Sektoren werden gesichert und zurückgeschrieben).\n\nGeprüft wird: " + what + "\n\nSicher? Nur fortfahren, wenn das wirklich der richtige, Wechsel-/USB-Datenträger ist.")) return;
    }
    P.cap = { running: true, phase: mode === "thorough" ? "fill" : (mode === "raw" ? "raw" : "probe"), done: 0, total: 0, result: null, path, limit, ckpt, mode };
    renderMain();
    try {
      await post("/api/probe/capacity/start", { path, limitMB: limit, mode, checkpointGB: ckpt });
    } catch (ex) {
      P.cap.running = false;
      P.cap.result = { error: ex.message };
      renderMain();
    }
  }

  async function stopCap() {
    try { await post("/api/probe/capacity/stop", {}); } catch (ex) { U.toast(ex.message, true); }
  }

  async function mptoolSearch(vid, pid) {
    try {
      const r = await U.api("/api/probe/mptool?vid=" + vid + "&pid=" + pid);
      if (r.opened) {
        U.toast("iFlash-Datenbank im Browser geöffnet.");
      } else if (r.url) {
        window.open(r.url, "_blank", "noopener");
      }
    } catch (ex) {
      U.toast(ex.message, true);
    }
  }

  async function capFix(bytes) {
    const path = (P.cap && P.cap.path) || "";
    if (!path || !bytes) return;
    if (!window.confirm("Das LÖSCHT den gesamten Datenträger " + path + " und legt eine neue Partition über ~" + hbytes(bytes) + " an.\n\nAlle Daten darauf gehen verloren. Fortfahren?")) return;
    try {
      const r = await post("/api/probe/capacity/cap", { path, sizeBytes: bytes });
      if (r.ok) {
        U.toast("Fertig: Partition über ~" + hbytes(bytes) + " angelegt.");
        P.vols = null;
        renderMain();
      } else {
        U.toast(r.error || "Kappen fehlgeschlagen.", true);
      }
    } catch (ex) {
      U.toast(ex.message, true);
    }
  }

  function renderMain() {
    const box = $("prMain");
    if (P.available === false) {
      box.innerHTML = '<div class="pr-empty"><b>Nur unter Windows</b>' + esc(P.reason || "") + "</div>";
      return;
    }
    if (!P.sel) {
      box.innerHTML = '<div class="pr-empty"><b>Ein angeschlossenes Gerät abfragen</b>Links ein Gerät wählen. USB Lens liest alle Deskriptoren direkt vom Gerät, zeigt, welche Schnittstellen und Reports es anbietet, und kann bei HID- und seriellen Geräten Standard-Abfragen senden. Bekannte Geräte wie HID-Relaisplatinen lassen sich direkt bedienen.</div>';
      return;
    }
    const d = P.devices.find((x) => x.id === P.sel) || {};
    let h = '<div class="card"><div class="pr-head"><div class="t"><b>' + esc((P.info && P.info.product) || d.name || "USB-Gerät") + "</b><span>" +
      hex4(d.vid || 0) + ":" + hex4(d.pid || 0) + (d.vendor ? " · " + esc(d.vendor) : "") + ((P.info && P.info.manufacturer) ? " · " + esc(P.info.manufacturer) : "") +
      " · " + esc(d.speed || "") + " · Port " + d.port + ", Adresse " + d.address + ((P.info && P.info.serial) ? " · S/N " + esc(P.info.serial) : "") +
      '</span></div><div class="pr-head-actions">' + (isStorageDev(d, P.info) ? mptoolBtn(d) : "") + '<button class="btn sm" type="button" id="prReload">Erneut abfragen</button></div></div></div>';
    if (P.loading) {
      box.innerHTML = h + '<div class="pr-empty">Gerät wird abgefragt …</div>';
      return;
    }
    const info = P.info;
    if (!info) { box.innerHTML = h; return; }
    if (info.error) {
      box.innerHTML = h + '<div class="pr-warn">' + esc(info.error) + "</div>";
      return;
    }
    if ((info.hid || []).length || (info.serial || []).length) {
      h += '<div class="pr-warn">Die Knöpfe unten senden Befehle an das echte Gerät. Die Standard-Abfragen lesen nur; Schalt- und Sendebefehle lösen echte Aktionen aus.</div>';
    }
    const k = info.known;
    if (k) {
      h += '<div class="card"><div class="card-head"><h3>Erkannt: ' + esc(k.name) + '</h3></div><div class="pr-section"><div class="hint">' + esc(k.info) + "</div>";
      if (k.kind === "hid_relay" && info.hid && info.hid[0]) h += relayHtml(k, info.hid[0].path);
      h += "</div></div>";
    }
    h += '<div class="card"><div class="card-head"><h3>Was das Gerät kann</h3></div><div class="pr-caps">' + (info.capabilities.length ? info.capabilities.map((c) => "<div>" + esc(c) + "</div>").join("") : "<div>Keine Interfaces gelesen.</div>") + "</div>";
    for (const i of info.interfaces) {
      if (!i.hid || !i.hid.fields) continue;
      h += '<div class="pr-section"><div class="an-sub">HID-Reports von Interface ' + i.number + (i.hid.collections.length ? " · " + esc(i.hid.collections.join(", ")) : "") + "</div>" +
        '<table class="pr-table"><thead><tr><th>Typ</th><th>Report</th><th>Inhalt</th><th>Größe</th><th>Wertebereich</th></tr></thead><tbody>' +
        i.hid.fields.map((f) => '<tr><td class="txt">' + ({ input: "Input", output: "Output", feature: "Feature" }[f.type]) + "</td><td>" + (i.hid.hasIds ? f.reportId : "–") + '</td><td class="txt">' + esc(f.name) + "</td><td>" + f.count + " × " + f.bits + " Bit</td><td>" + esc(f.range) + "</td></tr>").join("") + "</tbody></table></div>";
    }
    if (info.errors.length) h += '<div class="pr-section"><div class="hint">' + info.errors.map(esc).join("<br>") + "</div></div>";
    h += "</div>";
    (info.hid || []).forEach((x, n) => { h += hidCard(x, n); });
    (info.serial || []).forEach((sp) => { h += serialCard(sp); });
    if (/massen|storage|disk|speicher|scsi|bulk-only/i.test((d.name || "") + " " + ((info.capabilities || []).join(" ")))) h += capacityCard(d);
    h += '<div class="card"><details class="pr-desc"><summary>Alle Deskriptoren</summary><div class="pr-section">' +
      info.groups.map((g) => '<div class="an-sub">' + esc(g.title) + '</div><div class="pr-kv">' + g.fields.map(([a, b]) => "<span>" + esc(a) + "</span><span>" + esc(b) + "</span>").join("") + "</div>" + (g.hex ? '<div class="pr-hex">' + hexb(g.hex) + "</div>" : "")).join("") +
      "</div></details></div>";
    box.innerHTML = h;
  }

  function refreshLogs() {
    document.querySelectorAll("[data-log]").forEach((el) => {
      const atBottom = el.scrollTop + el.clientHeight >= el.scrollHeight - 20;
      el.innerHTML = logHtml(el.dataset.log);
      if (atBottom) el.scrollTop = el.scrollHeight;
    });
  }

  async function relayStatus() {
    const k = P.info.known;
    const hp = P.info.hid[0];
    try {
      const r = await post("/api/probe/hid/feature-get", { path: hp.path, reportId: 0, length: Math.max(9, hp.featureLength || 9) });
      const b = U.hexToBytes(r.hex);
      const body = b.length >= 9 ? b.subarray(1) : b;
      P.relay = {
        serial: Array.from(body.subarray(0, 5), (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : "")).join(""),
        relays: Array.from({ length: k.channels }, (_, i) => !!(body[7] & (1 << i))),
        raw: hexb(r.hex),
      };
    } catch (e) {
      U.toast(e.message, true);
    }
    renderMain();
  }

  async function onClick(e) {
    const t = e.target;
    if (t.closest("#prReload")) { select(P.sel); return; }
    if (t.closest("#capStart")) { startCap(); return; }
    if (t.closest("#capStop")) { stopCap(); return; }
    if (t.closest("#capVolReload")) { P.vols = null; renderMain(); return; }
    const fix = t.closest("#capFix");
    if (fix) { capFix(+fix.dataset.bytes); return; }
    const mp = t.closest("#capMptool");
    if (mp) { mptoolSearch(+mp.dataset.vid, +mp.dataset.pid); return; }
    const vol = t.closest("[data-vol]");
    if (vol) {
      P.cap = Object.assign(P.cap || {}, { path: vol.dataset.vol });
      const inp = $("capPath");
      if (inp) inp.value = vol.dataset.vol;
      return;
    }
    const rb = t.closest("[data-relay]");
    const ra = t.closest("[data-relayall]");
    if (rb || ra) {
      const hp = P.info.hid[0];
      const cmd = rb ? (rb.dataset.on === "1" ? "FF" : "FD") + " " + (+rb.dataset.relay).toString(16).padStart(2, "0") : ra.dataset.relayall === "1" ? "FE 00" : "FC 00";
      try {
        await post("/api/probe/hid/feature-set", { path: hp.path, data: "00 " + cmd, length: Math.max(9, hp.featureLength || 9) });
      } catch (ex) {
        U.toast(ex.message, true);
      }
      relayStatus();
      return;
    }
    if (t.closest("[data-relaystatus]")) { relayStatus(); return; }
    const hb = t.closest("[data-hid]");
    if (hb) {
      try {
        await post("/api/probe/hid/" + hb.dataset.hid, { path: hb.dataset.path, reportId: +hb.dataset.rid, length: +hb.dataset.len });
      } catch (ex) {
        U.toast(ex.message, true);
      }
      return;
    }
    const hs = t.closest("[data-hidsend]");
    if (hs) {
      const path = hs.dataset.path;
      const type = document.querySelector('[data-sendtype][data-path="' + CSS.escape(path) + '"]').value;
      const data = document.querySelector('[data-senddata][data-path="' + CSS.escape(path) + '"]').value;
      try {
        await post("/api/probe/hid/" + type, { path, data, length: type === "output" ? +hs.dataset.out : +hs.dataset.feat });
      } catch (ex) {
        U.toast(ex.message, true);
      }
      return;
    }
    const so = t.closest("[data-sopen]");
    if (so) {
      const port = so.dataset.sopen;
      const baud = +document.querySelector('[data-baud="' + port + '"]').value;
      P.baud = P.baud || {};
      P.baud[port] = baud;
      try {
        await post("/api/probe/serial/open", { port, baud });
        P.open[port] = true;
      } catch (ex) {
        U.toast(ex.message, true);
      }
      renderMain();
      return;
    }
    const sc = t.closest("[data-sclose]");
    if (sc) {
      await post("/api/probe/serial/close", { port: sc.dataset.sclose }).catch(() => {});
      delete P.open[sc.dataset.sclose];
      renderMain();
      return;
    }
    const sr = t.closest("[data-srun]");
    if (sr) {
      const port = sr.dataset.srun;
      const ids = [...document.querySelectorAll("[data-q]:checked")].map((x) => x.dataset.q);
      const info = document.querySelector('[data-sruninfo="' + port + '"]');
      sr.disabled = true;
      info.textContent = ids.length + " Abfragen laufen …";
      try {
        const r = await post("/api/probe/serial/run", { port, ids });
        P.results = P.results || {};
        P.results[port] = r.results;
      } catch (ex) {
        U.toast(ex.message, true);
      }
      renderMain();
      return;
    }
    const ss = t.closest("[data-ssend]");
    if (ss) sendSerial(ss.dataset.ssend);
  }

  async function sendSerial(port) {
    const inp = document.querySelector('[data-sinput="' + port + '"]');
    const fmt = document.querySelector('[data-sfmt="' + port + '"]').value;
    const eol = document.querySelector('[data-seol="' + port + '"]').value;
    if (!inp.value) return;
    const data = fmt === "text" ? inp.value.replace(/\\/g, "\\\\").replace(/\$/g, "\\$").replace(/\{/g, "\\{") + eol : inp.value;
    try {
      await post("/api/probe/serial/send", { port, format: fmt, data });
      inp.value = "";
    } catch (ex) {
      U.toast(ex.message, true);
    }
  }

  async function onChange(e) {
    const t = e.target;
    if (t.matches("[data-hidlisten]")) {
      try {
        await post("/api/probe/hid/listen", { path: t.dataset.path, length: +t.dataset.len, on: t.checked });
        if (t.checked) P.listen[t.dataset.path] = true; else delete P.listen[t.dataset.path];
      } catch (ex) {
        t.checked = false;
        U.toast(ex.message, true);
      }
    }
    if (t.matches("[data-dtr]")) post("/api/probe/serial/lines", { port: t.dataset.dtr, dtr: t.checked }).catch((x) => U.toast(x.message, true));
    if (t.matches("[data-rts]")) post("/api/probe/serial/lines", { port: t.dataset.rts, rts: t.checked }).catch((x) => U.toast(x.message, true));
    if (t.id === "capPath") P.cap = Object.assign(P.cap || {}, { path: t.value });
    if (t.matches('input[name="capMode"]')) {
      P.cap = Object.assign(P.cap || {}, { mode: t.value });
      renderMain();
    }
  }

  function wire() {
    $("prRefresh").addEventListener("click", loadDevices);
    $("prSearch").addEventListener("input", (e) => { P.q = e.target.value; renderList(); });
    $("prHubs").addEventListener("change", renderList);
    $("prList").addEventListener("click", (e) => { const d = e.target.closest(".pr-dev"); if (d) select(d.dataset.id); });
    $("prMain").addEventListener("click", onClick);
    $("prMain").addEventListener("change", onChange);
    $("prMain").addEventListener("keydown", (e) => {
      if (e.key === "Enter" && e.target.matches("[data-sinput]")) { e.preventDefault(); sendSerial(e.target.dataset.sinput); }
    });
  }

  window.ULProbe = {
    async show() {
      if (!P.queries) {
        try { P.queries = await U.api("/api/probe/serial/queries"); } catch { P.queries = { items: [], defaults: [] }; }
      }
      if (P.available === null) loadDevices();
      if (P.vols === null && !P.volsLoading) { P.volsLoading = true; loadVolumes().finally(() => { P.volsLoading = false; }); }
    },
    onEvents(items) {
      for (const e of items) {
        const key = e.kind === "hid" ? e.path : e.port;
        (P.logs[key] = P.logs[key] || []).push(e);
        if (P.logs[key].length > 1000) P.logs[key].splice(0, 500);
      }
      if (U.S.tab === "probe") refreshLogs();
    },
    onCapacity(m) {
      P.cap = P.cap || { running: true };
      if (m.phase === "done") {
        P.cap.running = false;
        P.cap.phase = "done";
        P.cap.result = m.result;
        if (m.result && m.result.mode) P.cap.mode = m.result.mode;
        if (U.S.tab === "probe") renderMain();
        return;
      }
      P.cap.running = true;
      P.cap.phase = m.phase;
      P.cap.done = m.done;
      P.cap.total = m.total;
      const bar = $("capBar");
      const pct = $("capPct");
      if (bar && pct && m.total) {
        bar.style.width = Math.min(100, m.done / m.total * 100) + "%";
        pct.textContent = capLabel(P.cap);
      } else if (U.S.tab === "probe") {
        renderMain();
      }
    },
  };

  wire();
})();
