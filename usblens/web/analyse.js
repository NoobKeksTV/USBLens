(() => {
  "use strict";

  const U = window.UL;
  const $ = (id) => document.getElementById(id);
  const esc = U.esc;
  const A = { data: null, sel: { out: 0, in: 0 }, loading: false };

  const hexb = (h) => (h.match(/../g) || []).join(" ").toUpperCase();

  function show(hex) {
    const b = U.hexToBytes(hex);
    if (!b.length) return "";
    if (U.isText(b)) {
      return U.decodeBytes(b).replace(/\r/g, "\\r").replace(/\n/g, "\\n").replace(/\t/g, "\\t").replace(/[\u0000-\u001f\u007f]/g, (c) => "\\x" + c.charCodeAt(0).toString(16).padStart(2, "0").toUpperCase());
    }
    return hexb(hex);
  }

  function fillDevices() {
    const sel = $("anDevice");
    const keys = new Set();
    for (const p of U.S.pk) keys.add(p.b + "." + p.d);
    const list = [...keys].sort();
    const cur = sel.value || U.S.filter.dev || A.lastDev || list[0] || "";
    sel.innerHTML = list.length ? list.map((k) => '<option value="' + k + '"' + (k === cur ? " selected" : "") + ">" + esc(U.devLabel(k)) + " · " + k + "</option>").join("") : '<option value="">Keine Daten</option>';
  }

  function fillEndpoints(eps) {
    const sel = $("anEp");
    const cur = sel.value;
    sel.innerHTML = '<option value="">Alle</option>' + (eps || []).map(([e, c]) => '<option value="' + e + '"' + (String(e) === cur ? " selected" : "") + ">EP " + U.epLabel(e) + " · " + U.fmtNum(c) + "</option>").join("");
  }

  async function run() {
    const dev = $("anDevice").value;
    const box = $("analyse");
    if (!dev) {
      box.innerHTML = '<div class="an-empty"><b>Noch keine Daten</b>Zeichne zuerst die Kommunikation eines Geräts auf. Die Analyse sucht dann in den Bulk- und Interrupt-Daten nach Struktur: Start- und Endbytes, Längenfelder, Prüfsummen, Befehlsgruppen und welche Antwort auf welche Anfrage folgt.</div>';
      return;
    }
    A.lastDev = dev;
    const q = new URLSearchParams({ dev });
    if ($("anEp").value !== "") q.set("ep", $("anEp").value);
    if ($("anTerm").value) q.set("term", $("anTerm").value);
    box.innerHTML = '<div class="an-empty">Analysiere …</div>';
    try {
      A.data = await U.api("/api/analyze?" + q);
    } catch (e) {
      box.innerHTML = '<div class="an-empty">' + esc(e.message) + "</div>";
      return;
    }
    A.sel = { out: 0, in: 0 };
    fillEndpoints(A.data.endpoints);
    render();
  }

  function matrixHtml(mx, dirData) {
    if (!mx || !mx.rows.length) return "";
    const width = mx.cols.length;
    const ck = new Set();
    const ln = new Set();
    for (const c of dirData.checks || []) {
      const marker = c;
      mx.rows.forEach((r) => {
        const len = r.length / 2;
        for (let k = 0; k < marker.width; k++) ck.add(len - marker.endSkip - marker.width + k);
      });
      break;
    }
    for (const l of dirData.lengthFields || []) {
      for (let k = 0; k < l.width; k++) ln.add(l.pos + k);
      break;
    }
    const fixedLen = new Set(mx.rows.map((r) => r.length)).size === 1;
    let h = '<div class="mx"><table><thead><tr>';
    for (let k = 0; k < width; k++) h += '<th class="' + (fixedLen && ck.has(k) ? "ck" : ln.has(k) ? "ln" : "") + '" title="' + esc(mx.cols[k].distinct + " verschiedene Werte" + (mx.cols[k].kind !== "var" ? ": " + mx.cols[k].top.join(", ") : "")) + '">' + k + "</th>";
    h += "<th></th></tr></thead><tbody>";
    for (const r of mx.rows) {
      const bytes = U.hexToBytes(r);
      h += "<tr>";
      for (let k = 0; k < width; k++) {
        if (k >= bytes.length) { h += "<td></td>"; continue; }
        const isCk = ck.has(k) && (fixedLen || k >= bytes.length - ((dirData.checks[0] || {}).width || 0) - ((dirData.checks[0] || {}).endSkip || 0));
        const cls = (isCk ? "ck " : ln.has(k) ? "ln " : "") + mx.cols[k].kind;
        h += '<td class="' + cls + '">' + bytes[k].toString(16).padStart(2, "0").toUpperCase() + "</td>";
      }
      h += '<td class="asc">' + esc(Array.from(bytes, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : "·")).join("")) + "</td></tr>";
    }
    h += "</tbody></table></div>";
    h += '<div class="mx-legend"><span class="l1">immer gleich</span><span class="l2">wenige Werte</span><span class="l3">variabel</span>' + (ck.size ? '<span class="l4">Prüfsumme</span>' : "") + (ln.size ? '<span class="l5">Längenfeld</span>' : "") + "</div>";
    return h;
  }

  function dirCard(key, d) {
    const title = key === "out" ? "Host → Gerät" : "Gerät → Host";
    if (!d) {
      return '<div class="card"><div class="an-head ' + key + '"><b>' + title + "</b><span>keine Daten</span></div></div>";
    }
    let h = '<div class="card"><div class="an-head ' + key + '"><b>' + title + "</b><span>" + U.fmtNum(d.count) + " Nachrichten · " + U.fmtBytes(d.bytes) + "</span></div><div class=\"an-body\">";
    h += d.findings.length ? d.findings.map((f) => '<div class="finding ' + f.kind + '"><i></i><span>' + esc(f.text) + "</span></div>").join("") : '<div class="finding"><i></i><span>Keine eindeutige Struktur gefunden.</span></div>';
    h += '<div class="an-sub">Längen</div><div class="an-lens">' + d.lengths.map(([l, c]) => "<span>" + l + " B × " + U.fmtNum(c) + "</span>").join("") + "</div>";
    h += '<div class="an-sub">Nachrichtengruppen' + (d.isText ? " (nach Befehlswort)" : d.lead ? " (nach Byte " + d.lead + ")" : " (nach erstem Byte)") + "</div>";
    h += '<div class="an-groups">' + d.groups.slice(0, 30).map((g, i) =>
      '<div class="an-group' + (A.sel[key] === i ? " on" : "") + '" data-dir="' + key + '" data-g="' + i + '">' +
      '<code class="k">' + esc(g.text ? g.key : hexb(g.key)) + '</code><span class="c">' + U.fmtNum(g.count) + "×</span>" +
      '<span class="l">' + g.lengths.map(([l]) => l).join("/") + " B</span>" +
      '<code class="e" title="' + esc(show(g.example)) + '">' + esc(show(g.example)) + "</code></div>").join("") + "</div>";
    const g = d.groups[A.sel[key]];
    if (g) {
      h += '<div class="an-sub">Bytes der Gruppe ' + esc(g.text ? g.key : hexb(g.key)) + " – Spalten zeigen, was sich ändert</div>";
      h += matrixHtml(g.matrix, d);
    }
    h += "</div></div>";
    return h;
  }

  const KIND_LABEL = { time: "Zeit", counter: "Zähler", random: "Zufall", value: "Wert", echo: "Echo", xor: "XOR-Schlüssel", add: "Addition", check: "Prüfsumme", crypto: "Kryptografie", fixed: "unabhängig" };

  function hintHtml(hint) {
    return hint ? '<code class="dyn-hint" title="Platzhalter für die Emulator-Antwort – Klick kopiert">' + esc(hint) + "</code>" : "";
  }

  function dynCard(dy) {
    if (!dy) return "";
    const groups = (dy.fields || []).filter((g) => g.fields.length);
    const stat = (dy.fields || []).filter((g) => !g.fields.length && g.latency);
    const ch = dy.challenges || [];
    if (!groups.length && !ch.length && !stat.length) return "";
    const crypto = ch.some((c) => c.kind === "crypto") || groups.some((g) => g.fields.some((f) => f.kind === "random"));
    const timed = groups.some((g) => g.fields.some((f) => f.kind === "time"));
    let h = '<div class="card"><div class="card-head"><h3>Zeit, Zähler &amp; Challenge-Response</h3><span class="hint">Antworten auf gleiche Anfragen im Vergleich</span></div><div class="an-body">';
    if (crypto) h += '<div class="dyn-alert warn"><b>Hinweis auf Challenge-Response oder Verschlüsselung.</b> Teile der Antworten lassen sich nicht aus der Anfrage berechnen. Der Emulator kann solche Antworten nur für bereits aufgezeichnete Anfragen wiedergeben – für neue Challenges bräuchte es den Algorithmus bzw. Schlüssel.</div>';
    else if (timed) h += '<div class="dyn-alert">Die Antworten enthalten Zeitwerte. Mit den vorgeschlagenen Platzhaltern erzeugt der Emulator sie live mit der aktuellen Uhrzeit.</div>';
    for (const c of ch) {
      h += '<div class="dyn-group"><div class="dyn-head"><span class="dyn-badge k-' + c.kind + '">' + (KIND_LABEL[c.kind] || c.kind) + '</span><b>' + esc(c.title) + '</b><span class="hint">' + c.count + "× · " + (c.direction === "device" ? "Gerät fragt, Host antwortet" : "Host fragt, Gerät antwortet") + '</span><a data-jump="' + c.first + '">ansehen</a></div><div class="dyn-row"><span>' + esc(c.text) + "</span>" + hintHtml(c.hint) + "</div></div>";
    }
    for (const g of groups) {
      h += '<div class="dyn-group"><div class="dyn-head"><b>' + esc(g.title) + '</b><span class="hint">' + g.count + "× gefragt" + (g.latency ? " · Antwort nach " + esc(g.latency) : "") + '</span><a data-jump="' + g.first + '">ansehen</a></div>';
      for (const f of g.fields) h += '<div class="dyn-row"><span class="dyn-badge k-' + f.kind + '">' + (KIND_LABEL[f.kind] || f.kind) + "</span><span>" + esc(f.text) + "</span>" + hintHtml(f.hint) + "</div>";
      h += "</div>";
    }
    if (stat.length) {
      h += '<div class="an-sub">Antwortzeiten (Antwort immer gleich)</div><div class="dyn-lat">' + stat.slice(0, 40).map((g) => "<span><code>" + esc(g.title) + "</code> " + esc(g.latency) + "</span>").join("") + "</div>";
    }
    h += "</div></div>";
    return h;
  }

  function memAscii(hex) {
    return Array.from(U.hexToBytes(hex), (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : "·")).join("");
  }

  function memCard(maps) {
    if (!maps || !maps.length) return "";
    let h = "";
    for (const m of maps) {
      const onlyWritten = A.memWritten && A.memWritten[m.bm + "_" + m.req] !== false;
      const rows = onlyWritten ? m.written : m.entries;
      h += '<div class="card"><div class="card-head"><h3>Speicherabbild · Befehl 0x' + m.bm.toString(16).toUpperCase().padStart(2, "0") + "/0x" + m.req.toString(16).toUpperCase().padStart(2, "0") + '</h3><span class="hint">' + esc(m.name) + "</span></div><div class=\"pr-section\">";
      h += '<div class="mem-info">Die Anfrage liefert je <b>' + m.cellSize + " Byte</b>, die Stelle steht in <b>" + m.address + "</b> (Adresse). " +
        U.fmtNum(m.count) + " Adressen von " + m.min + " bis " + m.max + (m.step > 1 ? ", Schrittweite " + m.step : "") + ". " +
        "<b>" + U.fmtNum(m.written.length) + "</b> davon enthalten echte Daten, der Rest liefert den Standardwert <code>" + hexb(m.default) + "</code> (" + memAscii(m.default) + ")." +
        (m.nondeterministic ? ' <span style="color:var(--in)">Achtung: ' + m.nondeterministic + " Adressen antworteten unterschiedlich – dort steckt ein wechselnder Wert (Zähler/Challenge).</span>" : "") + "</div>";
      if (m.pages.length > 1) {
        h += '<div class="an-sub">Seiten (oberes Adressbyte)</div><div class="mem-pages">' + m.pages.map((p) =>
          '<span class="' + (p.allDefault ? "empty" : "used") + '" title="' + p.count + " Adressen, " + p.distinct + ' versch. Werte">' + p.page + (p.allDefault ? "" : " ●") + "</span>").join("") + "</div>";
      }
      h += '<div class="pr-row"><label class="switch compact"><input type="checkbox" data-memwritten="' + m.bm + "_" + m.req + '"' + (onlyWritten ? " checked" : "") + '><span class="switch-ui"></span><span class="switch-text">Nur belegte Stellen zeigen</span></label><span class="hint">' + U.fmtNum(rows.length) + " Zeilen</span></div>";
      h += '<div class="mem-grid"><table class="pr-table"><thead><tr><th>Adresse</th><th>' + m.cellSize + ' Bytes</th><th>ASCII</th><th></th></tr></thead><tbody>' +
        rows.slice(0, 2000).map((e) => '<tr data-i="' + e.first + '" class="' + (e.default ? "mem-def" : "") + '"><td>' + e.addr + '</td><td>' + hexb(e.hex) + '</td><td class="mem-asc">' + esc(memAscii(e.hex)) + "</td><td>" + (e.default ? '<span class="mem-tag">Standard</span>' : "") + "</td></tr>").join("") +
        "</tbody></table></div>";
      h += "</div></div>";
    }
    return h;
  }

  function cryptoCard(c) {
    if (!c || !c.detected) return "";
    const sig = (c.signals || []).map((s) => "<li>" + esc(s) + "</li>").join("");
    return '<div class="crypto-alert"><div class="crypto-head"><svg viewBox="0 0 20 20"><path d="M10 2l6 3v5c0 3.5-2.5 6.5-6 8-3.5-1.5-6-4.5-6-8V5z"/><path d="M7.5 10l1.8 1.8L13 8"/></svg><div><b>Challenge-Response erkannt</b><span class="crypto-conf">Sicherheit: ' + esc(c.confidence || "mittel") + "</span></div></div>" +
      "<p>" + esc(c.verdict) + "</p>" +
      (sig ? '<ul class="crypto-sig">' + sig + "</ul>" : "") +
      '<div class="crypto-note">Klonen aus Mitschnitten ist hier wirkungslos. Zum Einbinden den echten Chip ansteuern; für ein eigenes Produkt einen selbst provisionierten Chip mit eigenem Schlüssel verwenden.</div></div>';
  }

  function formulaCard(f) {
    if (!f || !(f.items || []).length) return "";
    const rows = f.items.map((it) => {
      const ok = !!it.formula && it.formula !== "konstante Antwort";
      const cls = ok ? "fm-ok" : (it.formula ? "fm-const" : "fm-no");
      const val = it.formula || "nicht herleitbar";
      const det = ok && it.detail ? '<code class="fm-det">' + esc(it.detail) + "</code>" : "";
      return '<tr class="' + cls + '"><td class="fm-lbl">' + esc(it.label) + '</td><td class="fm-val">' + esc(val) + " " + det + "</td></tr>";
    }).join("");
    return '<div class="card"><div class="card-head"><h3>Berechenbarkeit der Antworten</h3><span class="hint">kann der Emulator die Antwort aus der Anfrage rechnen?</span></div><table class="pairs fm-table"><tbody>' + rows + "</tbody></table></div>";
  }

  function render() {
    const d = A.data;
    const box = $("analyse");
    if (!d || (!d.messages && !(d.control || []).length)) {
      box.innerHTML = '<div class="an-empty"><b>Keine Nutzdaten</b>Für dieses Gerät gibt es weder Bulk-/Interrupt-Daten noch Klassen- oder Hersteller-Requests – nur die Standard-Anmeldung.</div>';
      return;
    }
    let h = "";
    h += cryptoCard(d.crypto);
    h += formulaCard(d.formulas);
    if (!d.messages) h += '<div class="card"><div class="an-body"><div class="finding text"><i></i><span>Dieses Gerät tauscht keine Bulk- oder Interrupt-Daten aus. Die gesamte Kommunikation läuft über <b>Control-Requests</b> auf Endpunkt 0 – siehe Tabelle unten.</span></div></div></div>';
    const protos = {};
    for (const p of U.S.pk) if (p.pr && p.b + "." + p.d === $("anDevice").value) protos[p.pr] = (protos[p.pr] || 0) + 1;
    const pk = Object.entries(protos).sort((a, b) => b[1] - a[1]);
    if (pk.length) {
      h += '<div class="card"><div class="card-head"><h3>Erkannte Protokolle</h3></div><div class="an-proto">' + pk.map(([n, c]) => '<span class="ptag p-' + esc(n) + '">' + esc(n) + " · " + U.fmtNum(c) + "</span>").join("") + "</div></div>";
    }
    h += memCard(d.memory);
    h += dynCard(d.dynamics);
    if (d.messages) h += '<div class="an-dirs">' + dirCard("out", d.out) + dirCard("in", d.in) + "</div>";
    if ((d.commands || []).length) {
      const hx = (v, n) => "0x" + v.toString(16).padStart(n, "0").toUpperCase();
      const vals = (v) => v.distinct === 1 ? v.top[0] : v.distinct + " verschiedene" + (v.distinct <= 6 ? ": " + v.top.join(", ") : " (" + v.min + " … " + v.max + ")");
      h += '<div class="card"><div class="card-head"><h3>Control-Befehle zusammengefasst</h3><span class="hint">gleicher Befehl (bmRequestType/bRequest) – wValue/wIndex zusammengefasst</span></div><table class="pairs cmd-table"><thead><tr><th>Befehl</th><th class="n">Anzahl</th><th>wValue</th><th>wIndex</th><th>wLength</th><th>Verhalten</th></tr></thead><tbody>';
      for (const c of d.commands) {
        h += '<tr data-i="' + c.first + '"><td class="q">' + (c.dir === "in" ? "← " : "→ ") + esc(c.name) + '<br><span style="color:var(--faint)">' + hx(c.bm, 2) + " / " + hx(c.req, 2) + " · " + c.type + "</span></td>" +
          '<td class="n">' + U.fmtNum(c.count) + "</td>" +
          "<td>" + esc(vals(c.wValue)) + (c.wValue.pattern ? '<div class="cmd-pat">' + esc(c.wValue.pattern) + "</div>" : "") + "</td>" +
          "<td>" + esc(vals(c.wIndex)) + (c.wIndex.pattern ? '<div class="cmd-pat">' + esc(c.wIndex.pattern) + "</div>" : "") + (c.combined ? '<div class="cmd-pat">wIndex:wValue zusammen: ' + esc(c.combined) + "</div>" : "") + "</td>" +
          "<td>" + c.wLength.join(", ") + "</td>" +
          '<td class="txt">' + c.behaviour.map((b) => "<div>" + esc(b) + "</div>").join("") + (c.hint ? '<div class="cmd-hint">→ ' + esc(c.hint) + "</div>" : "") + "</td></tr>";
      }
      h += "</tbody></table></div>";
    }
    if ((d.control || []).length) {
      const hx = (v, n) => "0x" + v.toString(16).padStart(n, "0").toUpperCase();
      h += '<div class="card"><div class="card-head"><h3>Control-Requests einzeln (mit wValue/wIndex)</h3><span class="hint">' + U.fmtNum(d.control.length) + ' verschiedene · Klick springt zum ersten Vorkommen</span></div><table class="pairs"><thead><tr><th>Request</th><th>wValue / wIndex</th><th>Daten → Gerät</th><th class="n">Anzahl</th><th>Antwort(en)</th></tr></thead><tbody>';
      for (const r of d.control) {
        h += '<tr data-i="' + r.first + '"><td class="q">' + (r.dir === "in" ? "← " : "→ ") + esc(r.name) + '<br><span style="color:var(--faint)">' + hx(r.bm, 2) + " / " + hx(r.req, 2) + " · " + r.type + "</span></td>" +
          "<td>" + hx(r.wValue, 4) + " / " + hx(r.wIndex, 4) + "</td>" +
          '<td class="q">' + esc(show(r.data) || "–") + "</td>" +
          '<td class="n">' + U.fmtNum(r.count) + "</td>" +
          '<td class="a">' + (r.dir === "in" ? r.responses.map(([x, c]) => "<div>" + esc(show(x) || "(leer)") + (r.variants > 1 ? "<small>" + c + "×</small>" : "") + "</div>").join("") : "<div>" + (r.errors ? "Fehler/STALL" : "OK") + "</div>") +
          (r.variants > 1 && r.dir === "in" ? '<span class="var-badge">' + r.variants + " Varianten</span>" : "") + "</td></tr>";
      }
      h += "</tbody></table></div>";
    }
    if (d.pairs.length) {
      h += '<div class="card"><div class="card-head"><h3>Anfrage → Antwort</h3><span class="hint">Klick springt zum ersten Vorkommen</span></div><table class="pairs"><thead><tr><th>Anfrage</th><th class="n">Anzahl</th><th>Antwort(en)</th></tr></thead><tbody>';
      for (const r of d.pairs) {
        h += '<tr data-i="' + r.first + '"><td class="q" title="' + esc(show(r.req)) + '">' + esc(show(r.req)) + (r.variants > 1 ? '<span class="var-badge">' + r.variants + " Varianten</span>" : "") + '</td><td class="n">' + U.fmtNum(r.count) + '</td><td class="a">' +
          (r.responses.length ? r.responses.map(([x, c]) => "<div>" + esc(show(x) || "(keine Antwort)") + (r.variants > 1 ? "<small>" + c + "×</small>" : "") + "</div>").join("") : "<div>(keine Antwort)</div>") + "</td></tr>";
      }
      h += "</tbody></table></div>";
    }
    box.innerHTML = h;
  }

  function wire() {
    $("anRun").addEventListener("click", run);
    $("anDevice").addEventListener("change", () => { $("anEp").value = ""; run(); });
    $("anEp").addEventListener("change", run);
    $("anTerm").addEventListener("change", run);
    $("analyse").addEventListener("click", (e) => {
      const hint = e.target.closest(".dyn-hint");
      if (hint) { U.copy(hint.textContent); return; }
      const j = e.target.closest("[data-jump]");
      if (j) { if (!window.getSelection().isCollapsed) return; U.setTab("packets"); U.setFollow(false); U.select(+j.dataset.jump, true); return; }
      const mw = e.target.closest("[data-memwritten]");
      if (mw) { A.memWritten = A.memWritten || {}; A.memWritten[mw.dataset.memwritten] = mw.checked; render(); return; }
      const g = e.target.closest(".an-group");
      if (g) {
        A.sel[g.dataset.dir] = +g.dataset.g;
        render();
        return;
      }
      const tr = e.target.closest("tr[data-i]");
      if (tr) {
        if (!window.getSelection().isCollapsed) return;
        U.setTab("packets");
        U.setFollow(false);
        U.select(+tr.dataset.i, true);
      }
    });
  }

  window.ULAnalyse = {
    show() {
      fillDevices();
      run();
    },
  };

  wire();
})();
