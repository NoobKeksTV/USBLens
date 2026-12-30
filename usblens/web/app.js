(() => {
  "use strict";

  const ROW = 26;
  const $ = (id) => document.getElementById(id);
  const store = {
    get(k, d) { try { const v = localStorage.getItem("usblens." + k); return v === null ? d : JSON.parse(v); } catch { return d; } },
    set(k, v) { try { localStorage.setItem("usblens." + k, JSON.stringify(v)); } catch {} },
  };

  const S = {
    env: null,
    status: null,
    gen: null,
    pk: [],
    devices: new Map(),
    eps: new Map(),
    view: [],
    sel: -1,
    detail: null,
    hexMode: "payload",
    filter: { q: "", mode: "text", dev: "", ep: "", proto: "", xfer: new Set([0, 1, 2, 3]), dir: "", data: false, errors: false },
    follow: true,
    tab: "packets",
    ifaces: [],
    pick: store.get("pick", {}),
    loading: false,
    rateHist: [],
    setupDismissed: false,
    enc: store.get("enc", "utf-8"),
    collapsed: store.get("collapsed", {}),
  };

  const ENCODINGS = [
    ["utf-8", "UTF-8", "utf-8"],
    ["windows-1252", "Windows-1252", "cp1252"],
    ["iso-8859-15", "ISO-8859-15", "iso8859-15"],
    ["utf-16le", "UTF-16 LE", "utf-16-le"],
    ["ibm866", "CP866", "cp866"],
  ];
  const decoders = {};
  function decodeBytes(bytes) {
    let d = decoders[S.enc];
    if (!d) {
      try { d = decoders[S.enc] = new TextDecoder(S.enc); } catch { d = decoders[S.enc] = new TextDecoder("utf-8"); }
    }
    return d.decode(bytes);
  }

  const TYPE_SHORT = { 0: "ISO", 1: "INT", 2: "CTRL", 3: "BULK" };
  const TYPE_LONG = { 0: "Isochron", 1: "Interrupt", 2: "Control", 3: "Bulk" };

  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function fmtBytes(n) {
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(n < 10240 ? 2 : 1) + " KB";
    if (n < 1073741824) return (n / 1048576).toFixed(2) + " MB";
    return (n / 1073741824).toFixed(2) + " GB";
  }
  const fmtNum = (n) => n.toLocaleString("de-DE");
  const fmtTime = (t) => t.toFixed(6);
  function fmtDelta(d) {
    if (d < 0.001) return "+" + Math.round(d * 1e6) + " µs";
    if (d < 1) return "+" + (d * 1000).toFixed(d < 0.01 ? 2 : d < 0.1 ? 1 : 0) + " ms";
    return "+" + d.toFixed(d < 10 ? 2 : 1) + " s";
  }
  function fmtGap(d) {
    if (d < 60) return "+" + d.toFixed(2) + " s";
    const m = Math.floor(d / 60);
    return "+" + m + " min " + Math.round(d - m * 60) + " s";
  }
  function hexToBytes(h) {
    const out = new Uint8Array(h.length >> 1);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }
  const epNorm = (p) => (p.x === 2 ? 0 : p.e);
  const epLabel = (e) => (e === 0 ? "0" : (e & 15) + (e & 128 ? " IN" : " OUT"));
  const devKey = (p) => p.b + "." + p.d;
  function devLabel(key) {
    const d = S.devices.get(key);
    return d ? d.label : "Gerät " + key.split(".")[1];
  }
  function asciiOf(p) {
    if (p._a === undefined) {
      let s = "";
      for (let i = 0; i < p.h.length; i += 2) {
        const b = parseInt(p.h.substr(i, 2), 16);
        s += b >= 32 && b < 127 ? String.fromCharCode(b) : " ";
      }
      p._a = s.toLowerCase();
    }
    return p._a;
  }

  let toastTimer;
  function toast(msg, err) {
    const t = $("toast");
    t.textContent = msg;
    t.classList.toggle("err", !!err);
    t.classList.add("on");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove("on"), err ? 5200 : 2600);
  }

  async function api(path, opts) {
    const r = await fetch(path, opts);
    if (!r.ok) {
      const txt = await r.text().catch(() => "");
      throw new Error(txt || r.statusText);
    }
    const ct = r.headers.get("content-type") || "";
    return ct.includes("json") ? r.json() : r.text();
  }

  let searchHex = "";
  function compileSearch() {
    const f = S.filter;
    searchHex = f.mode === "hex" ? f.q.replace(/0x/gi, "").replace(/[^0-9a-f]/gi, "").toLowerCase() : "";
    if (searchHex.length % 2) searchHex = searchHex.slice(0, -1);
  }

  function match(p) {
    const f = S.filter;
    if (!f.xfer.has(p.x)) return false;
    if (f.dev && devKey(p) !== f.dev) return false;
    if (f.ep !== "" && epNorm(p) !== +f.ep) return false;
    if (f.dir !== "" && p.o !== +f.dir) return false;
    if (f.proto && p.pr !== f.proto) return false;
    if (f.data && !p.n) return false;
    if (f.errors && !(p.o === 1 && p.s !== 0)) return false;
    if (f.q) {
      if (f.mode === "hex") {
        if (!searchHex) return true;
        let idx = p.h.indexOf(searchHex);
        while (idx !== -1 && idx % 2) idx = p.h.indexOf(searchHex, idx + 1);
        if (idx === -1) return false;
      } else {
        const q = f.q.toLowerCase();
        if (!p.m.toLowerCase().includes(q) && !asciiOf(p).includes(q) && !devLabel(devKey(p)).toLowerCase().includes(q)) return false;
      }
    }
    return true;
  }

  function rebuildView() {
    compileSearch();
    const v = [];
    for (const p of S.pk) if (match(p)) v.push(p.i);
    S.view = v;
    scheduleRender(true);
    updateCount();
    if (S.tab === "stream") scheduleStream(true);
  }

  function updateCount() {
    const total = S.pk.length;
    const shown = S.view.length;
    $("viewCount").textContent = S.tab === "packets" ? (shown === total ? fmtNum(total) + " Pakete" : fmtNum(shown) + " von " + fmtNum(total) + " Paketen") : "";
  }

  let renderQueued = false;
  let renderForceFollow = false;
  function scheduleRender(force) {
    renderForceFollow = renderForceFollow || force;
    if (renderQueued) return;
    renderQueued = true;
    requestAnimationFrame(() => {
      renderQueued = false;
      renderGrid(renderForceFollow);
      renderForceFollow = false;
    });
  }

  const ARROW_OUT = '<svg viewBox="0 0 16 16"><path d="M3 8h9m-3.5-3.5L12 8l-3.5 3.5"/></svg>';
  const ARROW_IN = '<svg viewBox="0 0 16 16"><path d="M13 8H4m3.5-3.5L4 8l3.5 3.5"/></svg>';

  let programmaticScroll = false;
  function renderGrid() {
    if (S.tab !== "packets") return;
    const body = $("gridBody");
    const total = S.view.length;
    $("gridSpacer").style.height = total * ROW + "px";
    $("gridEmpty").style.display = total ? "none" : "flex";
    if (S.follow && total) {
      const target = total * ROW - body.clientHeight;
      if (Math.abs(body.scrollTop - target) > 1) {
        programmaticScroll = true;
        body.scrollTop = target;
      }
    }
    const st = body.scrollTop;
    const h = body.clientHeight || 600;
    const a = Math.max(0, Math.floor(st / ROW) - 8);
    const b = Math.min(total, Math.ceil((st + h) / ROW) + 8);
    const rows = $("gridRows");
    rows.style.transform = "translateY(" + a * ROW + "px)";
    let html = "";
    for (let k = a; k < b; k++) {
      const p = S.pk[S.view[k]];
      const prev = k > 0 ? S.pk[S.view[k - 1]] : null;
      const delta = prev ? fmtDelta(Math.max(0, p.t - prev.t)) : "";
      const key = devKey(p);
      const err = p.o === 1 && p.s !== 0;
      const cls = "grid-row" + (p.i === S.sel ? " sel" : "") + (err ? " err" : "") + (!p.n && p.x !== 2 ? " empty" : "");
      const dir = p.o === 0
        ? '<span class="dirpill out">' + ARROW_OUT + "zum Gerät</span>"
        : '<span class="dirpill in">' + ARROW_IN + "vom Gerät</span>";
      html += '<div class="' + cls + '" data-i="' + p.i + '">' +
        '<div class="c-no">' + p.i + "</div>" +
        '<div class="c-time">' + fmtTime(p.t) + "</div>" +
        '<div class="c-delta">' + delta + "</div>" +
        '<div class="c-dev" title="' + esc(devLabel(key)) + " · Bus " + p.b + ", Adresse " + p.d + '">' + esc(devLabel(key)) + "</div>" +
        '<div class="c-ep">' + epLabel(epNorm(p)) + "</div>" +
        '<div class="c-type"><span class="tag t' + p.x + '">' + (TYPE_SHORT[p.x] || "?") + "</span></div>" +
        '<div class="c-proto">' + (p.pr ? '<span class="ptag p-' + esc(p.pr) + '">' + esc(p.pr) + "</span>" : "") + "</div>" +
        '<div class="c-dir">' + dir + "</div>" +
        '<div class="c-len' + (p.n ? "" : " zero") + '">' + p.n + "</div>" +
        '<div class="c-sum" title="' + esc(p.m + (p.w ? " · " + p.w : "")) + '">' + esc(p.m) + (p.l != null && p.o === 1 ? ' <span style="color:var(--faint)">· ' + p.l.toFixed(p.l < 10 ? 2 : 1) + " ms</span>" : "") + (p.w ? '<span class="note' + (/Keine passende|STALL|abgebrochen/.test(p.w) ? " warn" : "") + '">' + esc(p.w) + "</span>" : "") + "</div>" +
        "</div>";
    }
    rows.innerHTML = html;
  }

  function onGridScroll() {
    if (programmaticScroll) {
      programmaticScroll = false;
    } else {
      const body = $("gridBody");
      const atBottom = body.scrollTop + body.clientHeight >= body.scrollHeight - ROW;
      if (S.follow !== atBottom && S.view.length) setFollow(atBottom);
    }
    scheduleRender();
  }

  function setFollow(v) {
    S.follow = v;
    $("optFollow").checked = v;
  }

  function select(i, scrollInto) {
    if (i < 0 || i >= S.pk.length) return;
    S.sel = i;
    if (scrollInto) {
      const k = S.view.indexOf(i);
      if (k >= 0) {
        const body = $("gridBody");
        const top = k * ROW;
        if (top < body.scrollTop || top > body.scrollTop + body.clientHeight - ROW * 2) {
          setFollow(false);
          programmaticScroll = true;
          body.scrollTop = Math.max(0, top - body.clientHeight / 2);
        }
      }
    }
    scheduleRender();
    loadDetail(i);
  }

  let detailSeq = 0;
  async function loadDetail(i) {
    const seq = ++detailSeq;
    try {
      const d = await api("/api/packet/" + i);
      if (seq !== detailSeq) return;
      S.detail = d;
      renderDetail();
    } catch (e) {
      if (seq === detailSeq) $("detailFields").innerHTML = '<div class="detail-empty">' + esc(e.message) + "</div>";
    }
  }

  function renderDetail() {
    const d = S.detail;
    if (!d) {
      $("detailFields").innerHTML = '<div class="detail-empty">Paket auswählen, um Details zu sehen.</div>';
      $("hexView").innerHTML = "";
      $("hexTitle").textContent = "Nutzdaten";
      return;
    }
    const p = S.pk[d.index];
    let html = '<div class="dsummary ' + (p && p.o ? "in" : "out") + '">' + esc(d.summary) + "</div>";
    for (const g of d.groups) {
      html += '<div class="dgroup"><h4>' + esc(g.title) + "</h4>";
      for (const [k, v] of g.fields) {
        let val = esc(v);
        if (k === "Gegenstück") val = '<a data-jump="' + v.slice(1) + '">' + esc(v) + "</a>";
        html += '<div class="drow"><span>' + esc(k) + "</span><span>" + val + "</span></div>";
      }
      html += "</div>";
    }
    $("detailFields").innerHTML = html;
    renderHex();
  }

  function renderHex() {
    const d = S.detail;
    if (!d) return;
    const hex = S.hexMode === "raw" ? d.raw : d.payload;
    const bytes = hexToBytes(hex);
    const total = S.hexMode === "raw" ? bytes.length : d.payloadLength;
    $("hexTitle").textContent = (S.hexMode === "raw" ? "Rohdaten" : S.hexMode === "text" ? "Text" : "Nutzdaten") + " · " + fmtNum(total) + " Bytes";
    if (bytes.length && S.hexMode === "text") {
      const s = decodeBytes(bytes.subarray(0, 262144));
      $("hexView").innerHTML = '<div class="textview">' + textHtmlStr(s) + "</div>" + (bytes.length > 262144 ? '<div class="hex-none">… gekürzt</div>' : "");
      return;
    }
    if (!bytes.length) {
      $("hexView").innerHTML = '<div class="hex-none">Dieses Paket enthält keine ' + (S.hexMode === "raw" ? "Daten." : "Nutzdaten. Bei IN-Transfers stehen die Daten im Abschluss-Paket des Geräts.") + "</div>";
      return;
    }
    const limit = Math.min(bytes.length, 65536);
    const offW = Math.max(4, limit.toString(16).length);
    const parts = [];
    for (let off = 0; off < limit; off += 16) {
      let h = "";
      let a = "";
      for (let j = 0; j < 16; j++) {
        const k = off + j;
        if (k < limit) {
          const b = bytes[k];
          const hx = b.toString(16).padStart(2, "0").toUpperCase();
          h += '<b data-i="' + k + '"' + (b === 0 ? ' class="z"' : "") + ">" + hx + "</b>" + (j === 7 ? "  " : " ");
          const pr = b >= 32 && b < 127;
          a += '<b data-i="' + k + '"' + (pr ? "" : ' class="np"') + ">" + (pr ? esc(String.fromCharCode(b)) : "·") + "</b>";
        } else {
          h += "   " + (j === 7 ? " " : "");
        }
      }
      parts.push('<div class="hex-line"><span class="hex-off">' + off.toString(16).padStart(offW, "0").toUpperCase() + '</span><span class="hex-bytes">' + h + '</span><span class="hex-ascii">' + a + "</span></div>");
    }
    if (bytes.length > limit) parts.push('<div class="hex-none">… gekürzt, vollständige Daten über den Export.</div>');
    $("hexView").innerHTML = parts.join("");
  }

  let hlIdx = null;
  function hexHover(e) {
    const t = e.target.closest("b[data-i]");
    const idx = t ? t.dataset.i : null;
    if (idx === hlIdx) return;
    const hv = $("hexView");
    if (hlIdx !== null) hv.querySelectorAll('b[data-i="' + hlIdx + '"]').forEach((n) => n.classList.remove("hl"));
    hlIdx = idx;
    if (idx !== null) hv.querySelectorAll('b[data-i="' + idx + '"]').forEach((n) => n.classList.add("hl"));
  }

  async function copy(text) {
    try {
      await navigator.clipboard.writeText(text);
      toast("In die Zwischenablage kopiert");
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      toast("In die Zwischenablage kopiert");
    }
  }

  function addPackets(items) {
    let added = 0;
    let gap = false;
    for (const p of items) {
      if (p.i < S.pk.length) continue;
      if (p.i > S.pk.length) { gap = true; break; }
      S.pk.push(p);
      noteEp(p);
      if (match(p)) S.view.push(p.i);
      added++;
    }
    if (gap) fetchAll();
    if (added) {
      scheduleRender();
      updateCount();
      if (S.tab === "stream") scheduleStream();
      if (S.tab === "devices") scheduleDevices();
    }
  }

  function noteEp(p) {
    const key = devKey(p);
    let set = S.eps.get(key);
    if (!set) {
      set = new Set();
      S.eps.set(key, set);
      deviceOptionsDirty = true;
    }
    const e = epNorm(p);
    if (!set.has(e)) {
      set.add(e);
      deviceOptionsDirty = true;
    }
  }

  let deviceOptionsDirty = false;
  setInterval(() => {
    if (deviceOptionsDirty) {
      deviceOptionsDirty = false;
      renderFilterOptions();
    }
  }, 400);

  function renderFilterOptions() {
    const fd = $("fDevice");
    const keys = new Set([...S.eps.keys()]);
    for (const k of S.devices.keys()) if (S.eps.has(k)) keys.add(k);
    const sorted = [...keys].sort((a, b) => {
      const [ab, ad] = a.split(".").map(Number);
      const [bb, bd] = b.split(".").map(Number);
      return ab - bb || ad - bd;
    });
    let html = '<option value="">Alle Geräte</option>';
    for (const k of sorted) html += '<option value="' + k + '"' + (k === S.filter.dev ? " selected" : "") + ">" + esc(devLabel(k)) + "  ·  " + k + "</option>";
    fd.innerHTML = html;
    const fe = $("fEndpoint");
    const eps = new Set();
    if (S.filter.dev) (S.eps.get(S.filter.dev) || []).forEach((e) => eps.add(e));
    else S.eps.forEach((set) => set.forEach((e) => eps.add(e)));
    const list = [...eps].sort((a, b) => (a & 15) - (b & 15) || (a & 128) - (b & 128));
    let eh = '<option value="">Alle Endpunkte</option>';
    for (const e of list) eh += '<option value="' + e + '"' + (String(e) === String(S.filter.ep) ? " selected" : "") + ">" + (e === 0 ? "EP 0 · Control" : "EP " + epLabel(e) + " · 0x" + e.toString(16).padStart(2, "0").toUpperCase()) + "</option>";
    fe.innerHTML = eh;
  }

  async function fetchAll() {
    if (S.loading) return;
    S.loading = true;
    try {
      while (true) {
        const r = await api("/api/packets?from=" + S.pk.length);
        if (S.gen !== null && r.generation !== S.gen) {
          resetLocal(r.generation);
          continue;
        }
        S.gen = r.generation;
        for (const p of r.items) {
          if (p.i !== S.pk.length) continue;
          S.pk.push(p);
          noteEp(p);
        }
        if (S.pk.length >= r.total || !r.items.length) break;
      }
    } catch (e) {
      toast("Pakete konnten nicht geladen werden: " + e.message, true);
    } finally {
      S.loading = false;
    }
    rebuildView();
  }

  function resetLocal(gen) {
    S.gen = gen;
    S.pk = [];
    S.view = [];
    S.eps = new Map();
    S.sel = -1;
    S.detail = null;
    S.rateHist = [];
    renderDetail();
    deviceOptionsDirty = true;
    setFollow(true);
    scheduleRender(true);
    updateCount();
    if (S.tab === "stream") scheduleStream(true);
    if (S.tab === "devices") scheduleDevices();
  }

  function setStatus(st) {
    S.status = st;
    const rec = st.capturing || st.emuLogging;
    const btn = $("btnRecord");
    btn.classList.toggle("on", rec);
    btn.querySelector(".rec-label").textContent = rec ? "Stoppen" : "Aufzeichnen";
    $("recTime").classList.toggle("on", rec);
    $("mPackets").textContent = fmtNum(st.packets);
    $("mOut").textContent = fmtBytes(st.bytesOut);
    $("mIn").textContent = fmtBytes(st.bytesIn);
    $("btnClear").disabled = rec;
    $("btnImport").disabled = rec;
    let sub = "Bereit";
    if (st.capturing) sub = "Zeichnet auf …";
    else if (st.emuLogging) sub = "Zeichnet virtuelles Gerät auf …";
    else if (st.emuRunning) sub = "Virtuelles Gerät eingesteckt";
    else if (st.source) sub = st.source;
    else if (st.packets) sub = "Aufzeichnung beendet";
    $("brandSub").textContent = sub;
    const f = st.source ? "Geöffnet: " + st.source : st.file ? "Mitschnitt: " + st.file : "";
    $("stFile").innerHTML = f ? esc(f) + (st.file && !st.source ? ' &nbsp;<a id="revealDir">Ordner öffnen</a>' : "") : "";
    $("stError").textContent = st.error || "";
    const protos = Object.keys(st.protocols || {}).sort();
    const key = protos.join("|");
    if (key !== S.protoKey) {
      S.protoKey = key;
      $("fProto").innerHTML = '<option value="">Alle Protokolle</option>' + protos.map((x) => '<option value="' + esc(x) + '"' + (x === S.filter.proto ? " selected" : "") + ">" + esc(x) + " · " + fmtNum(st.protocols[x]) + "</option>").join("");
    }
    $("stError").title = st.error || "";
    if (st.generation !== S.gen && !S.loading) {
      resetLocal(st.generation);
      fetchAll();
    }
  }

  function setEnv(env) {
    S.env = env;
    $("stUsbpcap").innerHTML = env.usbpcap
      ? '<i class="ok"></i>USBPcap bereit'
      : '<i class="bad"></i>USBPcap nicht gefunden';
    $("stUsbpcap").title = env.usbpcap || "";
    $("stAdmin").innerHTML = env.platform === "win32"
      ? (env.admin ? '<i class="ok"></i>Administrator' : '<i class="bad"></i>Keine Administratorrechte')
      : "";
    $("stVersion").textContent = "v" + env.version;
    if (!env.usbpcap && env.platform === "win32" && !S.setupDismissed) $("setup").hidden = false;
  }

  function setDevices(items) {
    S.devices = new Map(items.map((d) => [d.key, d]));
    deviceOptionsDirty = true;
    scheduleRender();
    if (S.tab === "devices") scheduleDevices();
  }

  let ws;
  function connect() {
    ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws");
    ws.onmessage = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.type === "hello") {
        setEnv(m.env);
        setDevices(m.devices);
        if (m.status.generation !== S.gen) {
          resetLocal(m.status.generation);
        }
        S.status = m.status;
        setStatus(m.status);
        if (window.ULEmu) window.ULEmu.onStatus(m.emu);
        fetchAll();
      } else if (m.type === "packets") {
        if (m.generation !== S.gen) return;
        if (!S.loading) addPackets(m.items);
      } else if (m.type === "status") {
        setStatus(m);
      } else if (m.type === "devices") {
        setDevices(m.items);
      } else if (m.type === "probe") {
        if (window.ULProbe) window.ULProbe.onEvents(m.items);
      } else if (m.type === "capacity") {
        if (window.ULProbe) window.ULProbe.onCapacity(m);
      } else if (m.type === "emuact") {
        if (window.ULEmu) window.ULEmu.onActivity(m.items, m.stats);
      } else if (m.type === "emu") {
        if (window.ULEmu) window.ULEmu.onStatus(m);
      } else if (m.type === "reset") {
        resetLocal(m.generation);
      } else if (m.type === "sourceschanged") {
        markSourcesChanged();
      }
    };
    ws.onclose = () => setTimeout(connect, 1000);
  }

  setInterval(() => {
    const st = S.status;
    const since = st && (st.capturing ? st.startedAt : st.emuLogging ? st.emuStartedAt : null);
    if (since) {
      const s = Math.max(0, Math.floor((Date.now() - new Date(since).getTime()) / 1000));
      $("recTime").textContent = [Math.floor(s / 3600), Math.floor(s / 60) % 60, s % 60].map((v) => String(v).padStart(2, "0")).join(":");
    }
    const now = Date.now();
    S.rateHist.push([now, S.pk.length]);
    while (S.rateHist.length && now - S.rateHist[0][0] > 2000) S.rateHist.shift();
    let rate = 0;
    if (S.rateHist.length > 1) {
      const [t0, n0] = S.rateHist[0];
      const [t1, n1] = S.rateHist[S.rateHist.length - 1];
      if (t1 > t0) rate = ((n1 - n0) * 1000) / (t1 - t0);
    }
    $("mRate").textContent = fmtNum(Math.round(rate)) + " /s";
  }, 500);

  function markSourcesChanged() {
    const b = $("srcChanged");
    if (b) b.hidden = false;
    const r = $("btnRefresh");
    if (r) { r.classList.remove("nudge"); void r.offsetWidth; r.classList.add("nudge"); }
  }

  function clearSourcesChanged() {
    const b = $("srcChanged");
    if (b) b.hidden = true;
    const r = $("btnRefresh");
    if (r) r.classList.remove("nudge");
  }

  async function loadInterfaces() {
    clearSourcesChanged();
    const tree = $("sourceTree");
    tree.innerHTML = '<div class="empty-note">Geräte werden geladen …</div>';
    try {
      const r = await api("/api/interfaces");
      S.ifaces = r.interfaces || [];
      if (r.error && !S.ifaces.length) {
        tree.innerHTML = '<div class="empty-note err">' + esc(r.error) + "</div>";
        return;
      }
      renderSources();
    } catch (e) {
      tree.innerHTML = '<div class="empty-note err">' + esc(e.message) + "</div>";
    }
  }

  function pickOf(id) {
    let p = S.pick[id];
    if (!p) p = S.pick[id] = { all: false, devs: [] };
    return p;
  }

  function renderSources() {
    const tree = $("sourceTree");
    if (!S.ifaces.length) {
      tree.innerHTML = '<div class="empty-note">Keine USB-Controller gefunden. Läuft USB Lens als Administrator und ist USBPcap installiert?</div>';
      return;
    }
    const q = (S.srcQuery || "").trim().toLowerCase();
    const hits = (d) => !q || (d.label || "").toLowerCase().includes(q) || String(d.address ?? "") === q || (d.children || []).some(hits);
    const mark = (t) => {
      if (!q) return esc(t);
      const i = t.toLowerCase().indexOf(q);
      return i < 0 ? esc(t) : esc(t.slice(0, i)) + "<mark>" + esc(t.slice(i, i + q.length)) + "</mark>" + esc(t.slice(i + q.length));
    };
    let html = "";
    let shownHubs = 0;
    S.ifaces.forEach((iface, n) => {
      if (q && !(iface.devices || []).some(hits) && !("controller " + ((iface.id.match(/(\d+)\s*$/) || [])[1] || "")).includes(q)) return;
      shownHubs++;
      const pk = pickOf(iface.id);
      const num = (iface.id.match(/(\d+)\s*$/) || [])[1];
      const hubCol = !q && !!S.collapsed["hub:" + iface.id];
      const count = (function cnt(ns) { return ns.reduce((a, d) => a + (d.address != null ? 1 : 0) + cnt(d.children || []), 0); })(iface.devices || []);
      html += '<div class="hub' + (pk.all ? " all" : "") + (hubCol ? " collapsed" : "") + '" data-iface="' + esc(iface.id) + '">' +
        '<div class="hub-head"><button class="twisty" type="button" data-col="hub:' + esc(iface.id) + '" title="Ein-/Ausklappen">' + CHEV + '</button><span class="hub-name" title="' + esc(iface.id) + '">Controller ' + (num || n + 1) + ' <small>' + count + "</small></span>" +
        '<label class="hub-all"><input type="checkbox" class="check" data-all ' + (pk.all ? "checked" : "") + ">Alle</label></div>" +
        '<div class="hub-list">';
      const walk = (nodes, depth) => {
        for (const d of nodes) {
          if (!hits(d)) continue;
          const selectable = d.address != null && d.enabled !== false;
          const checked = selectable && pk.devs.includes(d.address);
          const kids = d.children && d.children.length;
          const ck = "dev:" + iface.id + ":" + d.value;
          const col = kids && !q && !!S.collapsed[ck];
          html += '<div class="dev-node' + (selectable ? "" : " disabled") + '" style="padding-left:' + (4 + depth * 16) + 'px"' + (selectable ? ' data-addr="' + d.address + '"' : "") + ">" +
            (kids ? '<button class="twisty' + (col ? " closed" : "") + '" type="button" data-col="' + esc(ck) + '">' + CHEV + "</button>" : '<span class="twisty-gap"></span>') +
            (selectable ? '<input type="checkbox" class="check"' + (checked ? " checked" : "") + ">" : '<span style="width:15px;flex:none"></span>') +
            '<span class="addr">' + (d.address != null ? d.address : "") + "</span>" +
            '<span class="name' + (depth ? " sub" : "") + '" title="' + esc(d.label) + '">' + mark(d.label) + "</span></div>";
          if (kids && !col) walk(d.children, depth + 1);
        }
      };
      if (iface.devices && iface.devices.length) walk(iface.devices, 0);
      else html += '<div class="empty-note" style="padding:6px 12px">' + esc(iface.error || "Keine Geräte") + "</div>";
      html += "</div></div>";
    });
    if (q && !shownHubs) html = '<div class="empty-note">Kein Gerät gefunden.</div>';
    tree.innerHTML = html;
  }

  const CHEV = '<svg viewBox="0 0 16 16"><path d="M6 4l4 4-4 4"/></svg>';

  function toggleCollapse(key) {
    if (S.collapsed[key]) delete S.collapsed[key]; else S.collapsed[key] = 1;
    store.set("collapsed", S.collapsed);
  }

  function onSourceClick(e) {
    const tw = e.target.closest("[data-col]");
    if (tw) {
      e.preventDefault();
      toggleCollapse(tw.dataset.col);
      renderSources();
      return;
    }
    const hub = e.target.closest(".hub");
    if (!hub) return;
    if (e.target.closest(".hub-name")) {
      toggleCollapse("hub:" + hub.dataset.iface);
      renderSources();
      return;
    }
    const id = hub.dataset.iface;
    const pk = pickOf(id);
    if (e.target.matches("input[data-all]")) {
      pk.all = e.target.checked;
      hub.classList.toggle("all", pk.all);
      store.set("pick", S.pick);
      return;
    }
    const node = e.target.closest(".dev-node[data-addr]");
    if (!node) return;
    const addr = +node.dataset.addr;
    const cb = node.querySelector("input");
    if (e.target !== cb) cb.checked = !cb.checked;
    const set = new Set(pk.devs);
    if (cb.checked) set.add(addr); else set.delete(addr);
    pk.devs = [...set];
    store.set("pick", S.pick);
  }

  async function toggleRecord() {
    const st = S.status;
    try {
      if (st && st.capturing) {
        await api("/api/capture/stop", { method: "POST" });
        return;
      }
      if (st && st.emuRunning) {
        await api("/api/emu/logging", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ on: !st.emuLogging }) });
        toast(st.emuLogging ? "Aufzeichnung des virtuellen Geräts pausiert" : "Aufzeichnung des virtuellen Geräts läuft wieder");
        return;
      }
      if (!S.env || !S.env.usbpcap) {
        $("setup").hidden = false;
        return;
      }
      const targets = [];
      for (const iface of S.ifaces) {
        const pk = S.pick[iface.id];
        if (!pk) continue;
        const valid = new Set();
        const walk = (nodes) => nodes.forEach((d) => { if (d.address != null) valid.add(d.address); walk(d.children || []); });
        walk(iface.devices || []);
        if (pk.all) targets.push({ iface: iface.id, devices: [] });
        else {
          const devs = pk.devs.filter((a) => valid.has(a));
          if (devs.length) targets.push({ iface: iface.id, devices: devs });
        }
      }
      if (!targets.length) {
        toast("Bitte zuerst links mindestens ein Gerät auswählen.", true);
        return;
      }
      await api("/api/capture/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targets, injectDescriptors: $("optInject").checked }),
      });
      setFollow(true);
    } catch (e) {
      toast(e.message, true);
    }
  }

  async function importFile(file) {
    if (!file) return;
    const fd = new FormData();
    fd.append("file", file, file.name);
    toast("Lade " + file.name + " …");
    try {
      const st = await api("/api/import", { method: "POST", body: fd });
      if (st.error) toast(st.error, true);
      else toast(fmtNum(st.packets) + " Pakete geladen");
      setFollow(false);
    } catch (e) {
      toast("Import fehlgeschlagen: " + e.message, true);
    }
  }

  function exportKind(kind) {
    const q = new URLSearchParams();
    if (S.filter.dev) q.set("dev", S.filter.dev);
    if (S.filter.ep !== "") q.set("ep", S.filter.ep);
    if (kind === "pcap" && (!S.status || !S.status.file || S.status.source)) {
      toast("Für geöffnete Dateien gibt es keinen neuen pcap-Mitschnitt – die Originaldatei ist bereits vorhanden.", true);
      return;
    }
    if (!S.pk.length) {
      toast("Noch keine Daten zum Exportieren.", true);
      return;
    }
    if (kind === "in" || kind === "out") {
      const dataPk = S.pk.filter((p) => (p.x === 1 || p.x === 3) && p.n && p.o === (kind === "in" ? 1 : 0) && (!S.filter.dev || devKey(p) === S.filter.dev));
      if (!dataPk.length) {
        toast("Keine Bulk-/Interrupt-Daten in dieser Richtung – das Gerät kommuniziert vermutlich über Control-Requests. Für die Auswertung bitte als pcap exportieren oder den Tab Analyse nutzen.", true);
        return;
      }
    }
    const a = document.createElement("a");
    a.href = "/api/export/" + kind + (q.toString() ? "?" + q : "");
    a.download = "";
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  let streamTimer = null;
  let streamLast = 0;
  function scheduleStream(now) {
    if (streamTimer) return;
    const wait = now ? 0 : Math.max(0, 500 - (Date.now() - streamLast));
    streamTimer = setTimeout(() => { streamTimer = null; loadStream(); }, wait);
  }

  async function loadStream() {
    streamLast = Date.now();
    const q = new URLSearchParams();
    if (S.filter.dev) q.set("dev", S.filter.dev);
    if (S.filter.ep !== "") q.set("ep", S.filter.ep);
    if ($("streamControl").checked) q.set("control", "1");
    let items;
    try {
      items = (await api("/api/conversation?" + q)).items;
    } catch (e) {
      return;
    }
    renderStream(items);
  }

  const PRINTABLE = /[^\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\uFFFD]/u;
  function isText(bytes) {
    if (!bytes.length) return false;
    const s = decodeBytes(bytes);
    if (!s.length) return false;
    let pr = 0;
    for (const ch of s) if (PRINTABLE.test(ch)) pr++;
    return pr / [...s].length >= 0.85;
  }

  function textHtmlStr(s, newlines) {
    let out = "";
    let lit = "";
    for (const ch of s) {
      const c = ch.codePointAt(0);
      if (c === 13 || c === 10 || c === 9 || c < 32 || (c >= 0x7f && c < 0xa0) || c === 0xfffd) {
        if (lit) { out += esc(lit); lit = ""; }
        if (c === 13) out += '<span class="cc">CR</span>';
        else if (c === 10) out += '<span class="cc">LF</span>' + (newlines === false ? "" : "\n");
        else if (c === 9) out += '<span class="cc">TAB</span>';
        else if (c === 0xfffd) out += '<span class="cc" title="Ungültig im gewählten Zeichensatz">?</span>';
        else out += '<span class="cc">' + c.toString(16).padStart(2, "0").toUpperCase() + "</span>";
      } else lit += ch;
    }
    if (lit) out += esc(lit);
    return out;
  }

  function textHtml(bytes) {
    return textHtmlStr(decodeBytes(bytes));
  }

  function hexHtml(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) {
      s += bytes[i].toString(16).padStart(2, "0").toUpperCase();
      s += (i + 1) % 16 === 0 ? "\n" : (i + 1) % 8 === 0 ? "  " : " ";
    }
    return s.trimEnd();
  }

  function renderStream(items) {
    const box = $("stream");
    const f = S.filter;
    const mode = document.querySelector("#streamMode .on").dataset.v;
    const mergeSel = $("streamMerge").value;
    const byLine = mergeSel === "line" || mode === "terminal";
    const merge = byLine ? Infinity : +mergeSel / 1000;
    let msgs = [];
    for (const it of items) {
      if (f.dir !== "" && it.o !== +f.dir) continue;
      if (!f.xfer.has(it.x)) continue;
      const last = msgs[msgs.length - 1];
      const bytes = hexToBytes(it.h);
      if (last && last.o === it.o && last.key === it.b + "." + it.d + "/" + it.e && merge > 0 && it.t - last.t1 <= merge) {
        last.parts.push(bytes);
        last.len += bytes.length;
        last.t1 = it.t;
        last.last = it.i;
      } else {
        msgs.push({ o: it.o, key: it.b + "." + it.d + "/" + it.e, dev: it.b + "." + it.d, e: it.e, t0: it.t, t1: it.t, first: it.i, last: it.i, parts: [bytes], len: bytes.length });
      }
    }
    if (byLine) msgs = splitLines(msgs);
    S.streamMsgs = msgs;
    const atBottom = box.scrollTop + box.clientHeight >= box.scrollHeight - 40;
    box.classList.toggle("term", mode === "terminal");
    if (msgs.length && mode === "terminal") {
      renderTerminal(box, msgs, atBottom);
      return;
    }
    if (!msgs.length) {
      box.innerHTML = '<div class="stream-empty"><b>Kein Datenstrom</b>Hier erscheinen die Nutzdaten der Bulk- und Interrupt-Transfers als Gesprächsverlauf – ideal für serielle Geräte, die über USB Befehle und Antworten austauschen.</div>';
      return;
    }
    const MAX = 3000;
    const start = Math.max(0, msgs.length - MAX);
    const multiDev = new Set(msgs.map((m) => m.dev)).size > 1;
    let html = start ? '<div class="stream-gap">' + fmtNum(start) + " ältere Nachrichten ausgeblendet</div>" : "";
    let prevT = null;
    for (let k = start; k < msgs.length; k++) {
      const m = msgs[k];
      if (prevT !== null && m.t0 - prevT >= 1) html += '<div class="stream-gap">' + fmtGap(m.t0 - prevT) + "</div>";
      prevT = m.t1;
      const bytes = msgBytes(m);
      const txt = isText(bytes);
      let body = "";
      if (mode === "text") body = txt ? '<span class="tx">' + textHtml(bytes) + "</span>" : '<span class="hx">' + hexHtml(bytes) + "</span>";
      else if (mode === "hex") body = '<span class="hx">' + hexHtml(bytes) + "</span>";
      else body = '<span class="tx">' + textHtml(bytes) + '</span><span class="hx">' + hexHtml(bytes) + "</span>";
      const range = m.first === m.last ? "#" + m.first : "#" + m.first + "–" + m.last;
      html += '<div class="msg ' + (m.o ? "in" : "out") + '">' +
        '<div class="msg-meta"><span class="d">' + (m.o ? "Gerät → Host" : "Host → Gerät") + "</span>" +
        (multiDev ? "<span>" + esc(devLabel(m.dev)) + "</span>" : "") +
        "<span>EP " + epLabel(m.e) + "</span><span>" + fmtTime(m.t0) + " s</span><span>" + fmtNum(m.len) + " B</span><span>" + range + "</span></div>" +
        '<div class="msg-body" data-i="' + m.first + '" title="Im Paket-Tab anzeigen">' + body + "</div></div>";
    }
    box.innerHTML = html;
    if (S.follow || atBottom) box.scrollTop = box.scrollHeight;
  }

  function msgBytes(m) {
    if (m.bytes) return m.bytes;
    let bytes = m.parts[0];
    if (m.parts.length > 1) {
      bytes = new Uint8Array(m.len);
      let o = 0;
      for (const p of m.parts) { bytes.set(p, o); o += p.length; }
    }
    m.bytes = bytes;
    return bytes;
  }

  function splitLines(msgs) {
    const out = [];
    for (const m of msgs) {
      const b = msgBytes(m);
      if (!isText(b)) { out.push(Object.assign({}, m, { bytes: b, parts: null })); continue; }
      let start = 0;
      for (let i = 0; i < b.length; i++) {
        const c = b[i];
        if (c === 10 || (c === 13 && b[i + 1] !== 10)) {
          out.push(Object.assign({}, m, { bytes: b.subarray(start, i + 1), len: i + 1 - start, parts: null }));
          start = i + 1;
        }
      }
      if (start < b.length) out.push(Object.assign({}, m, { bytes: b.subarray(start), len: b.length - start, parts: null }));
    }
    return out;
  }

  function renderTerminal(box, msgs, atBottom) {
    const MAX = 6000;
    const start = Math.max(0, msgs.length - MAX);
    let html = start ? '<div class="stream-gap">' + fmtNum(start) + " ältere Zeilen ausgeblendet</div>" : "";
    html += '<div class="terminal">';
    let prev = null;
    for (let k = start; k < msgs.length; k++) {
      const m = msgs[k];
      const b = m.bytes;
      const txt = isText(b) ? textHtmlStr(decodeBytes(b), false) : '<span class="cc">HEX</span> ' + hexHtml(b).replace(/\n/g, " ");
      const cont = prev && prev.o === m.o && prev.key === m.key && m.t0 - prev.t1 < 0.0005;
      html += '<div class="ln ' + (m.o ? "in" : "out") + (cont ? " cont" : "") + '" data-i="' + m.first + '"><span class="ts">' + m.t0.toFixed(3) + '</span><span class="ar">' + (m.o ? "←" : "→") + '</span><span class="tx">' + txt + "</span></div>";
      prev = m;
    }
    html += "</div>";
    box.innerHTML = html;
    if (S.follow || atBottom) box.scrollTop = box.scrollHeight;
  }

  function transcript() {
    const msgs = S.streamMsgs || [];
    return msgs.map((m) => {
      const s = decodeBytes(msgBytes(m)).replace(/\r?\n$|\r$/, "");
      return m.t0.toFixed(6).padStart(12) + "  " + (m.o ? "<-" : "->") + "  " + s.replace(/[\u0000-\u0008\u000B-\u001F\u007F]/g, (c) => "<" + c.charCodeAt(0).toString(16).padStart(2, "0").toUpperCase() + ">");
    }).join("\r\n");
  }

  let devTimer = null;
  function scheduleDevices() {
    if (devTimer) return;
    devTimer = setTimeout(() => { devTimer = null; loadDevices(); }, 600);
  }

  const DEV_ICONS = {
    hid: '<svg viewBox="0 0 24 24"><rect x="6" y="3" width="12" height="18" rx="6"/><path d="M12 3v6"/></svg>',
    cdc: '<svg viewBox="0 0 24 24"><path d="M4 7h16v10H4z"/><path d="M8 11h.01M11 11h.01M14 11h.01M17 11h.01M9.5 14h.01M12.5 14h.01M15.5 14h.01"/></svg>',
    msc: '<svg viewBox="0 0 24 24"><rect x="4" y="5" width="16" height="14" rx="2"/><path d="M4 14h16M16 16.5h.01"/></svg>',
    gen: '<svg viewBox="0 0 24 24"><path d="M12 3v14M12 3l-2.5 3M12 3l2.5 3M7 9v3l5 3 5-3V8.5"/><circle cx="7" cy="8" r="1.4"/><rect x="15.6" y="6.6" width="2.8" height="2.8"/><circle cx="12" cy="19" r="2"/></svg>',
  };

  async function loadDevices() {
    let eps = [];
    try { eps = (await api("/api/endpoints")).items; } catch { return; }
    const byDev = new Map();
    for (const e of eps) {
      const key = e.bus + "." + e.device;
      if (!byDev.has(key)) byDev.set(key, []);
      byDev.get(key).push(e);
    }
    for (const [k, d] of S.devices) if (!byDev.has(k) && d.vid != null) byDev.set(k, []);
    const keys = [...byDev.keys()].sort((a, b) => {
      const [ab, ad] = a.split(".").map(Number);
      const [bb, bd] = b.split(".").map(Number);
      return ab - bb || ad - bd;
    });
    const box = $("devices");
    if (!keys.length) {
      box.innerHTML = '<div class="devices-empty">Noch keine Geräte im Mitschnitt.</div>';
      return;
    }
    let html = "";
    for (const key of keys) {
      const d = S.devices.get(key) || { label: devLabel(key), interfaces: [], endpoints: [] };
      const classes = (d.interfaces || []).map((i) => i.classCode);
      const icon = classes.includes(3) ? DEV_ICONS.hid : classes.includes(2) || classes.includes(10) ? DEV_ICONS.cdc : classes.includes(8) ? DEV_ICONS.msc : DEV_ICONS.gen;
      const id = d.vid != null ? d.vid.toString(16).padStart(4, "0").toUpperCase() + ":" + d.pid.toString(16).padStart(4, "0").toUpperCase() : "—";
      const ifs = (d.interfaces || []).map((i) => i.class);
      html += '<div class="dcard"><div class="dcard-head"><div class="dcard-icon">' + icon + '</div><div class="dcard-title"><b>' + esc(d.label) + (d.virtual ? '<span class="virt">virtuell</span>' : "") + "</b><span>Bus " + key.split(".")[0] + " · Adresse " + key.split(".")[1] + (d.vendor ? " · " + esc(d.vendor) : "") + '</span></div><span class="dcard-id">' + id + "</span></div>";
      html += '<div class="dcard-props">' +
        "<div><span>Hersteller</span><b>" + esc(d.manufacturer || "—") + "</b></div>" +
        "<div><span>Seriennummer</span><b>" + esc(d.serial || "—") + "</b></div>" +
        "<div><span>USB</span><b>" + esc(d.usb || "—") + "</b></div>" +
        '<div style="grid-column: span 3"><span>Interfaces</span><b>' + esc(ifs.length ? [...new Set(ifs)].join(" · ") : "—") + "</b></div></div>";
      const list = byDev.get(key);
      if (list.length) {
        html += '<table class="eptable"><thead><tr><th>Endpunkt</th><th>Typ</th><th class="num">Pakete</th><th class="num">→ Gerät</th><th class="num">← Gerät</th><th class="num">Fehler</th></tr></thead><tbody>';
        for (const e of list) {
          html += '<tr class="ep" data-dev="' + key + '" data-ep="' + e.endpoint + '"><td>' + (e.endpoint === 0 ? "EP 0" : "EP " + epLabel(e.endpoint)) + '</td><td><span class="tag t' + e.transfer + '">' + TYPE_LONG[e.transfer] + '</span></td><td class="num">' + fmtNum(e.packets) + '</td><td class="num b-out">' + fmtBytes(e.bytesOut) + '</td><td class="num b-in">' + fmtBytes(e.bytesIn) + '</td><td class="num' + (e.errors ? " errc" : "") + '">' + e.errors + "</td></tr>";
        }
        html += "</tbody></table>";
      }
      html += "</div>";
    }
    box.innerHTML = html;
  }

  function setTab(tab) {
    S.tab = tab;
    document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("on", b.dataset.tab === tab));
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("on", v.id === "view-" + tab));
    updateCount();
    if (tab === "packets") scheduleRender(true);
    if (tab === "stream") scheduleStream(true);
    if (tab === "devices") loadDevices();
    if (tab === "emu" && window.ULEmu) window.ULEmu.show();
    if (tab === "analyse" && window.ULAnalyse) window.ULAnalyse.show();
    if (tab === "probe" && window.ULProbe) window.ULProbe.show();
  }

  function segValue(id) { return document.querySelector("#" + id + " .on").dataset.v; }
  function wireSeg(id, cb) {
    $(id).addEventListener("click", (e) => {
      const b = e.target.closest("button");
      if (!b) return;
      $(id).querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b));
      cb(b.dataset.v);
    });
  }

  function resetFilter() {
    S.filter = { q: "", mode: S.filter.mode, dev: "", ep: "", proto: "", xfer: new Set([0, 1, 2, 3]), dir: "", data: false, errors: false };
    $("fProto").value = "";
    $("fSearch").value = "";
    $("fData").checked = false;
    $("fErrors").checked = false;
    document.querySelectorAll("#fTransfer button").forEach((b) => b.classList.add("on"));
    document.querySelectorAll("#fDir button").forEach((b) => b.classList.toggle("on", b.dataset.v === ""));
    renderFilterOptions();
    rebuildView();
  }

  function wireLayout() {
    const app = $("app");
    const w = store.get("sideW", null);
    if (w) app.style.setProperty("--side-w", w + "px");
    const h = $("sideResizer");
    h.addEventListener("mousedown", (e) => {
      e.preventDefault();
      h.classList.add("drag");
      document.body.classList.add("resizing");
      const move = (ev) => {
        const nw = Math.max(240, Math.min(Math.round(window.innerWidth * 0.6), ev.clientX));
        app.style.setProperty("--side-w", nw + "px");
      };
      const up = () => {
        h.classList.remove("drag");
        document.body.classList.remove("resizing");
        store.set("sideW", parseInt(getComputedStyle(app).getPropertyValue("--side-w"), 10));
        window.removeEventListener("mousemove", move);
        window.removeEventListener("mouseup", up);
        scheduleRender();
      };
      window.addEventListener("mousemove", move);
      window.addEventListener("mouseup", up);
    });
    h.addEventListener("dblclick", () => { app.style.removeProperty("--side-w"); store.set("sideW", null); });
    document.querySelectorAll(".panel[data-panel]").forEach((pn) => {
      const key = "panel:" + pn.dataset.panel;
      if (S.collapsed[key]) pn.classList.add("collapsed");
      pn.querySelector(".panel-head h3").addEventListener("click", () => {
        toggleCollapse(key);
        pn.classList.toggle("collapsed", !!S.collapsed[key]);
      });
    });
    $("srcSearch").addEventListener("input", (e) => {
      S.srcQuery = e.target.value;
      $("srcClear").hidden = !S.srcQuery;
      renderSources();
    });
    $("srcClear").addEventListener("click", () => {
      $("srcSearch").value = "";
      S.srcQuery = "";
      $("srcClear").hidden = true;
      renderSources();
      $("srcSearch").focus();
    });
    $("srcSearch").addEventListener("keydown", (e) => { if (e.key === "Escape") $("srcClear").click(); });
    $("btnCollapseAll").addEventListener("click", () => {
      const keys = [];
      for (const iface of S.ifaces) {
        keys.push("hub:" + iface.id);
        (function w(ns) { ns.forEach((d) => { if (d.children && d.children.length) keys.push("dev:" + iface.id + ":" + d.value); w(d.children || []); }); })(iface.devices || []);
      }
      const anyOpen = keys.some((k) => !S.collapsed[k]);
      keys.forEach((k) => { if (anyOpen) S.collapsed[k] = 1; else delete S.collapsed[k]; });
      store.set("collapsed", S.collapsed);
      renderSources();
    });
  }

  function fillEncodings() {
    document.querySelectorAll("select[data-enc]").forEach((sel) => {
      sel.innerHTML = ENCODINGS.map(([v, l]) => '<option value="' + v + '"' + (v === S.enc ? " selected" : "") + ">" + l + "</option>").join("");
    });
  }

  function wire() {
    fillEncodings();
    document.addEventListener("change", (e) => {
      if (!e.target.matches("select[data-enc]")) return;
      S.enc = e.target.value;
      store.set("enc", S.enc);
      fillEncodings();
      if (S.detail) renderHex();
      if (S.tab === "stream") scheduleStream(true);
    });
    $("streamCopy").addEventListener("click", () => copy(transcript()));
    $("streamSave").addEventListener("click", () => {
      const q = new URLSearchParams();
      if (S.filter.dev) q.set("dev", S.filter.dev);
      if (S.filter.ep !== "") q.set("ep", S.filter.ep);
      if ($("streamControl").checked) q.set("control", "1");
      q.set("enc", (ENCODINGS.find((e) => e[0] === S.enc) || ENCODINGS[0])[2]);
      const a = document.createElement("a");
      a.href = "/api/export/txt?" + q;
      a.download = "";
      document.body.appendChild(a);
      a.click();
      a.remove();
    });
    $("gridBody").addEventListener("scroll", onGridScroll, { passive: true });
    $("gridRows").addEventListener("click", (e) => {
      const r = e.target.closest(".grid-row");
      if (r && window.getSelection().isCollapsed) { select(+r.dataset.i); $("gridBody").focus({ preventScroll: true }); }
    });
    $("gridBody").addEventListener("keydown", (e) => {
      if (!S.view.length) return;
      let k = S.view.indexOf(S.sel);
      const page = Math.max(1, Math.floor($("gridBody").clientHeight / ROW) - 1);
      if (e.key === "ArrowDown") k = Math.min(S.view.length - 1, k + 1);
      else if (e.key === "ArrowUp") k = Math.max(0, k < 0 ? S.view.length - 1 : k - 1);
      else if (e.key === "PageDown") k = Math.min(S.view.length - 1, k + page);
      else if (e.key === "PageUp") k = Math.max(0, k - page);
      else if (e.key === "Home") k = 0;
      else if (e.key === "End") k = S.view.length - 1;
      else return;
      e.preventDefault();
      if (e.key !== "End") setFollow(false);
      select(S.view[k], true);
    });
    new ResizeObserver(() => scheduleRender()).observe($("gridBody"));

    $("detailFields").addEventListener("click", (e) => {
      const a = e.target.closest("a[data-jump]");
      if (a) select(+a.dataset.jump, true);
    });
    $("hexView").addEventListener("mouseover", hexHover);
    $("hexView").addEventListener("mouseleave", () => hexHover({ target: document.body }));
    wireSeg("hexMode", (v) => { S.hexMode = v; renderHex(); });
    $("copyHex").addEventListener("click", () => {
      if (!S.detail) return;
      const h = S.hexMode === "raw" ? S.detail.raw : S.detail.payload;
      copy(h.replace(/(..)/g, "$1 ").trim().toUpperCase());
    });
    $("copyText").addEventListener("click", () => {
      if (!S.detail) return;
      const b = hexToBytes(S.hexMode === "raw" ? S.detail.raw : S.detail.payload);
      copy(Array.from(b, (x) => String.fromCharCode(x)).join(""));
    });

    let st;
    $("fSearch").addEventListener("input", () => {
      clearTimeout(st);
      st = setTimeout(() => { S.filter.q = $("fSearch").value.trim(); rebuildView(); }, 160);
    });
    wireSeg("fSearchMode", (v) => { S.filter.mode = v; $("fSearch").placeholder = v === "hex" ? "Hex-Bytes, z. B. 46 41 3B" : "Suchen …"; if (S.filter.q) rebuildView(); });
    $("fDevice").addEventListener("change", (e) => { S.filter.dev = e.target.value; S.filter.ep = ""; renderFilterOptions(); rebuildView(); });
    $("fEndpoint").addEventListener("change", (e) => { S.filter.ep = e.target.value; rebuildView(); });
    $("fProto").addEventListener("change", (e) => { S.filter.proto = e.target.value; rebuildView(); });
    $("fTransfer").addEventListener("click", (e) => {
      const b = e.target.closest("button");
      if (!b) return;
      b.classList.toggle("on");
      const v = +b.dataset.v;
      if (b.classList.contains("on")) S.filter.xfer.add(v); else S.filter.xfer.delete(v);
      rebuildView();
    });
    wireSeg("fDir", (v) => { S.filter.dir = v; rebuildView(); });
    $("fData").addEventListener("change", (e) => { S.filter.data = e.target.checked; rebuildView(); });
    $("fErrors").addEventListener("change", (e) => { S.filter.errors = e.target.checked; rebuildView(); });
    $("btnResetFilter").addEventListener("click", resetFilter);

    $("optFollow").addEventListener("change", (e) => {
      S.follow = e.target.checked;
      if (S.follow) { scheduleRender(true); const sb = $("stream"); sb.scrollTop = sb.scrollHeight; }
    });

    $("tabs").addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) setTab(b.dataset.tab); });

    wireSeg("streamMode", () => scheduleStream(true));
    $("streamMerge").addEventListener("change", () => scheduleStream(true));
    $("streamControl").addEventListener("change", () => scheduleStream(true));
    $("stream").addEventListener("click", (e) => {
      const m = e.target.closest(".msg-body, .ln");
      if (!m) return;
      setTab("packets");
      setFollow(false);
      select(+m.dataset.i, true);
    });

    $("devices").addEventListener("click", (e) => {
      const r = e.target.closest("tr.ep");
      if (!r || !window.getSelection().isCollapsed) return;
      S.filter.dev = r.dataset.dev;
      S.filter.ep = r.dataset.ep;
      renderFilterOptions();
      rebuildView();
      setTab("packets");
    });

    $("sourceTree").addEventListener("click", onSourceClick);
    $("btnRefresh").addEventListener("click", loadInterfaces);
    $("srcChanged").addEventListener("click", loadInterfaces);
    $("optInject").checked = store.get("inject", true);
    $("optInject").addEventListener("change", (e) => store.set("inject", e.target.checked));
    $("btnRecord").addEventListener("click", toggleRecord);

    $("btnImport").addEventListener("click", () => $("fileInput").click());
    $("setupOpen").addEventListener("click", () => { $("setup").hidden = true; S.setupDismissed = true; $("fileInput").click(); });
    $("setupClose").addEventListener("click", () => { $("setup").hidden = true; S.setupDismissed = true; });
    $("setupRetry").addEventListener("click", async () => {
      const env = await api("/api/env");
      setEnv(env);
      if (env.usbpcap) { $("setup").hidden = true; loadInterfaces(); }
      else toast("USBPcap wurde weiterhin nicht gefunden. Nach der Installation ist ein Neustart nötig.", true);
    });
    $("fileInput").addEventListener("change", (e) => { importFile(e.target.files[0]); e.target.value = ""; });

    let dragDepth = 0;
    window.addEventListener("dragenter", (e) => { if (e.dataTransfer && [...e.dataTransfer.types].includes("Files")) { dragDepth++; document.body.classList.add("dropzone"); } });
    window.addEventListener("dragleave", () => { dragDepth = Math.max(0, dragDepth - 1); if (!dragDepth) document.body.classList.remove("dropzone"); });
    window.addEventListener("dragover", (e) => e.preventDefault());
    window.addEventListener("drop", (e) => {
      e.preventDefault();
      dragDepth = 0;
      document.body.classList.remove("dropzone");
      const f = e.dataTransfer.files[0];
      if (f) importFile(f);
    });

    const menu = $("exportMenu");
    $("btnExport").addEventListener("click", (e) => { e.stopPropagation(); menu.classList.toggle("open"); });
    menu.querySelector(".menu-pop").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-export]");
      if (!b) return;
      menu.classList.remove("open");
      exportKind(b.dataset.export);
    });
    document.addEventListener("click", (e) => { if (!menu.contains(e.target)) menu.classList.remove("open"); });

    $("btnClear").addEventListener("click", async () => {
      try { await api("/api/clear", { method: "POST" }); } catch (e) { toast(e.message, true); }
    });

    $("stFile").addEventListener("click", (e) => {
      if (e.target.id === "revealDir") api("/api/reveal", { method: "POST" }).catch(() => {});
    });

    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f") { e.preventDefault(); $("fSearch").focus(); $("fSearch").select(); }
      if (e.key === "Escape") menu.classList.remove("open");
    });

    const split = $("splitter");
    const detail = $("detail");
    const savedH = store.get("detailH", null);
    if (savedH) detail.style.height = savedH + "px";
    split.addEventListener("mousedown", (e) => {
      e.preventDefault();
      const y0 = e.clientY;
      const h0 = detail.getBoundingClientRect().height;
      split.classList.add("drag");
      const move = (ev) => {
        const max = $("view-packets").getBoundingClientRect().height - 160;
        const h = Math.max(120, Math.min(max, h0 - (ev.clientY - y0)));
        detail.style.height = h + "px";
      };
      const up = () => {
        split.classList.remove("drag");
        store.set("detailH", Math.round(detail.getBoundingClientRect().height));
        window.removeEventListener("mousemove", move);
        window.removeEventListener("mouseup", up);
        scheduleRender();
      };
      window.addEventListener("mousemove", move);
      window.addEventListener("mouseup", up);
    });
  }

  function focusVirtual() {
    S.filter.dev = "0.1";
    S.filter.ep = "";
    deviceOptionsDirty = true;
    renderFilterOptions();
    rebuildView();
    setFollow(true);
    setTab("packets");
  }

  window.UL = { focusVirtual, S, api, esc, toast, store, copy, fmtNum, fmtBytes, devLabel, epLabel, hexToBytes, decodeBytes, textHtmlStr, isText, setTab: (t) => setTab(t), select: (i, s) => select(i, s), setFollow: (v) => setFollow(v), get encodings() { return ENCODINGS; } };
  wireLayout();
  wire();
  connect();
  loadInterfaces();
})();
