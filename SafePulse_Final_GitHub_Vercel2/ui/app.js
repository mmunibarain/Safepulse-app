/* SafePulse - frontend <-> backend glue. Har page ye file load karta hai. */
(function () {
  const API = location.origin;
  const page = location.pathname;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const store = {
    get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch (e) {} },
    del(k) { try { localStorage.removeItem(k); } catch (e) {} },
  };
  const TOKEN = store.get('sp-token');
  const isRegister = page.includes('/register/');
  const go = (folder) => (location.href = '../' + folder + '/code.html');
  if (!TOKEN && !isRegister) { go('register'); return; }

  async function api(path, method = 'GET', body) {
    const headers = { 'Content-Type': 'application/json' };
    if (TOKEN) headers['X-User'] = TOKEN;
    const res = await fetch(API + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
    if (res.status === 401 && !isRegister) { store.del('sp-token'); go('register'); throw new Error('Login chahiye'); }
    if (!res.ok) {
      let m = ''; try { m = (await res.json()).detail; } catch (e) {}
      throw new Error(m || res.status);
    }
    return res.json();
  }
  const getAlertId = () => sessionStorage.getItem('alertId');
  const setAlertId = (id) => sessionStorage.setItem('alertId', id);
  const onboarded = () => store.get('sp-onboarded') === '1';

  // ---------- REGISTER / LOGIN PAGE ----------
  if (isRegister) {
    const regForm = $('#reg-form'), logForm = $('#log-form');
    const tabReg = $('#tab-reg'), tabLog = $('#tab-log'), err = $('#form-error');
    const show = (login) => {
      regForm.hidden = login; logForm.hidden = !login; err.hidden = true;
      tabReg.setAttribute('aria-selected', String(!login)); tabLog.setAttribute('aria-selected', String(login));
      tabReg.classList.toggle('sp-tab-on', !login); tabLog.classList.toggle('sp-tab-on', login);
    };
    tabReg.addEventListener('click', () => show(false));
    tabLog.addEventListener('click', () => show(true));
    show(false);
    const fail = (m) => { err.textContent = m; err.hidden = false; err.scrollIntoView({ block: 'center' }); };
    const done = (r) => {
      store.set('sp-token', r.token); store.del('sp-onboarded'); sessionStorage.removeItem('sp-place');
      go(r.fresh ? 'emergency_onboarding_permissions' : 'home_protection_dashboard');
    };
    const otpBtn = $('#send-otp-btn'), otpInfo = $('#otp-info');
    if (otpBtn) {
      otpBtn.addEventListener('click', async () => {
        err.hidden = true; if (otpInfo) otpInfo.hidden = true;
        const phone = $('#reg-phone').value.trim();
        if (!phone) { fail('Pehle apna mobile number likhein'); return; }
        otpBtn.disabled = true; otpBtn.textContent = 'Sending...';
        try {
          const r = await api('/api/auth/send-otp', 'POST', { phone, website: ($('#reg-website') || { value: '' }).value });
          if (otpInfo) {
            otpInfo.textContent = r.demoOtp
              ? 'Demo OTP: ' + r.demoOtp + ' (Twilio set karne par asli SMS jayega)'
              : '6-digit OTP SMS bhej diya gaya hai! 10 min ke andar enter karein.';
            otpInfo.hidden = false;
          }
          if (r.demoOtp) $('#reg-otp').value = r.demoOtp;
          let wait = 30;
          const iv = setInterval(() => {
            wait -= 1;
            if (wait <= 0) { clearInterval(iv); otpBtn.disabled = false; otpBtn.textContent = 'Resend OTP'; }
            else otpBtn.textContent = wait + 's';
          }, 1000);
        } catch (ex) { fail(ex.message); otpBtn.disabled = false; otpBtn.textContent = 'Send OTP'; }
      });
    }
    regForm.addEventListener('submit', async (e) => {
      e.preventDefault(); err.hidden = true;
      const v = (id) => $('#' + id).value.trim();
      const btn = $('#reg-submit'); btn.disabled = true;
      try {
        const r = await api('/api/register', 'POST', {
          name: v('reg-name'), phone: v('reg-phone'), pin: v('reg-pin'),
          otp_code: v('reg-otp'), website: ($('#reg-website') || { value: '' }).value,
          blood_type: v('reg-blood'), allergies: v('reg-allergies'),
          contact_name: v('reg-c-name'), contact_phone: v('reg-c-phone'), contact_relation: v('reg-c-rel'),
        });
        done({ token: r.token, fresh: true });
      } catch (ex) { fail(ex.message); btn.disabled = false; }
    });
    logForm.addEventListener('submit', async (e) => {
      e.preventDefault(); err.hidden = true;
      const btn = $('#log-submit'); btn.disabled = true;
      try {
        const r = await api('/api/login', 'POST', { phone: $('#log-phone').value.trim(), pin: $('#log-pin').value.trim() });
        store.set('sp-onboarded', '1'); store.set('sp-token', r.token); go('home_protection_dashboard');
      } catch (ex) { fail(ex.message); btn.disabled = false; }
    });
    return;
  }

  // ---------- ASLI USER KA DATA: sample naam/location ki jagah ----------
  const D = { name: '', lat: null, lng: null, place: sessionStorage.getItem('sp-place') || '', batt: null, blood: '' };
  const tracked = [];
  (function collect() {
    const re = /Islamabad|33\.7|Ayesha|84%|Kohsar|Blood: O\+/;
    const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    while (w.nextNode()) if (re.test(w.currentNode.nodeValue)) tracked.push([w.currentNode, w.currentNode.nodeValue]);
  })();
  const coords = () => D.lat == null ? 'GPS ka intezar' :
    Math.abs(D.lat).toFixed(4) + '° ' + (D.lat >= 0 ? 'N' : 'S') + ', ' + Math.abs(D.lng).toFixed(4) + '° ' + (D.lng >= 0 ? 'E' : 'W');
  const placeTxt = () => D.place || (D.lat == null ? 'Location dhoond rahe hain...' : 'Aap ki location');
  const RULES = [
    [/Sector F-7\/2, Islamabad/g, () => placeTxt()],
    [/33\.7294° N, 73\.0931° E \(F-6 Markaz\)/g, () => coords() + ' (' + placeTxt() + ')'],
    [/33\.7(215|294)° N, 73\.0(433|931)° E/g, () => coords()],
    [/33\.72°N/g, () => D.lat == null ? '--' : Math.abs(D.lat).toFixed(2) + '°' + (D.lat >= 0 ? 'N' : 'S')],
    [/Kohsar (PS|Police) · [0-9.]+ km( away)?/g, () => 'Nearest police station'],
    [/Ayesha Khan/g, () => D.name || 'Aap'],
    [/Ayesha/g, () => (D.name || 'Aap').split(' ')[0]],
    [/Blood: O\+/g, () => 'Blood: ' + (D.blood || 'unknown')],
    [/84%/g, () => D.batt == null ? '--' : D.batt + '%'],
    [/Islamabad/g, () => placeTxt()],
  ];
  function render() {
    tracked.forEach(([n, orig]) => {
      let t = orig; RULES.forEach(([re, fn]) => { t = t.replace(re, fn()); }); n.nodeValue = t;
    });
  }
  const distM = (a1, o1, a2, o2) => {
    const r = Math.PI / 180, R = 6371000, dA = (a2 - a1) * r, dO = (o2 - o1) * r;
    const h = Math.sin(dA / 2) ** 2 + Math.cos(a1 * r) * Math.cos(a2 * r) * Math.sin(dO / 2) ** 2;
    return 2 * R * Math.asin(Math.sqrt(h));
  };
  let placeAt = null, placeLookupAt = 0, placeLookupSeq = 0;
  async function lookupPlace(lat, lng) {
    const now = Date.now();
    if (placeAt && now - placeLookupAt < 1000) return;
    if (D.place && placeAt && distM(placeAt.lat, placeAt.lng, lat, lng) < 500) return;
    placeAt = { lat, lng }; placeLookupAt = now;
    const seq = ++placeLookupSeq;
    try {
      const r = await fetch('https://nominatim.openstreetmap.org/reverse?format=jsonv2&zoom=16&lat=' + lat + '&lon=' + lng,
        { signal: AbortSignal.timeout(8000) });
      if (!r.ok) throw new Error('Reverse geocoding failed');
      const a = (await r.json()).address || {};
      const place = [a.suburb || a.neighbourhood || a.road, a.city || a.town || a.village || a.state].filter(Boolean).join(', ');
      if (seq !== placeLookupSeq) return;
      D.place = place || 'Current GPS location';
      sessionStorage.setItem('sp-place', D.place);
      render();
    } catch (e) { if (seq === placeLookupSeq) console.warn('Place lookup failed:', e.message); }
  }
  render();
  api('/api/me').then((m) => { D.name = m.name; render(); }).catch(() => {});
  api('/api/dashboard').then((d) => {
    D.lat = d.location.lat; D.lng = d.location.lng; D.batt = d.batteryPct; render();
    if (D.lat != null) lookupPlace(D.lat, D.lng);
  }).catch(() => {});
  api('/api/medical-id').then((m) => { D.blood = m.blood_type; render(); }).catch(() => {});

  const replaceText = (from, to) => {
    const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    while (w.nextNode()) if (w.currentNode.nodeValue.trim() === from) w.currentNode.nodeValue = to;
  };

  async function startAlert(kind) {
    try {
      const a = kind
        ? await api('/api/demo/' + kind, 'POST')
        : await api('/api/sos/trigger', 'POST', { emergencyType: 'sos', triggerSource: 'manual_sos' });
      setAlertId(a.alertId);
      go('active_alert_15s_countdown');
    } catch (e) { alert('Alert shuru nahi hua: ' + e.message); }
  }

  function syncToggles(buttons, keys, getState, setState) {
    getState().then((st) => {
      buttons.forEach((b, i) => {
        const want = !!st[keys[i]];
        if ((b.getAttribute('aria-checked') === 'true') !== want) b.click();
      });
      buttons.forEach((b, i) =>
        b.addEventListener('click', () =>
          setTimeout(() => setState(keys[i], b.getAttribute('aria-checked') === 'true').catch(() => {}), 0)));
    }).catch(() => {});
  }

  const toast = (msg) => {
    const t = document.createElement('div'); t.textContent = msg;
    t.style.cssText = 'position:fixed;top:14px;left:50%;transform:translateX(-50%);z-index:99999;background:#111827;color:#fff;padding:10px 16px;border-radius:999px;font:14px system-ui;box-shadow:0 4px 16px rgba(0,0,0,.35)';
    document.body.appendChild(t); setTimeout(() => t.remove(), 5000);
  };

  // <<pure>>
  const THRESH = { Low: { acc: 45, snatch: 30, shake: 22, quake: 5.5 }, Balanced: { acc: 35, snatch: 22, shake: 18, quake: 4.5 }, High: { acc: 28, snatch: 18, shake: 14, quake: 4.0 } };
  function classifySpike(m, T, speedBefore) {
    if (m >= T.acc && (speedBefore >= 5 || m >= T.acc * 1.6)) return 'accident';
    if (m >= T.snatch) return 'jerk';
    return null;
  }
  function isSnatch(speedBefore, maxSpeedAfter) { return speedBefore <= 1.5 && maxSpeedAfter >= 2.5; }
  function pickQuake(quakes, minMag, seen, now) {
    return quakes.find((q) => q.mag >= minMag && now - q.time < 20 * 60000 && !seen.includes(q.id)) || null;
  }
  // <</pure>>

  // ---------- SIREN (Dual-tone WebAudio emergency wail) ----------
  const siren = (() => {
    let ctx = null, osc1 = null, osc2 = null, filter = null, gain = null, timer = null, on = false, muted = false;
    const label = () => $('#siren-status-text');
    const wail = () => {
      if (!osc1 || !osc2 || !ctx) return;
      const t = ctx.currentTime;
      osc1.frequency.cancelScheduledValues(t);
      osc2.frequency.cancelScheduledValues(t);
      osc1.frequency.setValueAtTime(680, t);
      osc1.frequency.linearRampToValueAtTime(1220, t + 0.55);
      osc1.frequency.linearRampToValueAtTime(680, t + 1.1);
      osc2.frequency.setValueAtTime(1020, t);
      osc2.frequency.linearRampToValueAtTime(1830, t + 0.55);
      osc2.frequency.linearRampToValueAtTime(1020, t + 1.1);
    };
    const begin = () => {
      if (osc1 || !ctx) return;
      osc1 = ctx.createOscillator(); osc2 = ctx.createOscillator();
      filter = ctx.createBiquadFilter(); gain = ctx.createGain();
      osc1.type = 'sawtooth'; osc2.type = 'triangle';
      filter.type = 'lowpass'; filter.frequency.value = 2400;
      const g2 = ctx.createGain(); g2.gain.value = 0.25;
      gain.gain.value = muted ? 0 : 0.42;
      osc1.connect(filter); osc2.connect(g2); g2.connect(filter);
      filter.connect(gain); gain.connect(ctx.destination);
      osc1.start(); osc2.start();
      wail(); timer = setInterval(wail, 1100);
    };
    async function start() {
      if (on) return; on = true;
      const AC = window.AudioContext || window.webkitAudioContext;
      if (!AC) return;
      if (!ctx) ctx = new AC();
      try { await ctx.resume(); } catch (e) {}
      if (ctx.state === 'running') {
        begin(); const s = label(); if (s) s.textContent = muted ? 'Siren Muted' : 'Siren Beacon Active';
      } else {
        const s = label(); if (s) s.textContent = 'Siren ke liye screen ko ek baar touch karein';
        const evs = ['pointerdown', 'touchstart', 'keydown', 'click'];
        const cleanup = () => evs.forEach((e) => document.removeEventListener(e, unlock, true));
        const unlock = async () => {
          try { await ctx.resume(); } catch (e) {}
          if (on && ctx.state === 'running') { begin(); const s2 = label(); if (s2) s2.textContent = muted ? 'Siren Muted' : 'Siren Beacon Active'; }
          cleanup();
        };
        evs.forEach((e) => document.addEventListener(e, unlock, true));
      }
      if (navigator.vibrate) navigator.vibrate(Array(20).fill([600, 250]).flat());
    }
    function stop() {
      on = false; clearInterval(timer); timer = null;
      try { if (osc1) osc1.stop(); } catch (e) {}
      try { if (osc2) osc2.stop(); } catch (e) {}
      osc1 = null; osc2 = null; filter = null;
      if (navigator.vibrate) navigator.vibrate(0);
    }
    function setMuted(m) {
      muted = m; if (gain) gain.gain.value = m ? 0 : 0.42;
      if (m && navigator.vibrate) navigator.vibrate(0);
      const s = label(); if (s && on) s.textContent = m ? 'Siren Muted' : 'Siren Beacon Active';
    }
    return { start, stop, setMuted, isRunning: () => on };
  })();
  window.addEventListener('pagehide', () => siren.stop());

  // ---------- FAKE POWER-OFF DECOY ----------
  const decoy = (() => {
    let el = null, wake = null;
    function hide() {
      if (el) { el.remove(); el = null; }
      sessionStorage.removeItem('sp-decoy');
      try { if (wake) wake.release(); } catch (e) {} wake = null;
      try { if (document.fullscreenElement) document.exitFullscreen(); } catch (e) {}
    }
    function show() {
      if (el) return;
      sessionStorage.setItem('sp-decoy', '1');
      el = document.createElement('div'); el.id = 'sp-decoy';
      el.style.cssText = 'position:fixed;inset:0;z-index:2147483647;background:#000;color:#9ca3af;display:flex;align-items:center;justify-content:center;font-family:system-ui,sans-serif;user-select:none;-webkit-user-select:none;touch-action:none;cursor:none';
      el.innerHTML = '<style>@keyframes spdc{to{transform:rotate(360deg)}}</style>' +
        '<div class="msg" style="text-align:center"><div style="width:34px;height:34px;border:3px solid #374151;border-top-color:#9ca3af;border-radius:50%;margin:0 auto 14px;animation:spdc 1s linear infinite"></div><div style="font-size:18px">Shutting down…</div></div>' +
        '<div class="hot" style="position:absolute;top:0;left:0;width:96px;height:96px"></div>';
      document.body.appendChild(el);
      el.addEventListener('contextmenu', (e) => e.preventDefault());
      setTimeout(() => { const m = $('.msg', el || document); if (m) m.style.display = 'none'; }, 3200);
      let taps = [];
      $('.hot', el).addEventListener('click', async () => {  // chupa hua raasta: 5 tap top-left + PIN
        const now = Date.now(); taps = taps.filter((t) => now - t < 5000); taps.push(now);
        if (taps.length < 5) return; taps = [];
        const preview = sessionStorage.getItem('sp-decoy-preview') === '1';
        if (preview) { sessionStorage.removeItem('sp-decoy-preview'); hide(); toast('Fake Power-Off preview band ho gaya'); return; }
        const pin = prompt('Emergency PIN dalein (unlock karne ke liye):'); if (pin === null) return;
        try { await api('/api/emergency-pin/verify', 'POST', { pin }); hide(); toast('Shield unlocked'); }
        catch (e) { toast(e.message || 'Galat PIN'); }
      });
      try { if (navigator.wakeLock) navigator.wakeLock.request('screen').then((w) => { wake = w; }).catch(() => {}); } catch (e) {}
      try { if (document.documentElement.requestFullscreen) document.documentElement.requestFullscreen().catch(() => {}); } catch (e) {}
    }
    return { show, hide };
  })();
  if (sessionStorage.getItem('sp-decoy') === '1') decoy.show();

  // ---------- Settings (sensitivity, shield, sensors) ----------
  let cfg = { sensors: {}, shield: {}, sens: 'Balanced' };
  async function loadCfg() {
    try {
      const [d, sh, st] = await Promise.all([api('/api/dashboard'), api('/api/shield'), api('/api/settings')]);
      cfg = { sensors: d.sensors, shield: sh, sens: st.sensitivity };
    } catch (e) {}
  }
  loadCfg(); setInterval(loadCfg, 60000);

  // ---------- ASLI GPS (status patti ke saath) ----------
  let onFix = null, lastFixAt = null, lastAcc = null, gpsMsg = '', watchId = null;
  const pill = document.createElement('div');
  pill.style.cssText = 'position:fixed;left:10px;bottom:78px;z-index:9999;background:rgba(17,24,39,.9);color:#fff;font:12px/1.3 system-ui,sans-serif;padding:7px 12px;border-radius:999px;max-width:86vw;cursor:pointer';
  pill.title = 'Dobara koshish ke liye click karein';
  document.body.appendChild(pill);
  const showPill = () => {
    if (gpsMsg) { pill.textContent = '📍 ' + gpsMsg; return; }
    if (lastFixAt == null) { pill.textContent = '📍 Location dhoond rahe hain…'; return; }
    const ago = Math.round((Date.now() - lastFixAt) / 1000);
    pill.textContent = '📍 ±' + lastAcc + ' m · ' + (ago < 3 ? 'abhi' : ago + 's pehle') + (lastAcc > 500 ? ' (kam sahi: Wi-Fi/IP se)' : '');
  };
  setInterval(showPill, 2000); showPill();
  function onPos(p) {
    gpsMsg = ''; lastFixAt = Date.now(); lastAcc = Math.round(p.coords.accuracy);
    D.lat = p.coords.latitude; D.lng = p.coords.longitude;
    api('/api/location', 'PUT', { lat: D.lat, lng: D.lng, accuracy_m: lastAcc,
      label: D.lat.toFixed(4) + ', ' + D.lng.toFixed(4) }).catch(() => {});
    render(); lookupPlace(D.lat, D.lng); showPill();
    if (onFix) onFix(p);
  }
  function startWatch(high) {
    if (!navigator.geolocation) { gpsMsg = 'Is browser mein location support nahi hai'; showPill(); return; }
    if (!window.isSecureContext && location.hostname !== 'localhost' && location.hostname !== '127.0.0.1') {
      gpsMsg = 'Live GPS ke liye HTTPS connection zaroori hai'; showPill(); return;
    }
    if (watchId != null) navigator.geolocation.clearWatch(watchId);
    watchId = navigator.geolocation.watchPosition(onPos, (err) => {
      if (err.code === 1) gpsMsg = 'Location band hai. Address bar ke lock icon > Location > Allow karein, phir yahan click karein';
      else if (high) { startWatch(false); return; }  // high accuracy na mile to normal accuracy
      else gpsMsg = err.code === 3 ? 'Location mein der lag rahi hai, dobara koshish ho rahi hai…' : 'Location nahi mil rahi (phone/laptop ki location on karein)';
      showPill();
    }, { enableHighAccuracy: high, maximumAge: high ? 0 : 30000, timeout: high ? 15000 : 30000 });
  }
  pill.addEventListener('click', () => { gpsMsg = ''; lastFixAt = null; startWatch(true); showPill(); });
  startWatch(true);
  window.addEventListener('pagehide', () => {
    if (watchId != null && navigator.geolocation) navigator.geolocation.clearWatch(watchId);
  });

  // ---------- ASLI BATTERY (live) + LAST-GASP ----------
  // Battery API sirf Chrome/Edge/Android par hai. Safari (iPhone) aur Firefox mein '--' dikhta hai.
  if (navigator.getBattery) navigator.getBattery().then((b) => {
    let sent = null;
    const upd = () => {
      D.batt = Math.round(b.level * 100); render();
      if (sent !== D.batt) { sent = D.batt; api('/api/location', 'PUT', { battery_pct: D.batt }).catch(() => {}); }
      if (b.level <= 0.03 && !b.charging && cfg.shield.last_gasp && !sessionStorage.getItem('sp-gasp')) {
        sessionStorage.setItem('sp-gasp', '1');  // battery khatam hone se pehle aakhri alert
        api('/api/shield/last-gasp', 'POST').then((a) => setAlertId(a.alertId)).catch(() => {});
      }
    };
    upd(); b.addEventListener('levelchange', upd); b.addEventListener('chargingchange', upd);
  });

  // ---------- DETECTION: accident / snatch / earthquake ----------
  const QUIET = /active_alert|loading_navigation|live_tracking/.test(page);
  if (!QUIET) {
    const hist = []; let lastFix = null;
    onFix = (p) => {
      const now = Date.now(); let v = p.coords.speed;
      if ((v == null || v < 0) && lastFix) {
        const dt = (now - lastFix.t) / 1000;
        if (dt >= 0.5 && dt <= 15) {
          const R = 6371000, r = Math.PI / 180, dLat = (p.coords.latitude - lastFix.lat) * r, dLng = (p.coords.longitude - lastFix.lng) * r;
          const h = Math.sin(dLat / 2) ** 2 + Math.cos(lastFix.lat * r) * Math.cos(p.coords.latitude * r) * Math.sin(dLng / 2) ** 2;
          v = 2 * R * Math.asin(Math.sqrt(h)) / dt;
        }
      }
      lastFix = { t: now, lat: p.coords.latitude, lng: p.coords.longitude };
      if (v != null && v >= 0) { hist.push({ t: now, v }); if (hist.length > 60) hist.shift(); }
    };
    const maxSpeed = (from, to) => hist.filter((h) => h.t >= from && h.t <= to).reduce((m, h) => Math.max(m, h.v), 0);

    let busy = false;
    async function fire(kind, source, silent) {
      if (busy || Date.now() - Number(sessionStorage.getItem('sp-last-trig') || 0) < 120000) return;
      busy = true;
      try {
        const a = await api('/api/sos/trigger', 'POST', { emergencyType: kind, triggerSource: source, immediate: !!silent });
        sessionStorage.setItem('sp-last-trig', String(Date.now())); setAlertId(a.alertId);
        if (!silent) go('active_alert_15s_countdown');
        else if (cfg.shield.fake_poweroff) decoy.show();
        else toast('Snatch alert chupke se bhej diya gaya');
      } catch (e) { console.warn('alert fail:', e.message); }
      busy = false;
    }

    let lastSpike = 0, pending = null, prevG = null, shakeTimes = [], lastShakeAt = 0;
    window.__spLive = { accel: 0, gForce: 0, shakes: 0, lastEvent: 'Idle' };
    function onMotion(e) {
      const g = e.accelerationIncludingGravity; if (!g) return;
      const m = Math.hypot(g.x || 0, g.y || 0, g.z || 0), now = Date.now();
      const delta = prevG ? Math.hypot((g.x || 0) - prevG.x, (g.y || 0) - prevG.y, (g.z || 0) - prevG.z) : 0;
      prevG = { x: g.x || 0, y: g.y || 0, z: g.z || 0 };
      const T = THRESH[cfg.sens] || THRESH.Balanced;
      window.__spLive.accel = Math.round(m * 10) / 10;
      window.__spLive.gForce = Math.round((m / 9.81) * 10) / 10;

      // 1) 3x SHAKE-TO-SOS LOGIC
      if (cfg.sensors.voice_shake && delta >= T.shake && now - lastShakeAt > 350) {
        lastShakeAt = now;
        shakeTimes = shakeTimes.filter((t) => now - t < 2600);
        shakeTimes.push(now);
        window.__spLive.shakes = shakeTimes.length;
        window.__spLive.lastEvent = 'Shake ' + shakeTimes.length + '/3';
        if (shakeTimes.length >= 3) {
          shakeTimes = [];
          window.__spLive.shakes = 0;
          lastSpike = now;
          toast('3x Shake detected! SOS start ho raha hai…');
          fire('sos', 'shake_3x', false);
          return;
        }
      }

      if (now - lastSpike < 1500) return;

      // 2) ACCIDENT / IMPACT DETECTION
      const kind = classifySpike(m, T, maxSpeed(now - 5000, now));
      if (kind === 'accident' && cfg.sensors.accident) {
        lastSpike = now;
        window.__spLive.lastEvent = 'Impact ' + window.__spLive.gForce + 'G';
        fire('accident', 'impact_' + Math.round(m) + 'ms2', false);
        return;
      }

      // 3) ANTI-SNATCH (Jerk + speed spike OR severe sudden snatch fallback)
      if (kind && m >= T.snatch && cfg.sensors.anti_snatch && !pending) {
        lastSpike = now;
        window.__spLive.lastEvent = 'Jerk detected';
        const before = maxSpeed(now - 4000, now);
        if (m >= T.snatch * 1.45) {
          window.__spLive.lastEvent = 'Snatch triggered';
          fire('snatch', 'snatch_severe_jerk', true);
          return;
        }
        pending = setTimeout(() => {
          pending = null;
          if (isSnatch(before, maxSpeed(now, Date.now()))) {
            window.__spLive.lastEvent = 'Snatch confirmed';
            fire('snatch', 'snatch_jerk_speed', true);
          }
        }, 6000);
      }
    }
    if (typeof DeviceMotionEvent !== 'undefined') {
      if (typeof DeviceMotionEvent.requestPermission === 'function') {  // iPhone: ek baar tap zaroori
        const once = async () => {
          document.removeEventListener('click', once, true);
          try { if ((await DeviceMotionEvent.requestPermission()) === 'granted') window.addEventListener('devicemotion', onMotion); } catch (e) {}
        };
        document.addEventListener('click', once, true);
      } else window.addEventListener('devicemotion', onMotion);
    }

    async function checkQuakes() {
      if (!cfg.sensors.earthquake || D.lat == null) return;
      try {
        const r = await api('/api/earthquakes');
        const seen = JSON.parse(store.get('sp-quakes') || '[]');
        const q = pickQuake(r.quakes, (THRESH[cfg.sens] || THRESH.Balanced).quake, seen, Date.now());
        if (q) { seen.push(q.id); store.set('sp-quakes', JSON.stringify(seen.slice(-30))); fire('earthquake', 'usgs_m' + q.mag); }
      } catch (e) {}
    }
    setTimeout(checkQuakes, 6000); setInterval(checkQuakes, 60000);
  }

  // ---------- ONBOARDING ----------
  if (page.includes('emergency_onboarding_permissions')) {
    const toggles = $$('.perm-toggle');
    const ask = {
      0: () => navigator.geolocation && navigator.geolocation.getCurrentPosition(() => {}, () => {}),
      1: () => navigator.mediaDevices && navigator.mediaDevices.getUserMedia({ audio: true })
        .then((s) => s.getTracks().forEach((t) => t.stop())).catch(() => {}),
      2: () => (window.DeviceMotionEvent && DeviceMotionEvent.requestPermission)
        ? DeviceMotionEvent.requestPermission().catch(() => {}) : null,
    };
    syncToggles(toggles, ['gps', 'mic', 'motion', 'offline_sms'],
      () => api('/api/permissions'),
      (k, v) => api('/api/permissions/' + k + '?enabled=' + v, 'PUT'));
    toggles.forEach((b, i) => b.addEventListener('click', (e) => {
      if (e.isTrusted && ask[i]) setTimeout(() => b.getAttribute('aria-checked') === 'true' && ask[i](), 0);
    }));
    const done = $('#grant-all-btn');
    if (done) done.addEventListener('click', async (e) => {
      e.preventDefault(); store.set('sp-onboarded', '1');
      for (const i of [0, 1, 2]) { try { await ask[i](); } catch (err) {} }
      go('home_protection_dashboard');
    });
  }

  // ---------- HOME ----------
  if (page.includes('home_protection_dashboard')) {
    if (!onboarded() && !sessionStorage.getItem('sp-asked')) {
      sessionStorage.setItem('sp-asked', '1'); go('emergency_onboarding_permissions');
    }
    const sos = $('#sos-trigger-btn');
    if (sos) sos.addEventListener('click', (e) => { e.preventDefault(); startAlert(); });
    syncToggles($$('.sensor-toggle'), ['accident', 'earthquake', 'voice_shake', 'anti_snatch'],
      () => api('/api/dashboard').then((d) => d.sensors),
      (k, v) => api('/api/sensors/' + k + '?enabled=' + v, 'PUT'));
  }

  // ---------- COUNTDOWN (local clock + siren) ----------
  if (page.includes('active_alert_15s_countdown')) {
    const secs = $('#countdown-seconds'), ring = $('#countdown-ring');
    const badge = $('span[role="status"] span.font-label');
    const cancelBtn = $('a[role="button"]');
    const muteBtn = $('button[aria-label="Mute Siren"]');
    let id = getAlertId(), endAt = null, stopped = false;
    const draw = () => {
      if (endAt == null) return;
      const ms = Math.max(0, endAt - Date.now());
      if (secs) secs.textContent = Math.ceil(ms / 1000) + 's';
      if (ring) ring.style.strokeDashoffset = 490.09 * (1 - ms / 15000);
    };
    const ticker = setInterval(draw, 100);
    const finish = (next, delay) => { stopped = true; clearInterval(ticker); siren.stop(); setTimeout(() => go(next), delay); };
    async function poll() {
      if (stopped) return;
      let wait = 1000;
      try {
        if (!id) { const a0 = await api('/api/sos/trigger', 'POST', { emergencyType: 'sos', triggerSource: 'manual_sos' }); id = a0.alertId; setAlertId(id); }
        const t0 = Date.now();
        const a = await api('/api/alerts/' + id);
        if (badge) badge.textContent = a.title.toUpperCase();
        if (a.status === 'countdown') {
          endAt = Date.now() + a.remainingMs - (Date.now() - t0) / 2;  // network delay ka hisab
          if (!a.silent) siren.start();
          if (a.remainingMs < 1500) wait = 400;
        } else if (a.status === 'active') {
          endAt = Date.now(); draw(); finish('loading_navigation_transition', 1200); return;
        } else { finish('home_protection_dashboard', 0); return; }
      } catch (e) { console.error(e); }
      setTimeout(poll, wait);
    }
    poll();
    if (muteBtn) muteBtn.addEventListener('click', () => siren.setMuted(muteBtn.getAttribute('aria-pressed') === 'true'));
    if (cancelBtn) cancelBtn.addEventListener('click', async (e) => {
      e.preventDefault(); siren.stop();
      try { await api('/api/alerts/' + id + '/cancel', 'POST'); } catch (err) {}
      stopped = true; go('home_protection_dashboard');
    });
  }

  // ---------- LOADING ----------
  if (page.includes('loading_navigation_transition') && getAlertId()) {
    setTimeout(() => go('live_tracking_responder_map'), 3500);
  }

  // ---------- LIVE MAP ----------
  if (page.includes('live_tracking_responder_map')) {
    const id = getAlertId();
    const safeBtn = $('a[role="button"]');
    if (safeBtn) safeBtn.addEventListener('click', async (e) => {
      e.preventDefault();
      if (id) { try { await api('/api/alerts/' + id + '/safe', 'POST'); } catch (err) {} }
      go('home_protection_dashboard');
    });
    const mapSec = $('section[aria-label="Live Responder Vector Map"]');
    if (mapSec && id) {
      const f = document.createElement('iframe');
      f.src = '/track/' + id + '?embed=1';
      f.style.cssText = 'position:absolute;inset:0;width:100%;height:100%;border:0;z-index:5';
      mapSec.appendChild(f);
      const share = document.createElement('button');
      share.textContent = 'Share live link';
      share.style.cssText = 'position:absolute;right:10px;bottom:10px;z-index:6;background:#2563eb;color:#fff;border:0;border-radius:8px;padding:8px 12px;font-size:13px';
      share.onclick = () => {
        const link = location.origin + '/track/' + id;
        (navigator.clipboard ? navigator.clipboard.writeText(link) : Promise.reject()).then(
          () => alert('Link copy ho gaya:\n' + link), () => prompt('Link copy karein:', link));
      };
      mapSec.appendChild(share);
    }
    if (id) api('/api/alerts/' + id + '/tracking').then((t) => {
      const times = $$('span').filter((s) => /^\d\d:\d\d:\d\d$/.test(s.textContent.trim()));
      if (t.timeline[1] && times[0]) times[0].textContent = t.timeline[1].time;
      if (t.timeline[2] && times[1]) times[1].textContent = t.timeline[2].time;
      replaceText('O+', t.bloodType || 'N/A');
    }).catch(() => {});
  }

  // ---------- CONTACTS + MEDICAL ID ----------
  if (page.includes('emergency_contacts_medical_id')) {
    const list = $('#contacts-list');
    const countText = $('#contacts-count-text');
    const tpl = list.firstElementChild.cloneNode(true);
    const sec = $('section[aria-label="Digital Medical ID"]');
    const label = (t) => $$('span', sec).find((s) => s.textContent.trim() === t);

    async function renderContacts() {
      const [cs, med] = await Promise.all([api('/api/contacts'), api('/api/medical-id')]);
      list.innerHTML = '';
      if (!cs.length) {
        list.innerHTML = '<p class="rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Abhi koi emergency contact save nahi hai. Upar “Add Trusted Contact” dabaa kar naam aur phone number add karein.</p>';
      }
      cs.forEach((c) => {
        const el = tpl.cloneNode(true);
        const avatar = $('.rounded-full', el);
        avatar.textContent = c.name.split(' ').map((w) => w[0]).slice(0, 2).join('').toUpperCase();
        avatar.style.cursor = 'pointer'; avatar.title = 'Delete karne ke liye click karein';
        avatar.addEventListener('click', async () => {
          if (confirm(c.name + ' ko delete karein?')) { await api('/api/contacts/' + c.id, 'DELETE'); renderContacts(); }
        });
        const sp = $$('.flex-wrap span', el);
        sp[0].textContent = c.name; if (sp[1]) sp[1].textContent = c.relation;
        $('span.font-mono', el).textContent = c.phone + ' · ' + (c.channel || 'SMS');
        const call = $('a[href^="tel:"]', el);
        if (call) { call.href = 'tel:' + c.phone; call.setAttribute('aria-label', 'Call ' + c.name); }
        list.appendChild(el);
      });
      if (countText) countText.textContent = cs.length + ' Trusted · ' + (med.blood_type || 'Blood: set karein');
    }
    renderContacts().catch((e) => {
      list.innerHTML = '';
      const error = document.createElement('p');
      error.className = 'rounded-xl bg-red-100 p-gutter-md text-body-sm text-red-800';
      error.textContent = 'Contacts load nahi hue: ' + e.message;
      list.appendChild(error);
      if (countText) countText.textContent = 'Contacts unavailable';
    });

    const oldForm = $('#add-contact-form');
    if (oldForm) {
      const form = oldForm.cloneNode(true); oldForm.replaceWith(form);
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const name = $('#contact-name', form).value.trim();
        const phone = $('#contact-phone', form).value.trim();
        const rel = $('#contact-relation', form).value.trim() || 'Trusted';
        if (!name || phone.length < 7) { $('#modal-error').removeAttribute('hidden'); return; }
        $('#modal-error').setAttribute('hidden', '');
        try {
          await api('/api/contacts', 'POST', { name, phone, relation: rel, channel: 'SMS', priority: list.children.length + 1 });
          form.reset(); $('#add-contact-modal').setAttribute('hidden', ''); renderContacts();
        } catch (ex) { alert(ex.message); }
      });
    }
    const testBtn = $('#send-test-sms-btn');
    if (testBtn) testBtn.addEventListener('click', () => api('/api/test-sms', 'POST').catch(() => {}));

    api('/api/medical-id').then((m) => {
      const bt = label('Blood Type'), al = label('Allergies');
      const show = (key, v) => key === 'blood_type' ? (v ? v + (v.endsWith('+') ? ' Positive' : '') : 'Set karein') : (v || 'Set karein');
      const fields = [[$('h2', sec), 'name', 'Naam'], [bt && bt.nextElementSibling, 'blood_type', 'Blood Type'],
        [al && al.nextElementSibling, 'allergies', 'Allergies']];
      fields.forEach(([el, key, lab]) => {
        if (!el) return;
        el.textContent = key === 'name' ? m.name : show(key, m[key]);
        el.style.cursor = 'pointer'; el.title = 'Edit karne ke liye click karein';
        el.addEventListener('click', async () => {
          const v = prompt(lab + ':', m[key] || ''); if (v === null) return;
          try {
            const r = await api('/api/medical-id', 'PUT', { [key]: v }); m[key] = r[key];
            el.textContent = key === 'name' ? r.name : show(key, r[key]);
            if (key === 'name') D.name = r.name;
            if (key === 'blood_type') D.blood = r.blood_type;
            render(); renderContacts();
          } catch (ex) { alert(ex.message); }
        });
      });
    }).catch(() => {});
  }

  // ---------- SHIELD ----------
  if (page.includes('anti_snatch_power_off_shield')) {
    syncToggles($$('.shield-toggle'), ['snatch_jerk', 'bluetooth_alert', 'fake_poweroff', 'last_gasp'],
      () => api('/api/shield'),
      (k, v) => api('/api/shield/' + k + '?enabled=' + v, 'PUT'));
    const pinInput = $('#emergency-pin'), savePin = $('#save-pin-btn');
    if (pinInput) {
      pinInput.value = '';
      api('/api/emergency-pin').then((s) => { pinInput.placeholder = s.set ? 'PIN set hai (naya likhein to badal jayega)' : '4–6 ankon ka PIN set karein'; }).catch(() => {});
    }
    if (savePin && pinInput) savePin.addEventListener('click', async () => {
      try { await api('/api/emergency-pin', 'PUT', { pin: pinInput.value.trim() }); pinInput.value = ''; }
      catch (e) { alert(e.message); }
    });
  }

  // ---------- SAFETY TEST LAB (Siren / Shake / Snatch / Fake Shutdown / Accident) ----------
  if (/home_protection_dashboard|anti_snatch_power_off_shield|settings_earthquake_center/.test(page)) {
    const fab = document.createElement('button');
    fab.type = 'button';
    fab.textContent = 'Test Lab';
    fab.setAttribute('aria-label', 'Open Safety Test Lab');
    fab.style.cssText = 'position:fixed;right:12px;bottom:78px;z-index:9998;background:#0B1B3B;color:#fff;border:1px solid rgba(255,255,255,.18);border-radius:999px;padding:8px 14px;font:600 12px/1.2 system-ui,sans-serif;box-shadow:0 6px 18px rgba(0,0,0,.28);cursor:pointer';
    const panel = document.createElement('div');
    panel.hidden = true;
    panel.style.cssText = 'position:fixed;right:12px;bottom:118px;z-index:9998;width:270px;background:#0f172a;color:#f8fafc;border:1px solid rgba(255,255,255,.15);border-radius:16px;padding:12px;font:12px/1.35 system-ui,sans-serif;box-shadow:0 12px 32px rgba(0,0,0,.45)';
    panel.innerHTML =
      '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">' +
      '<strong style="font-size:13px">Safety Logic Test Lab</strong>' +
      '<button type="button" id="sp-lab-close" style="background:none;border:0;color:#94a3b8;font-size:16px;cursor:pointer">&times;</button></div>' +
      '<div id="sp-lab-stats" style="font-size:11px;color:#cbd5e1;background:rgba(255,255,255,.06);border-radius:10px;padding:6px 8px;margin-bottom:8px">G-force: 0.0G · Shakes: 0/3 · Ready</div>' +
      '<div style="display:grid;gap:6px">' +
      '<button type="button" id="sp-t-siren" style="padding:8px 10px;border-radius:999px;border:0;background:#2563eb;color:#fff;font-weight:600;cursor:pointer">🔊 Test Siren Audio</button>' +
      '<button type="button" id="sp-t-shake" style="padding:8px 10px;border-radius:999px;border:0;background:#16a34a;color:#fff;font-weight:600;cursor:pointer">📳 Simulate 3x Shake SOS</button>' +
      '<button type="button" id="sp-t-acc" style="padding:8px 10px;border-radius:999px;border:0;background:#dc2626;color:#fff;font-weight:600;cursor:pointer">🚗 Simulate Accident Impact</button>' +
      '<button type="button" id="sp-t-snatch" style="padding:8px 10px;border-radius:999px;border:0;background:#ea580c;color:#fff;font-weight:600;cursor:pointer">🏃 Simulate Snatch Alert</button>' +
      '<button type="button" id="sp-t-decoy" style="padding:8px 10px;border-radius:999px;border:0;background:#334155;color:#fff;font-weight:600;cursor:pointer">🌑 Preview Fake Shutdown</button>' +
      '</div>' +
      '<div style="font-size:10px;color:#94a3b8;margin-top:8px">Fake Shutdown preview: tap top-left corner 5x to exit.</div>';
    document.body.appendChild(fab);
    document.body.appendChild(panel);
    fab.onclick = () => { panel.hidden = !panel.hidden; };
    $('#sp-lab-close', panel).onclick = () => { panel.hidden = true; };
    const sirenBtn = $('#sp-t-siren', panel);
    sirenBtn.onclick = () => {
      if (siren.isRunning()) { siren.stop(); sirenBtn.textContent = '🔊 Test Siren Audio'; sirenBtn.style.background = '#2563eb'; }
      else { siren.start(); sirenBtn.textContent = '⏹ Stop Siren Audio'; sirenBtn.style.background = '#b91c1c'; }
    };
    $('#sp-t-shake', panel).onclick = async () => {
      try {
        const a = await api('/api/sos/trigger', 'POST', { emergencyType: 'sos', triggerSource: 'shake_3x', immediate: false });
        setAlertId(a.alertId); go('active_alert_15s_countdown');
      } catch (e) { toast(e.message || 'SOS failed'); }
    };
    $('#sp-t-acc', panel).onclick = async () => {
      try {
        const a = await api('/api/demo/accident', 'POST');
        setAlertId(a.alertId); go('active_alert_15s_countdown');
      } catch (e) { toast(e.message || 'Accident demo failed'); }
    };
    $('#sp-t-snatch', panel).onclick = async () => {
      try {
        const a = await api('/api/demo/snatch', 'POST');
        setAlertId(a.alertId);
        toast('Silent Snatch alert sent!');
        if (cfg.shield && cfg.shield.fake_poweroff) decoy.show();
      } catch (e) { toast(e.message || 'Snatch demo failed'); }
    };
    $('#sp-t-decoy', panel).onclick = () => {
      panel.hidden = true;
      sessionStorage.setItem('sp-decoy-preview', '1');
      decoy.show();
    };
    setInterval(() => {
      if (panel.hidden) return;
      const lv = window.__spLive || { gForce: 0, shakes: 0, lastEvent: 'Idle' };
      const st = $('#sp-lab-stats', panel);
      if (st) st.textContent = 'G-force: ' + lv.gForce + 'G · Shakes: ' + lv.shakes + '/3 · ' + lv.lastEvent;
    }, 400);
  }

  // ---------- SETTINGS + DEMO + LOGOUT ----------
  if (page.includes('settings_earthquake_center')) {
    api('/api/settings').then((s) => {
      const sb = $$('.sens-btn').find((x) => x.textContent.trim() === s.sensitivity); if (sb) sb.click();
      const rb = $$('.radius-btn').find((x) => parseInt(x.textContent, 10) === s.quake_radius_km); if (rb) rb.click();
    }).catch(() => {});
    $$('.sens-btn').forEach((b) => b.addEventListener('click', () =>
      api('/api/settings?sensitivity=' + b.textContent.trim(), 'PUT').catch(() => {})));
    $$('.radius-btn').forEach((b) => b.addEventListener('click', () => {
      const km = parseInt(b.textContent, 10);
      if (km) api('/api/settings?quake_radius_km=' + km, 'PUT').catch(() => {});
    }));
    $$('[data-theme-choice]').forEach((b) => b.addEventListener('click', () => {
      const c = b.dataset.themeChoice;
      api('/api/settings?theme=' + c[0].toUpperCase() + c.slice(1), 'PUT').catch(() => {});
    }));
    const demos = { Accident: 'accident', Quake: 'earthquake', Snatch: 'snatch' };
    $$('section[aria-label="Hackathon Demo Mode"] a').forEach((a) => {
      const key = Object.keys(demos).find((k) => a.textContent.includes(k));
      if (key) a.addEventListener('click', (e) => { e.preventDefault(); startAlert(demos[key]); });
    });
    const main = $('main');
    if (main) {
      const out = document.createElement('button');
      out.textContent = 'Log out';
      out.style.cssText = 'margin:16px auto 8px;display:block;padding:12px 28px;border-radius:999px;border:1px solid #cbd5e1;background:transparent;font-size:14px;cursor:pointer';
      out.onclick = () => { store.del('sp-token'); store.del('sp-onboarded'); sessionStorage.clear(); go('register'); };
      main.appendChild(out);
    }
  }
})();
