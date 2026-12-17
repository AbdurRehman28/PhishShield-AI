(function () {
  'use strict';
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };

  /* ---- theme toggle (remembered; works without storage too) ---- */
  var root = document.documentElement;
  var tbtn = $('#theme-btn');
  function setTheme(t) {
    root.dataset.theme = t;
    try { localStorage.setItem('ps-theme', t); } catch (e) {}
  }
  if (tbtn) tbtn.addEventListener('click', function () {
    setTheme(root.dataset.theme === 'light' ? 'dark' : 'light');
  });

  /* ---- dismiss messages ---- */
  $$('.flash .x').forEach(function (b) {
    b.addEventListener('click', function () { b.parentElement.remove(); });
  });

  /* ---- show / hide password ---- */
  $$('[data-toggle=password]').forEach(function (b) {
    b.addEventListener('click', function () {
      var i = b.parentElement.querySelector('input');
      var show = i.type === 'password';
      i.type = show ? 'text' : 'password';
      b.textContent = show ? 'Hide' : 'Show';
      b.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    });
  });

  /* ---- password strength (feedback while typing) ---- */
  var pw = $('[data-strength]');
  if (pw) {
    var meter = document.getElementById(pw.dataset.strength);
    var text = document.getElementById('pw-text');
    var words = ['Too short', 'Weak', 'Okay', 'Good', 'Strong'];
    pw.addEventListener('input', function () {
      var v = pw.value, s = 0;
      if (v.length >= 8) s++;
      if (v.length >= 12) s++;
      if (/[a-z]/.test(v) && /[A-Z]/.test(v)) s++;
      if (/\d/.test(v) && /[^A-Za-z0-9]/.test(v)) s++;
      if (v.length < 8) s = Math.min(s, 0);
      meter.dataset.s = String(s);
      meter.firstElementChild.style.width = (v ? Math.max(s, 1) * 25 : 0) + '%';
      text.textContent = v ? 'Password strength: ' + words[s] : 'Use a mix of letters, numbers and symbols.';
    });
  }

  /* ---- scan page: tabs, examples, clear, loading ---- */
  var tabs = $('[data-tabs]');
  if (tabs) {
    var tabEls = $$('[role=tab]', tabs);
    var select = function (t, focus) {
      tabEls.forEach(function (x) {
        var on = x === t;
        x.setAttribute('aria-selected', on ? 'true' : 'false');
        x.tabIndex = on ? 0 : -1;
        document.getElementById(x.getAttribute('aria-controls')).hidden = !on;
      });
      if (focus) t.focus();
    };
    tabEls.forEach(function (t, i) {
      t.addEventListener('click', function () { select(t); });
      t.addEventListener('keydown', function (e) {  /* arrow keys move between tabs */
        var n = e.key === 'ArrowRight' ? i + 1 : e.key === 'ArrowLeft' ? i - 1 : null;
        if (n === null) return;
        e.preventDefault();
        select(tabEls[(n + tabEls.length) % tabEls.length], true);
      });
    });
    select(document.getElementById('tab-' + (tabs.dataset.active || 'link')));
  }
  $$('[data-example]').forEach(function (c) {
    c.addEventListener('click', function () { var u = $('#url'); u.value = c.dataset.example; u.focus(); });
  });
  $$('[data-example-msg]').forEach(function (c) {
    c.addEventListener('click', function () { var m = $('#message'); m.value = c.dataset.exampleMsg; m.focus(); });
  });
  $$('[data-clear]').forEach(function (c) {
    c.addEventListener('click', function () { var f = $(c.dataset.clear); f.value = ''; f.focus(); });
  });
  $$('form[data-loading]').forEach(function (f) {
    f.addEventListener('submit', function () {
      var b = $('[data-busy]', f);
      b.dataset.label = b.textContent;
      b.disabled = true;
      b.textContent = b.dataset.busy;
      document.getElementById(f.dataset.loading).classList.add('on');
    });
  });
  /* coming back with the browser's Back button must not leave a form stuck on "Checking..." */
  window.addEventListener('pageshow', function (e) {
    if (!e.persisted) return;
    $$('form[data-loading]').forEach(function (f) {
      var b = $('[data-busy]', f);
      if (b && b.dataset.label) { b.disabled = false; b.textContent = b.dataset.label; }
      var p = document.getElementById(f.dataset.loading);
      if (p) p.classList.remove('on');
    });
  });

  /* ---- Back link: go to the page the user came from, else the fallback address ---- */
  $$('a[data-back]').forEach(function (a) {
    a.addEventListener('click', function (e) {
      try {
        var r = document.referrer && new URL(document.referrer);
        if (r && r.origin === location.origin && r.pathname !== location.pathname &&
            !/^\/(login|signup)/.test(r.pathname) && history.length > 1) {
          e.preventDefault();
          history.back();
        }
      } catch (err) { /* fall back to the normal link */ }
    });
  });

  /* ---- show times in the viewer's own time zone ---- */
  function localTime(iso) {
    var d = new Date(iso);
    return isNaN(d) ? null : d.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
  }
  $$('time[data-utc]').forEach(function (t) {
    var l = t.dataset.utc && localTime(t.dataset.utc);
    if (l) t.textContent = l;
  });

  /* ---- confirm dialog (replaces the browser's plain confirm box) ---- */
  var cdlg = $('#confirm-dlg');
  function ask(message, yesLabel) {
    return new Promise(function (resolve) {
      $('#confirm-msg').textContent = message;
      $('#confirm-yes').textContent = yesLabel || 'Delete';
      function done(v) {
        cdlg.close();
        $('#confirm-yes').onclick = $('#confirm-no').onclick = null;
        cdlg.onclose = null;
        resolve(v);
      }
      $('#confirm-yes').onclick = function () { done(true); };
      $('#confirm-no').onclick = function () { done(false); };
      cdlg.onclose = function () { resolve(false); };
      cdlg.showModal();
      $('#confirm-no').focus(); /* safe choice is focused first */
    });
  }
  $$('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (e) {
      if (f.dataset.ok) return;
      e.preventDefault();
      ask(f.dataset.confirm, f.dataset.yes).then(function (ok) {
        if (ok) { f.dataset.ok = '1'; f.submit(); }
      });
    });
  });

  /* ---- history: auto-apply filters, details dialog ---- */
  var ff = $('#filters');
  if (ff) {
    ['filter', 'sort'].forEach(function (id) {
      $('#' + id).addEventListener('change', function () { ff.submit(); });
    });
  }

  var ddlg = $('#detail-dlg');
  function el(tag, cls, txt) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (txt !== undefined) n.textContent = txt;
    return n;
  }
  function stat(label, value) {
    var d = el('div'); d.appendChild(el('div', 'k', label)); d.appendChild(el('div', '', value)); return d;
  }
  var NAMES = { safe: 'Safe', suspicious: 'Suspicious', phishing: 'Phishing' };
  var ICONS = { safe: '✔', suspicious: '!', phishing: '✖' };
  function showDetails(s) {
    var body = $('#detail-body');
    body.textContent = '';
    var g1 = el('div'); g1.appendChild(el('div', 'k', 'Link')); g1.appendChild(el('div', 'urlbox', s.url)); g1.lastChild.style.margin = '4px 0 0';
    body.appendChild(g1);

    var st = el('div', 'stats');
    var v = el('div'); v.appendChild(el('div', 'k', 'Result'));
    var b = el('span', 'badge ' + s.verdict); b.appendChild(el('span', '', ICONS[s.verdict])); b.appendChild(document.createTextNode(NAMES[s.verdict]));
    v.appendChild(b); st.appendChild(v);
    st.appendChild(stat('Model risk', s.risk_score + '%'));
    st.appendChild(stat('Confidence', s.confidence + '%'));
    st.appendChild(stat('Date', localTime(s.created_iso) || s.scanned_at));
    body.appendChild(st);

    if (s.ml_result || s.rule_result) {
      var eng = el('div'); eng.appendChild(el('div', 'k', 'Checks'));
      if (s.ml_result) eng.appendChild(el('div', '', 'Model: ' + s.ml_result));
      if (s.rule_result) eng.appendChild(el('div', '', 'Rules: ' + s.rule_result));
      body.appendChild(eng);
    }

    var rs = el('div'); rs.appendChild(el('div', 'k', 'Warning signs'));
    var ul = el('ul', 'reasons');
    if (s.reasons.length) s.reasons.forEach(function (r) { ul.appendChild(el('li', '', r.detail)); });
    else ul.appendChild(el('li', 'clean', 'No warning signs were found.'));
    rs.appendChild(ul); body.appendChild(rs);

    $('#detail-pdf').href = '/result/' + s.id + '/pdf';
    $('#detail-open').href = '/result/' + s.id;
    ddlg.showModal();
  }
  $$('[data-details]').forEach(function (b) {
    b.addEventListener('click', function () { showDetails(JSON.parse(b.dataset.details)); });
  });
  if (ddlg) {
    $('#detail-x').addEventListener('click', function () { ddlg.close(); });
    $('#detail-close').addEventListener('click', function () { ddlg.close(); });
    ddlg.addEventListener('click', function (e) { if (e.target === ddlg) ddlg.close(); });
  }
})();
