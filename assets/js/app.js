/* gohttpserver front-end.
 *
 * Plain ES2018 browser JavaScript, no build step, no framework.
 * It replaces the 2016 stack (jQuery / Vue 1.0 / Underscore / moment /
 * bootstrap.js / Dropzone / clipboard.js / jquery.qrcode / jquery.scrollUp).
 *
 * The only third party code left on this page is:
 *   - qrcode.js   (Kazuhiko Arase, MIT, dependency free QR encoder)
 *   - showdown    (2.1.0, markdown -> html for the README preview)
 *
 * Hard rules followed throughout this file:
 *   1. Server supplied strings (file names, paths, error bodies) are only ever
 *      put in the DOM through textContent / createTextNode. There is no
 *      innerHTML anywhere except the sanitizer, which parses into a detached
 *      document and rebuilds an allow-listed tree.
 *   2. No inline <script> / <style>, so the CSP can drop 'unsafe-inline'.
 *   3. No request ever leaves this origin.
 */
(function () {
  'use strict';

  var body = document.body;
  var PREFIX = body.dataset.prefix || '';

  /* ------------------------------------------------------------- helpers */

  function $(id) { return document.getElementById(id); }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) { node.className = className; }
    if (text != null) { node.textContent = text; }
    return node;
  }

  function icon(name) {
    var i = el('i', 'fa ' + name);
    i.setAttribute('aria-hidden', 'true');
    return i;
  }

  function joinPath() {
    var parts = Array.prototype.slice.call(arguments).filter(function (p) {
      return p !== '' && p != null;
    });
    return parts.join('/').replace(/\/{2,}/g, '/');
  }

  // location.pathname is already percent encoded; a file name coming from the
  // JSON API is not. Deep paths ("a/b/c") and search results keep their
  // separators, every other character is escaped.
  function encodePath(name) {
    return String(name).split('/').map(encodeURIComponent).join('/');
  }

  function extOf(name) {
    var base = String(name).split('/').pop();
    var dot = base.lastIndexOf('.');
    return dot <= 0 ? '' : base.slice(dot + 1).toLowerCase();
  }

  function queryParam(name, search) {
    var params = new URLSearchParams(search != null ? search : location.search);
    return params.get(name);
  }

  // Current directory path as seen by the browser (prefix included).
  function dirPathname() {
    return location.pathname;
  }

  // Same path with the server --prefix stripped, for the /-/... helper routes
  // which are mounted below the prefix and receive only the tail.
  function unprefixed(pathname) {
    var p = pathname || location.pathname;
    if (PREFIX && p.indexOf(PREFIX) === 0) { p = p.slice(PREFIX.length); }
    if (p.charAt(0) !== '/') { p = '/' + p; }
    return p;
  }

  function itemURL(name) {
    return joinPath(dirPathname(), encodePath(name));
  }

  function absURL(path) {
    return location.origin + path;
  }

  function formatBytes(value) {
    var bytes = Number(value);
    if (!isFinite(bytes) || bytes < 0) { return '-'; }
    if (bytes < 1024) { return bytes + ' B'; }
    if (bytes < 1048576) { return (bytes / 1024).toFixed(0) + ' KB'; }
    if (bytes < 1073741824) { return (bytes / 1048576).toFixed(1) + ' MB'; }
    if (bytes < 1099511627776) { return (bytes / 1073741824).toFixed(1) + ' GB'; }
    return (bytes / 1099511627776).toFixed(1) + ' TB';
  }

  /* ------------------------------------------- date formatting (no moment) */

  var absFormat = new Intl.DateTimeFormat(undefined, {
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', hour12: false
  });
  var fullFormat = new Intl.DateTimeFormat(undefined, {
    dateStyle: 'full', timeStyle: 'medium'
  });
  var relFormat = null;
  try { relFormat = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' }); } catch (e) { relFormat = null; }

  var REL_UNITS = [
    ['year', 31536000000], ['month', 2592000000], ['week', 604800000],
    ['day', 86400000], ['hour', 3600000], ['minute', 60000], ['second', 1000]
  ];

  function relativeTime(ms) {
    if (!relFormat) { return absFormat.format(new Date(ms)); }
    var delta = ms - Date.now();
    for (var i = 0; i < REL_UNITS.length; i++) {
      var unit = REL_UNITS[i][0], size = REL_UNITS[i][1];
      if (Math.abs(delta) >= size || unit === 'second') {
        return relFormat.format(Math.round(delta / size), unit);
      }
    }
    return absFormat.format(new Date(ms));
  }

  // Recent files read better as "3 hours ago", old ones as a plain date.
  function formatTime(ms) {
    if (!ms) { return ''; }
    var age = Date.now() - ms;
    return (age >= 0 && age < 30 * 86400000) ? relativeTime(ms) : absFormat.format(new Date(ms));
  }

  /* ------------------------------------------------------------- storage */

  function store(key, value) {
    try {
      if (value === undefined) { return localStorage.getItem('ghs.' + key); }
      if (value === null) { localStorage.removeItem('ghs.' + key); return null; }
      localStorage.setItem('ghs.' + key, value);
      return value;
    } catch (e) { return null; }
  }

  /* ------------------------------------------- upload / delete auth token */

  // The server used to accept ?token=... in the query string; it now only reads
  // the X-Upload-Token header (a query token leaked into access logs, browser
  // history and Referer). Visiting /?token=SECRET still works: the token is
  // moved into sessionStorage, sent as a header from then on, and scrubbed from
  // the address bar.
  var TOKEN_KEY = 'ghs.uploadToken';

  function readToken() {
    try { return sessionStorage.getItem(TOKEN_KEY) || ''; } catch (e) { return ''; }
  }

  function adoptTokenFromURL() {
    var token = queryParam('token');
    if (token === null) { return; }
    try {
      // ?token= with an empty value forgets the stored token again.
      if (token === '') { sessionStorage.removeItem(TOKEN_KEY); }
      else { sessionStorage.setItem(TOKEN_KEY, token); }
    } catch (e) { /* ignore */ }
    var url = new URL(location.href);
    url.searchParams.delete('token');
    history.replaceState(history.state, '', url.pathname + url.search + url.hash);
  }

  function authHeaders(extra) {
    var headers = extra || {};
    var token = readToken();
    if (token) { headers['X-Upload-Token'] = token; }
    return headers;
  }

  /* -------------------------------------------------------------- toasts */

  var toastHost = $('toasts');

  function toast(message, kind, timeout) {
    var node = el('div', 'toast' + (kind ? ' toast--' + kind : ''), String(message));
    node.setAttribute('role', kind === 'error' ? 'alert' : 'status');
    toastHost.appendChild(node);
    setTimeout(function () { node.remove(); }, timeout || (kind === 'error' ? 7000 : 3200));
  }

  function describeError(status, text) {
    var msg = (text || '').trim();
    if (msg.length > 300) { msg = msg.slice(0, 300) + '…'; }
    return status ? (status + ': ' + (msg || 'request failed')) : (msg || 'network error');
  }

  /* ---------------------------------------------------------- fetch utils */

  function request(url, options) {
    var opts = options || {};
    opts.headers = authHeaders(opts.headers);
    opts.credentials = 'same-origin';
    if (opts.cache === undefined) { opts.cache = 'no-store'; }
    return fetch(url, opts).then(function (res) {
      if (res.ok) { return res; }
      return res.text().then(function (text) {
        var authMsg = res.headers.get('x-auth-authentication-message');
        var err = new Error(describeError(res.status, authMsg || text));
        err.status = res.status;
        throw err;
      });
    });
  }

  function requestJSON(url, options) {
    return request(url, options).then(function (res) { return res.json(); });
  }

  /* ------------------------------------------------------- colour scheme */

  var SCHEMES = ['auto', 'light', 'dark'];
  var SCHEME_ICON = { auto: 'fa-adjust', light: 'fa-sun-o', dark: 'fa-moon-o' };

  function applyScheme(scheme) {
    if (scheme === 'auto') {
      delete document.documentElement.dataset.scheme;
    } else {
      document.documentElement.dataset.scheme = scheme;
    }
    var btn = $('btn-scheme');
    if (btn) {
      btn.replaceChildren(icon(SCHEME_ICON[scheme] || 'fa-adjust'));
      btn.title = 'Colour scheme: ' + scheme + ' (click to change)';
      btn.setAttribute('aria-label', 'Colour scheme: ' + scheme);
    }
    syncThemeColor();
  }

  // Replaces the old inline script that copied the navbar colour into the
  // <meta name="theme-color"> tag for mobile status bars.
  function syncThemeColor() {
    var accent = getComputedStyle(body).getPropertyValue('--accent').trim();
    if (!accent) { return; }
    var meta = document.querySelector('meta[name="theme-color"]');
    if (!meta) {
      meta = document.createElement('meta');
      meta.setAttribute('name', 'theme-color');
      document.head.appendChild(meta);
    }
    meta.setAttribute('content', accent);
  }

  function initScheme() {
    var saved = store('scheme');
    var current = SCHEMES.indexOf(saved) >= 0 ? saved : 'auto';
    applyScheme(current);
    var btn = $('btn-scheme');
    if (!btn) { return; }
    btn.addEventListener('click', function () {
      current = SCHEMES[(SCHEMES.indexOf(current) + 1) % SCHEMES.length];
      store('scheme', current === 'auto' ? null : current);
      applyScheme(current);
    });
  }

  /* --------------------------------------------------------------- icons */

  var ICONS = {
    go: 'fa-file-code-o', py: 'fa-file-code-o', js: 'fa-file-code-o', mjs: 'fa-file-code-o',
    ts: 'fa-file-code-o', jsx: 'fa-file-code-o', tsx: 'fa-file-code-o', java: 'fa-file-code-o',
    c: 'fa-file-code-o', h: 'fa-file-code-o', cc: 'fa-file-code-o', cpp: 'fa-file-code-o',
    hpp: 'fa-file-code-o', cs: 'fa-file-code-o', rb: 'fa-file-code-o', rs: 'fa-file-code-o',
    php: 'fa-file-code-o', swift: 'fa-file-code-o', kt: 'fa-file-code-o', lua: 'fa-file-code-o',
    html: 'fa-file-code-o', htm: 'fa-file-code-o', css: 'fa-file-code-o', scss: 'fa-file-code-o',
    less: 'fa-file-code-o', json: 'fa-file-code-o', xml: 'fa-file-code-o', yml: 'fa-file-code-o',
    yaml: 'fa-file-code-o', toml: 'fa-file-code-o', ini: 'fa-file-code-o', conf: 'fa-file-code-o',
    sh: 'fa-terminal', bash: 'fa-terminal', zsh: 'fa-terminal', fish: 'fa-terminal',
    bat: 'fa-terminal', cmd: 'fa-terminal', ps1: 'fa-terminal',
    sql: 'fa-database', db: 'fa-database', sqlite: 'fa-database', sqlite3: 'fa-database',
    md: 'fa-file-text-o', markdown: 'fa-file-text-o', txt: 'fa-file-text-o',
    log: 'fa-file-text-o', rst: 'fa-file-text-o', csv: 'fa-file-excel-o',
    pdf: 'fa-file-pdf-o',
    doc: 'fa-file-word-o', docx: 'fa-file-word-o', odt: 'fa-file-word-o', rtf: 'fa-file-word-o',
    xls: 'fa-file-excel-o', xlsx: 'fa-file-excel-o', ods: 'fa-file-excel-o',
    ppt: 'fa-file-powerpoint-o', pptx: 'fa-file-powerpoint-o', odp: 'fa-file-powerpoint-o',
    zip: 'fa-file-archive-o', tar: 'fa-file-archive-o', gz: 'fa-file-archive-o',
    tgz: 'fa-file-archive-o', bz2: 'fa-file-archive-o', xz: 'fa-file-archive-o',
    zst: 'fa-file-archive-o', rar: 'fa-file-archive-o', '7z': 'fa-file-archive-o',
    mp3: 'fa-file-audio-o', wav: 'fa-file-audio-o', flac: 'fa-file-audio-o',
    aac: 'fa-file-audio-o', ogg: 'fa-file-audio-o', oga: 'fa-file-audio-o', m4a: 'fa-file-audio-o',
    mp4: 'fa-file-video-o', mkv: 'fa-file-video-o', webm: 'fa-file-video-o',
    mov: 'fa-file-video-o', avi: 'fa-file-video-o', m4v: 'fa-file-video-o', flv: 'fa-file-video-o',
    jpg: 'fa-file-image-o', jpeg: 'fa-file-image-o', png: 'fa-file-image-o',
    gif: 'fa-file-image-o', bmp: 'fa-file-image-o', webp: 'fa-file-image-o',
    svg: 'fa-file-image-o', ico: 'fa-file-image-o', tif: 'fa-file-image-o',
    tiff: 'fa-file-image-o', psd: 'fa-file-image-o', avif: 'fa-file-image-o',
    apk: 'fa-android',
    ipa: 'fa-apple', dmg: 'fa-apple', pkg: 'fa-apple',
    exe: 'fa-windows', msi: 'fa-windows', dll: 'fa-windows',
    deb: 'fa-linux', rpm: 'fa-linux', appimage: 'fa-linux',
    iso: 'fa-dot-circle-o', img: 'fa-dot-circle-o',
    ttf: 'fa-font', otf: 'fa-font', woff: 'fa-font', woff2: 'fa-font', eot: 'fa-font',
    pem: 'fa-key', key: 'fa-key', crt: 'fa-key', cer: 'fa-key', pub: 'fa-key',
    torrent: 'fa-magnet'
  };

  var DIR_ICONS = {
    '.git': 'fa-git-square',
    'node_modules': 'fa-cubes',
    '.github': 'fa-github'
  };

  function iconFor(f) {
    if (f.type === 'dir') {
      var base = String(f.name).split('/').filter(Boolean).pop() || '';
      return DIR_ICONS[base] || 'fa-folder';
    }
    return ICONS[extOf(f.name)] || 'fa-file-o';
  }

  var VIDEO_EXTS = ['mp4', 'webm', 'ogv', 'ogg', 'mov', 'avi', 'mkv', 'm4v'];

  function isVideo(name) { return VIDEO_EXTS.indexOf(extOf(name)) !== -1; }
  function isInstallable(name) { return ['apk', 'ipa'].indexOf(extOf(name)) !== -1; }

  /* --------------------------------------------------------------- state */

  var state = {
    files: [],
    auth: { upload: false, delete: false },
    showHidden: store('showHidden') === '1',
    sortKey: store('sortKey') || 'mtime',
    sortDir: store('sortDir') || 'desc',
    search: '',
    loading: false,
    previewMode: false
  };

  /* ---------------------------------------------------------- navigation */

  // Every listing change goes through here so that history, breadcrumbs and
  // the fetched URL can never drift apart.
  function navigate(url, push) {
    if (push !== false) { history.pushState({}, '', url); }
    loadListing();
  }

  function currentListingURL() {
    var path = location.pathname;
    var params = new URLSearchParams(location.search);
    params.delete('token');
    params.set('json', 'true');
    return path + '?' + params.toString();
  }

  /* ------------------------------------------------------------ listing */

  var listing = $('listing');
  var listingBody = $('listing-body');
  var skeleton = $('skeleton');
  var stateEmpty = $('state-empty');
  var stateError = $('state-error');
  var countEl = $('count');

  function setPanelState(which, message) {
    listing.hidden = which !== 'rows';
    skeleton.hidden = which !== 'loading';
    stateEmpty.hidden = which !== 'empty';
    stateError.hidden = which !== 'error';
    if (which === 'empty') { $('state-empty-text').textContent = message || 'This directory is empty.'; }
    if (which === 'error') { $('state-error-text').textContent = message || 'Failed to load this directory.'; }
  }

  // Bumped on every navigation. Any response that comes back with a stale
  // generation is dropped: without this, a slow README.md fetch could re-open
  // the preview panel of a directory the user already left.
  var loadGeneration = 0;

  function loadListing() {
    var gen = ++loadGeneration;
    state.search = queryParam('search') || '';
    var searchInput = $('search-input');
    if (searchInput) { searchInput.value = state.search; }

    if (queryParam('raw') === 'false') {
      state.previewMode = true;
      renderStandalonePreview();
      return;
    }
    state.previewMode = false;
    document.querySelector('.toolbar').hidden = false;

    state.loading = true;
    document.querySelector('.panel').hidden = false;
    setPanelState('loading');
    countEl.textContent = '';
    renderBreadcrumb();

    requestJSON(currentListingURL()).then(function (res) {
      if (gen !== loadGeneration) { return; }   // a newer navigation won
      state.loading = false;
      state.files = Array.isArray(res.files) ? res.files : [];
      state.auth = res.auth || { upload: false, delete: false };
      applyAuth();
      renderListing();
      loadReadme(gen);
    }).catch(function (err) {
      if (gen !== loadGeneration) { return; }
      state.loading = false;
      state.files = [];
      setPanelState('error', err.message);
      $('preview').hidden = true;
    });
  }

  function visibleFiles() {
    var files = state.files;
    if (!state.showHidden) {
      files = files.filter(function (f) {
        return String(f.name).split('/').pop().charAt(0) !== '.';
      });
    }
    return sortFiles(files);
  }

  var collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

  function sortFiles(files) {
    var key = state.sortKey;
    var mul = state.sortDir === 'asc' ? 1 : -1;
    return files.slice().sort(function (a, b) {
      // Directories always float to the top, whatever the sort is.
      if (a.type !== b.type) { return a.type === 'dir' ? -1 : 1; }
      var r = 0;
      if (key === 'size') { r = (a.size || 0) - (b.size || 0); }
      else if (key === 'mtime') { r = (a.mtime || 0) - (b.mtime || 0); }
      else { r = collator.compare(a.name, b.name); }
      if (r === 0) { r = collator.compare(a.name, b.name); }
      return r * mul;
    });
  }

  function updateSortIndicators() {
    var heads = listing.querySelectorAll('thead th[data-key]');
    Array.prototype.forEach.call(heads, function (th) {
      var isActive = th.dataset.key === state.sortKey;
      var glyph = th.querySelector('.fa');
      if (isActive) {
        th.setAttribute('aria-sort', state.sortDir === 'asc' ? 'ascending' : 'descending');
        glyph.className = 'fa ' + (state.sortDir === 'asc' ? 'fa-sort-asc' : 'fa-sort-desc');
      } else {
        th.removeAttribute('aria-sort');
        glyph.className = 'fa fa-sort';
      }
    });
  }

  var renderToken = 0;
  var renderedFiles = [];

  function renderListing() {
    var files = visibleFiles();
    renderedFiles = files;
    updateSortIndicators();

    var hiddenCount = state.files.length - files.length;
    if (state.search) {
      countEl.textContent = files.length + ' result' + (files.length === 1 ? '' : 's') +
        ' for “' + state.search + '”';
    } else {
      countEl.textContent = files.length + ' item' + (files.length === 1 ? '' : 's') +
        (hiddenCount > 0 ? ' (' + hiddenCount + ' hidden)' : '');
    }

    if (!files.length) {
      listingBody.replaceChildren();
      setPanelState('empty', state.search
        ? 'No file matches “' + state.search + '”.'
        : (hiddenCount > 0 ? 'Only hidden entries here. Use the Hidden button to show them.'
          : 'This directory is empty.'));
      return;
    }

    setPanelState('rows');
    listingBody.replaceChildren();

    // Batched append: a directory with thousands of entries would otherwise
    // block the main thread for seconds building one huge DOM tree.
    var token = ++renderToken;
    var index = 0;
    var CHUNK = 120;
    (function step() {
      if (token !== renderToken) { return; }
      var frag = document.createDocumentFragment();
      var end = Math.min(index + CHUNK, files.length);
      for (; index < end; index++) { frag.appendChild(buildRow(files[index], index)); }
      listingBody.appendChild(frag);
      if (index < files.length) { requestAnimationFrame(step); }
    })();
  }

  function actionButton(action, label, glyph, extraClass) {
    var btn = el('button', 'btn btn--icon' + (extraClass ? ' ' + extraClass : ''));
    btn.type = 'button';
    btn.dataset.action = action;
    btn.title = label;
    btn.setAttribute('aria-label', label);
    btn.appendChild(icon(glyph));
    return btn;
  }

  function linkButton(href, label, glyph, download) {
    var a = el('a', 'btn btn--icon');
    a.href = href;
    a.title = label;
    a.setAttribute('aria-label', label);
    a.rel = 'noopener noreferrer';
    if (download) { a.setAttribute('download', ''); }
    a.appendChild(icon(glyph));
    return a;
  }

  function buildRow(f, index) {
    var tr = document.createElement('tr');
    tr.dataset.index = String(index);

    // --- name -------------------------------------------------------------
    var tdName = el('td', 'col-name');
    var link = el('a', 'name' + (f.type === 'dir' ? ' name--dir' : ''));
    link.href = itemURL(f.name) + (f.type === 'dir' ? '/' : '');
    link.rel = 'noopener noreferrer';
    link.dataset.action = 'open';
    link.appendChild(icon(iconFor(f)));
    link.appendChild(el('span', null, f.name));            // textContent, never innerHTML
    tdName.appendChild(link);

    // In search results the name carries its sub-path; offer a jump to the
    // directory that contains the hit.
    if (state.search && String(f.name).indexOf('/') >= 0) {
      var jump = actionButton('parent', 'Open containing folder', 'fa-folder-open-o');
      tdName.appendChild(document.createTextNode(' '));
      tdName.appendChild(jump);
    }
    tr.appendChild(tdName);

    // --- size -------------------------------------------------------------
    tr.appendChild(el('td', 'col-size', f.type === 'dir' ? '~ ' + formatBytes(f.size) : formatBytes(f.size)));

    // --- mtime ------------------------------------------------------------
    var tdTime = el('td', 'col-time');
    if (f.mtime) {
      var time = el('time', null, formatTime(f.mtime));
      time.dateTime = new Date(f.mtime).toISOString();
      time.title = fullFormat.format(new Date(f.mtime));
      tdTime.appendChild(time);
    }
    tr.appendChild(tdTime);

    // --- actions ----------------------------------------------------------
    var tdActions = el('td', 'col-actions');
    if (f.type === 'dir') {
      tdActions.appendChild(linkButton(itemURL(f.name) + '/?op=archive', 'Download as zip', 'fa-file-archive-o'));
    } else {
      tdActions.appendChild(linkButton(downloadURL(f.name), 'Download', 'fa-download', true));
      tdActions.appendChild(actionButton('copy', 'Copy link', 'fa-clipboard'));
      if (isInstallable(f.name)) {
        tdActions.appendChild(linkButton(installURL(f.name), 'Install on device', 'fa-cube'));
      }
    }
    tdActions.appendChild(actionButton('qrcode', 'Show QR code', 'fa-qrcode'));
    tdActions.appendChild(actionButton('info', 'File info', 'fa-info-circle'));
    if (state.auth.delete) {
      tdActions.appendChild(actionButton('delete', 'Delete', 'fa-trash-o', 'btn--danger'));
    }
    tr.appendChild(tdActions);

    return tr;
  }

  function downloadURL(name) {
    return itemURL(name) + '?download=true';
  }

  function installURL(name) {
    if (extOf(name) === 'ipa') {
      return joinPath(PREFIX + '/-/ipa/link', unprefixed(dirPathname()), encodePath(name));
    }
    return itemURL(name);
  }

  function shareURL(f) {
    if (!f) { return absURL(dirPathname()); }
    if (f.type === 'dir') { return absURL(itemURL(f.name) + '/'); }
    if (extOf(f.name) === 'ipa') { return absURL(installURL(f.name)); }
    return absURL(itemURL(f.name));
  }

  /* ---------------------------------------------------------- breadcrumb */

  function renderBreadcrumb() {
    var crumbs = $('crumbs');
    crumbs.replaceChildren();

    var rel = unprefixed(location.pathname);
    var parts = decodeURIComponent(rel).split('/').filter(Boolean);

    var home = el('li');
    var homeLink = el('a');
    homeLink.href = PREFIX + '/';
    homeLink.title = 'Root';
    homeLink.setAttribute('aria-label', 'Root');
    homeLink.appendChild(icon('fa-home'));
    if (!parts.length) { homeLink.setAttribute('aria-current', 'page'); }
    home.appendChild(homeLink);
    crumbs.appendChild(home);

    var walked = '';
    parts.forEach(function (part, i) {
      walked += '/' + encodeURIComponent(part);
      var li = el('li');
      if (i === parts.length - 1) {
        var current = el('span', null, part);
        current.setAttribute('aria-current', 'page');
        li.appendChild(current);
      } else {
        var a = el('a', null, part);
        a.href = PREFIX + walked + '/';
        li.appendChild(a);
      }
      crumbs.appendChild(li);
    });

    $('btn-up').disabled = parts.length === 0;
  }

  function parentURL() {
    var rel = unprefixed(location.pathname).replace(/\/+$/, '');
    var idx = rel.lastIndexOf('/');
    var parent = idx <= 0 ? '/' : rel.slice(0, idx) + '/';
    return PREFIX + parent;
  }

  /* -------------------------------------------------------- README panel */

  var mdConverter = null;

  function markdownConverter() {
    if (mdConverter) { return mdConverter; }
    mdConverter = new showdown.Converter({
      // noHTML is kept for intent/compatibility, but note it is NOT a real
      // showdown option (it never was, not in 1.6.4 either). The actual
      // defence against a malicious uploaded README.md is sanitizeHTML()
      // below, which rebuilds the tree from an allow-list.
      noHTML: true,
      tables: true,
      omitExtraWLInCodeBlocks: true,
      parseImgDimensions: true,
      simplifiedAutoLink: true,
      literalMidWordUnderscores: true,
      tasklists: true,
      ghCodeBlocks: true,
      smoothLivePreview: true,
      strikethrough: true
    });
    return mdConverter;
  }

  var ALLOWED_TAGS = {
    a: ['href', 'title'],
    p: [], br: [], hr: [], div: [], span: [],
    em: [], strong: [], b: [], i: [], u: [], s: [], del: [], ins: [], mark: [],
    code: [], pre: [], blockquote: [], kbd: [], samp: [], var: [], abbr: ['title'],
    ul: [], ol: ['start'], li: [], dl: [], dt: [], dd: [],
    h1: ['id'], h2: ['id'], h3: ['id'], h4: ['id'], h5: ['id'], h6: ['id'],
    table: [], thead: [], tbody: [], tfoot: [], tr: [],
    th: ['align', 'colspan', 'rowspan'], td: ['align', 'colspan', 'rowspan'],
    img: ['src', 'alt', 'title', 'width', 'height'],
    sup: [], sub: [], caption: [],
    input: ['type', 'checked', 'disabled']   // showdown task lists only
  };

  var GLOBAL_ATTRS = ['class'];

  function safeURLValue(raw) {
    // Strip whitespace and control characters before the scheme test, so that
    // "java\nscript:alert(1)" cannot slip through.
    var value = String(raw || '').replace(/[\u0000-\u0020\u007f]/g, '');
    if (!value) { return null; }
    if (/^[a-z][a-z0-9+.\-]*:/i.test(value)) {
      // Absolute URL: only http(s) and mailto survive. javascript:, data:,
      // vbscript:, file: and friends are dropped.
      return /^(https?|mailto):/i.test(value) ? String(raw).trim() : null;
    }
    return String(raw).trim();   // relative URL or fragment
  }

  /* Browsers evaluate style="..." even inside the inert document DOMParser
   * builds, and our CSP has no 'unsafe-inline' in style-src, so every such
   * attribute costs one "Refused to apply inline style" console error. A README
   * with a markdown table is enough to trigger it: showdown emits
   * style="text-align:center" on every aligned <th>/<td>, and the task list
   * extension puts one on each checkbox. The attributes are dropped by the
   * allow-list below anyway, so rename them before the parser ever sees them.
   *
   * This is a console-noise filter, NOT a security boundary. The scan only
   * rewrites inside element tags (so `style=` shown as text in a code block
   * survives), and if it ever misses one the allow-list still removes it. */
  function neutralizeStyleAttrs(html) {
    var s = String(html);
    var out = '';
    var i = 0;
    while (i < s.length) {
      var lt = s.indexOf('<', i);
      if (lt === -1) { out += s.slice(i); break; }
      out += s.slice(i, lt);
      if (!/^<\/?[a-zA-Z]/.test(s.substr(lt, 3))) { out += '<'; i = lt + 1; continue; }
      // Walk to the tag's closing '>', honouring quoted attribute values so a
      // value like title="a > b" does not cut the tag short.
      var j = lt + 1;
      var quote = '';
      for (; j < s.length; j++) {
        var ch = s.charAt(j);
        if (quote) { if (ch === quote) { quote = ''; } continue; }
        if (ch === '"' || ch === "'") { quote = ch; continue; }
        if (ch === '>') { break; }
      }
      if (j >= s.length) { out += s.slice(lt); break; }   // unterminated tag
      out += s.slice(lt, j + 1).replace(/(\s)style(\s*=)/gi, '$1data-stripped-style$2');
      i = j + 1;
    }
    return out;
  }

  /* Defence in depth for the README preview: showdown output is parsed into a
   * detached document and rebuilt from an allow-list, so script/iframe/on*
   * handlers and javascript: URLs can never reach the live DOM. */
  function sanitizeHTML(html) {
    var doc = new DOMParser().parseFromString(neutralizeStyleAttrs(html), 'text/html');
    var doomed = [];
    var walker = doc.createTreeWalker(doc.body, NodeFilter.SHOW_ELEMENT, null);
    var node;
    while ((node = walker.nextNode())) {
      var tag = node.tagName.toLowerCase();
      var allowedAttrs = Object.prototype.hasOwnProperty.call(ALLOWED_TAGS, tag) ? ALLOWED_TAGS[tag] : null;
      if (!allowedAttrs) { doomed.push(node); continue; }

      Array.prototype.slice.call(node.attributes).forEach(function (attr) {
        var name = attr.name.toLowerCase();
        if (name.indexOf('on') === 0 ||
          (allowedAttrs.indexOf(name) === -1 && GLOBAL_ATTRS.indexOf(name) === -1)) {
          node.removeAttribute(attr.name);
          return;
        }
        if (name === 'href' || name === 'src') {
          var safe = safeURLValue(attr.value);
          if (safe === null) { node.removeAttribute(attr.name); }
          else { node.setAttribute(name, safe); }
        }
      });

      if (tag === 'a' && node.hasAttribute('href')) {
        node.setAttribute('rel', 'noopener noreferrer');
      }
      if (tag === 'input') {
        node.setAttribute('disabled', '');
        if (node.getAttribute('type') !== 'checkbox') { doomed.push(node); }
      }
    }
    doomed.forEach(function (n) { if (n.parentNode) { n.parentNode.removeChild(n); } });

    var frag = document.createDocumentFragment();
    while (doc.body.firstChild) { frag.appendChild(document.adoptNode(doc.body.firstChild)); }
    return frag;
  }

  function loadReadme(gen) {
    var preview = $('preview');
    var readme = state.files.filter(function (f) {
      return f.type === 'file' && f.name === 'README.md';
    })[0];
    if (!readme || state.search) {
      preview.hidden = true;
      return;
    }
    request(itemURL('README.md')).then(function (res) {
      return res.text();
    }).then(function (text) {
      if (gen !== loadGeneration) { return; }
      $('preview-title').textContent = 'README.md';
      $('preview-icon').className = 'fa fa-file-text-o';
      $('preview-body').replaceChildren(sanitizeHTML(markdownConverter().makeHtml(text)));
      preview.hidden = false;
    }).catch(function () {
      if (gen !== loadGeneration) { return; }
      preview.hidden = true;
    });
  }

  /* ------------------------------------------------- standalone preview  */

  // ?raw=false renders the shell for a single file instead of a listing.
  // (The old implementation called a /-/info route that does not exist, so
  // this page has been broken for a while; it now uses ?op=info.)
  function renderStandalonePreview() {
    setPanelState('none');
    document.querySelector('.panel').hidden = true;
    document.querySelector('.toolbar').hidden = true;
    renderBreadcrumb();

    var path = location.pathname;
    var preview = $('preview');
    requestJSON(path + '?op=info').then(function (info) {
      $('preview-title').textContent = info.name + ' · ' + formatBytes(info.size);
      $('preview-icon').className = 'fa ' + iconFor({ type: 'file', name: info.name });
      $('preview-body').replaceChildren();
      preview.hidden = false;
      return request(path).then(function (res) { return res.text(); }).then(function (text) {
        var host = $('preview-body');
        if (extOf(info.name) === 'md') {
          host.replaceChildren(sanitizeHTML(markdownConverter().makeHtml(text)));
        } else {
          var pre = el('pre');
          pre.appendChild(el('code', null, text));
          host.replaceChildren(pre);
        }
      });
    }).catch(function (err) {
      document.querySelector('.panel').hidden = false;
      setPanelState('error', err.message);
    });
  }

  /* ------------------------------------------------------------ dialogs */

  function openDialog(dlg) {
    if (typeof dlg.showModal === 'function') { dlg.showModal(); }
    else { dlg.setAttribute('open', ''); }
  }

  function closeDialog(dlg) {
    if (typeof dlg.close === 'function') { dlg.close(); }
    else { dlg.removeAttribute('open'); }
  }

  document.addEventListener('click', function (ev) {
    var closer = ev.target.closest('[data-close]');
    if (closer) {
      var dlg = closer.closest('dialog');
      if (dlg) { closeDialog(dlg); }
    }
  });

  /* ------------------------------------------------------------- qrcode */

  function drawQRCode(host, text, size) {
    host.replaceChildren();
    var qr;
    try {
      qr = new QRCode(-1, QRErrorCorrectLevel.M);
      qr.addData(text);
      qr.make();
    } catch (e) {
      host.appendChild(el('p', 'count', 'Link is too long for a QR code.'));
      return;
    }
    var count = qr.getModuleCount();
    var scale = Math.max(2, Math.floor((size || 220) / count));
    var canvas = document.createElement('canvas');
    canvas.width = canvas.height = count * scale;
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', 'QR code for ' + text);
    var ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = '#000000';
    for (var row = 0; row < count; row++) {
      for (var col = 0; col < count; col++) {
        if (qr.isDark(row, col)) { ctx.fillRect(col * scale, row * scale, scale, scale); }
      }
    }
    host.appendChild(canvas);
  }

  function showQRCode(f) {
    var url = shareURL(f);
    $('qr-dialog-title').textContent = f ? f.name : decodeURIComponent(unprefixed(location.pathname));
    var link = $('qr-url');
    link.href = url;
    link.textContent = url;
    drawQRCode($('qr-canvas'), url, 220);
    $('qr-copy').dataset.url = url;
    openDialog($('qr-dialog'));
  }

  /* --------------------------------------------------------------- copy */

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).then(function () { return true; },
        function () { return legacyCopy(text); });
    }
    return Promise.resolve(legacyCopy(text));
  }

  // navigator.clipboard is unavailable on plain http, which is exactly how this
  // server usually runs on a LAN.
  function legacyCopy(text) {
    var ta = el('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.className = 'visually-hidden';
    document.body.appendChild(ta);
    var ok = false;
    try {
      ta.select();
      ta.setSelectionRange(0, text.length);
      ok = document.execCommand('copy');
    } catch (e) { ok = false; }
    ta.remove();
    return ok;
  }

  function copyAndNotify(text) {
    copyText(text).then(function (ok) {
      if (ok) { toast('Link copied', 'ok'); }
      else { toast('Could not copy automatically — the link is shown in the QR dialog.', 'error'); }
    });
  }

  /* --------------------------------------------------------- row actions */

  function showInfo(f) {
    requestJSON(itemURL(f.name) + '?op=info').then(function (info) {
      $('info-dialog-title').textContent = f.name;
      $('info-body').textContent = JSON.stringify(info, null, 2);
      openDialog($('info-dialog'));
    }).catch(function (err) { toast(err.message, 'error'); });
  }

  function deleteEntry(f, skipConfirm) {
    if (!skipConfirm && !window.confirm('Delete "' + f.name + '" ?')) { return; }
    request(itemURL(f.name), { method: 'DELETE' }).then(function () {
      toast('Deleted ' + f.name, 'ok');
      loadListing();
    }).catch(function (err) { toast(err.message, 'error'); });
  }

  function openEntry(f) {
    if (f.type === 'dir') {
      navigate(itemURL(f.name) + '/');
      return;
    }
    if (isVideo(f.name)) {
      location.href = joinPath(PREFIX + '/-/video-player', unprefixed(dirPathname()), encodePath(f.name));
      return;
    }
    location.href = itemURL(f.name);
  }

  listingBody.addEventListener('click', function (ev) {
    var trigger = ev.target.closest('[data-action]');
    if (!trigger) { return; }
    var row = trigger.closest('tr');
    if (!row) { return; }
    var f = renderedFiles[Number(row.dataset.index)];
    if (!f) { return; }

    switch (trigger.dataset.action) {
      case 'open':
        ev.preventDefault();
        openEntry(f);
        break;
      case 'copy':
        copyAndNotify(absURL(downloadURL(f.name)));
        break;
      case 'qrcode':
        showQRCode(f);
        break;
      case 'info':
        showInfo(f);
        break;
      case 'delete':
        ev.preventDefault();
        deleteEntry(f, ev.altKey);
        break;
      case 'parent':
        var parts = String(f.path || f.name).split('/');
        parts.pop();
        navigate(PREFIX + '/' + encodePath(parts.join('/')) + (parts.length ? '/' : ''));
        break;
    }
  });

  /* -------------------------------------------------------------- upload */

  var uploadDialog = $('upload-dialog');
  var queueEl = $('upload-queue');
  var queue = [];
  var running = 0;
  var MAX_PARALLEL = 2;
  var pendingReload = false;

  function openUploadDialog() {
    $('upload-target').textContent = 'Uploading into ' +
      decodeURIComponent(unprefixed(dirPathname()));
    openDialog(uploadDialog);
  }

  function enqueueFiles(files) {
    if (!files || !files.length) { return; }
    if (!state.auth.upload) {
      toast('Upload is not allowed here.', 'error');
      return;
    }
    Array.prototype.forEach.call(files, function (file) {
      var item = { file: file, target: dirPathname(), status: 'queued', xhr: null };
      item.node = buildQueueItem(item);
      queue.push(item);
      queueEl.appendChild(item.node.li);
    });
    pump();
  }

  function buildQueueItem(item) {
    var li = el('li');
    var name = el('div', 'queue__name', item.file.name);
    var progress = document.createElement('progress');
    progress.max = 100;
    progress.value = 0;
    var status = el('div', 'queue__status', formatBytes(item.file.size) + ' · queued');
    var actions = el('div', 'queue__actions');

    var retry = el('button', 'btn btn--icon');
    retry.type = 'button';
    retry.title = 'Retry';
    retry.setAttribute('aria-label', 'Retry upload of ' + item.file.name);
    retry.appendChild(icon('fa-refresh'));
    retry.hidden = true;
    retry.addEventListener('click', function () {
      item.status = 'queued';
      li.className = '';
      retry.hidden = true;
      progress.value = 0;
      status.textContent = formatBytes(item.file.size) + ' · queued';
      pump();
    });

    var cancel = el('button', 'btn btn--icon');
    cancel.type = 'button';
    cancel.title = 'Remove';
    cancel.setAttribute('aria-label', 'Remove ' + item.file.name + ' from the queue');
    cancel.appendChild(icon('fa-times'));
    cancel.addEventListener('click', function () {
      if (item.xhr && item.status === 'uploading') { item.xhr.abort(); }
      item.status = 'removed';
      var at = queue.indexOf(item);
      if (at >= 0) { queue.splice(at, 1); }
      li.remove();
      pump();
    });

    actions.append(retry, cancel);
    li.append(name, status, progress, actions);
    return { li: li, progress: progress, status: status, retry: retry };
  }

  function pump() {
    while (running < MAX_PARALLEL) {
      var next = queue.filter(function (i) { return i.status === 'queued'; })[0];
      if (!next) { break; }
      startUpload(next);
    }
    if (running === 0 && pendingReload) {
      pendingReload = false;
      loadListing();
    }
  }

  function startUpload(item) {
    item.status = 'uploading';
    running++;
    item.node.li.className = '';
    item.node.status.textContent = 'uploading…';

    var form = new FormData();
    form.append('file', item.file, item.file.name);

    var xhr = new XMLHttpRequest();
    item.xhr = xhr;
    xhr.open('POST', item.target, true);
    var token = readToken();
    if (token) { xhr.setRequestHeader('X-Upload-Token', token); }

    xhr.upload.addEventListener('progress', function (ev) {
      if (!ev.lengthComputable) { return; }
      var pct = Math.round(ev.loaded * 100 / ev.total);
      item.node.progress.value = pct;
      item.node.status.textContent = pct + '% of ' + formatBytes(item.file.size);
    });

    function settle(ok, message) {
      running--;
      item.xhr = null;
      item.status = ok ? 'done' : 'error';
      item.node.li.className = ok ? 'is-done' : 'is-error';
      item.node.status.textContent = message;
      item.node.retry.hidden = ok;
      if (ok) {
        item.node.progress.value = 100;
        pendingReload = true;
      }
      pump();
    }

    xhr.addEventListener('load', function () {
      var payload = null;
      try { payload = JSON.parse(xhr.responseText); } catch (e) { payload = null; }
      if (xhr.status >= 200 && xhr.status < 300 && (!payload || payload.success !== false)) {
        settle(true, 'uploaded');
      } else {
        var reason = (payload && (payload.description || payload.error)) || xhr.responseText || ('HTTP ' + xhr.status);
        settle(false, describeError(xhr.status, String(reason)));
      }
    });
    xhr.addEventListener('error', function () { settle(false, 'network error'); });
    xhr.addEventListener('abort', function () { settle(false, 'aborted'); });

    xhr.send(form);
  }

  function initUpload() {
    var input = $('file-input');
    var zone = $('dropzone');

    input.addEventListener('change', function () {
      enqueueFiles(input.files);
      input.value = '';
    });

    ['dragenter', 'dragover'].forEach(function (type) {
      zone.addEventListener(type, function (ev) {
        ev.preventDefault();
        zone.classList.add('is-over');
      });
    });
    ['dragleave', 'drop'].forEach(function (type) {
      zone.addEventListener(type, function () { zone.classList.remove('is-over'); });
    });
    zone.addEventListener('drop', function (ev) {
      ev.preventDefault();
      enqueueFiles(ev.dataTransfer && ev.dataTransfer.files);
    });

    $('btn-clear-finished').addEventListener('click', function () {
      queue = queue.filter(function (item) {
        if (item.status === 'done') { item.node.li.remove(); return false; }
        return true;
      });
    });

    // Drop anywhere on the page, not just inside the dialog.
    var overlay = $('drop-overlay');
    var dragDepth = 0;
    window.addEventListener('dragenter', function (ev) {
      if (!state.auth.upload || !hasFiles(ev)) { return; }
      dragDepth++;
      overlay.hidden = false;
    });
    window.addEventListener('dragover', function (ev) {
      if (state.auth.upload && hasFiles(ev)) { ev.preventDefault(); }
    });
    window.addEventListener('dragleave', function () {
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) { overlay.hidden = true; }
    });
    window.addEventListener('dragend', function () {
      dragDepth = 0;
      overlay.hidden = true;
    });
    window.addEventListener('drop', function (ev) {
      dragDepth = 0;
      overlay.hidden = true;
      if (!state.auth.upload || !hasFiles(ev)) { return; }
      if (uploadDialog.contains(ev.target)) { return; }   // handled by the zone
      ev.preventDefault();
      openUploadDialog();
      enqueueFiles(ev.dataTransfer.files);
    });
  }

  function hasFiles(ev) {
    var dt = ev.dataTransfer;
    if (!dt) { return false; }
    return Array.prototype.indexOf.call(dt.types || [], 'Files') !== -1;
  }

  /* --------------------------------------------------------------- mkdir */

  function makeDirectory() {
    var name = window.prompt('New directory inside ' +
      decodeURIComponent(unprefixed(dirPathname())) + '\n\nName:', '');
    if (!name) { return; }
    if (/[\\/:*<>|]/.test(name)) {
      toast('Name must not contain any of \\ / : * < > |', 'error');
      return;
    }
    request(itemURL(name), { method: 'POST' }).then(function () {
      toast('Created ' + name, 'ok');
      loadListing();
    }).catch(function (err) { toast(err.message, 'error'); });
  }

  /* ------------------------------------------------------- keyboard nav  */

  function rowLinks() {
    return listingBody.querySelectorAll('a.name');
  }

  function moveSelection(delta) {
    var links = rowLinks();
    if (!links.length) { return; }
    var current = -1;
    for (var i = 0; i < links.length; i++) {
      if (links[i] === document.activeElement) { current = i; break; }
    }
    var next = current + delta;
    if (current === -1) { next = delta > 0 ? 0 : links.length - 1; }
    next = Math.max(0, Math.min(links.length - 1, next));
    Array.prototype.forEach.call(listingBody.querySelectorAll('tr.is-active'), function (tr) {
      tr.classList.remove('is-active');
    });
    var target = links[next];
    target.closest('tr').classList.add('is-active');
    target.focus();
    // Enter is handled natively by the anchor's click.
  }

  function initKeyboard() {
    document.addEventListener('keydown', function (ev) {
      var tag = (ev.target.tagName || '').toLowerCase();
      var typing = tag === 'input' || tag === 'textarea' || tag === 'select' || ev.target.isContentEditable;

      if (ev.key === 'Escape') {
        var searchInput = $('search-input');
        if (searchInput && (typing || state.search)) {
          if (searchInput.value !== '') {
            searchInput.value = '';
            if (state.search) { navigate(dirPathname()); }
            searchInput.blur();
            ev.preventDefault();
          }
        }
        return;
      }
      if (typing || ev.ctrlKey || ev.metaKey || ev.altKey) { return; }
      if (document.querySelector('dialog[open]')) { return; }

      if (ev.key === '/') {
        var input = $('search-input');
        if (input) { ev.preventDefault(); input.focus(); input.select(); }
        return;
      }
      if (ev.key === 'ArrowDown' || ev.key === 'j') { ev.preventDefault(); moveSelection(1); return; }
      if (ev.key === 'ArrowUp' || ev.key === 'k') { ev.preventDefault(); moveSelection(-1); return; }
      if (ev.key === 'Backspace') {
        var up = $('btn-up');
        if (!up.disabled) { ev.preventDefault(); navigate(parentURL()); }
      }
    });
  }

  /* ----------------------------------------------------------- auth / ui */

  function applyAuth() {
    $('btn-upload').hidden = !state.auth.upload;
    $('btn-mkdir').hidden = !state.auth.upload;
  }

  /* ---------------------------------------------------------------- wire */

  function initToolbar() {
    $('btn-up').addEventListener('click', function () { navigate(parentURL()); });

    var hiddenBtn = $('btn-hidden');
    function syncHiddenBtn() {
      hiddenBtn.setAttribute('aria-pressed', String(state.showHidden));
      hiddenBtn.replaceChildren(
        icon(state.showHidden ? 'fa-eye' : 'fa-eye-slash'),
        document.createTextNode(' Hidden')
      );
    }
    syncHiddenBtn();
    hiddenBtn.addEventListener('click', function () {
      state.showHidden = !state.showHidden;
      store('showHidden', state.showHidden ? '1' : '0');
      syncHiddenBtn();
      renderListing();
    });

    $('btn-upload').addEventListener('click', openUploadDialog);
    $('btn-mkdir').addEventListener('click', makeDirectory);
    $('btn-zip').addEventListener('click', function () {
      location.href = dirPathname() + '?op=archive';
    });
    $('btn-qrcode').addEventListener('click', function () { showQRCode(null); });
    $('btn-retry').addEventListener('click', loadListing);
    $('qr-copy').addEventListener('click', function (ev) {
      copyAndNotify(ev.currentTarget.dataset.url || '');
    });

    Array.prototype.forEach.call(listing.querySelectorAll('thead button[data-sort]'), function (btn) {
      btn.addEventListener('click', function () {
        var key = btn.dataset.sort;
        if (state.sortKey === key) {
          state.sortDir = state.sortDir === 'asc' ? 'desc' : 'asc';
        } else {
          state.sortKey = key;
          state.sortDir = key === 'name' ? 'asc' : 'desc';
        }
        store('sortKey', state.sortKey);
        store('sortDir', state.sortDir);
        renderListing();
      });
    });
  }

  function initSearch() {
    var form = $('search-form');
    if (!form) { return; }
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var q = $('search-input').value.trim();
      navigate(dirPathname() + (q ? '?search=' + encodeURIComponent(q) : ''));
    });
  }

  function initScrollTop() {
    var btn = $('scroll-top');
    function sync() { btn.hidden = window.scrollY < 400; }
    window.addEventListener('scroll', sync, { passive: true });
    sync();
    btn.addEventListener('click', function () {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });
  }

  function loadVersion() {
    requestJSON(PREFIX + '/-/sysinfo').then(function (res) {
      $('version').textContent = res.version ? '(' + res.version + ')' : '';
    }).catch(function () { /* version is cosmetic */ });
  }

  /* ---------------------------------------------------------------- boot */

  adoptTokenFromURL();
  initScheme();
  initToolbar();
  initSearch();
  initUpload();
  initKeyboard();
  initScrollTop();
  loadVersion();

  window.addEventListener('popstate', function () { loadListing(); });

  loadListing();
})();
