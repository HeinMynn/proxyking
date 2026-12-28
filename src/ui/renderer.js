const api = window.proxyking;
const filterUI = window.ProxykingFilterUI;
const $ = id => document.getElementById(id);
let records = new Map();
const sessions = new Map();
let activeTab;
const knownDevices = new Map();
const breakpointRules = new Set();
const pendingBreakpoints = new Map();
let hiddenRecordIds = new Set();
let hiddenHosts = new Set();
let activeBreakpoint = null;
const views = { request: 'headers', response: 'headers' };
const rawSearches = { request: '', response: '' };
let state = { running: false, paused: false, busy: false, host: '127.0.0.1', port: 8080 };
let selectedId = null;
let selectedDomain = null;
let favoriteFilter = null;
const pins = new Set(JSON.parse(localStorage.getItem('proxyking.pins') || '[]'));
function endpoint(record) {
  const url = new URL(record.url);
  return record.method + ' ' + url.origin + url.pathname;
}
function savePins() {
  localStorage.setItem('proxyking.pins', JSON.stringify([...pins]));
  for (const tab of sessions.values()) {
    if (!pins.size || (tab.favoriteFilter !== '*' && !pins.has(tab.favoriteFilter))) tab.favoriteFilter = null;
  }
  if (!pins.size || (favoriteFilter !== '*' && !pins.has(favoriteFilter))) favoriteFilter = null;
  render();
}
function filterFavorites(key) {
  favoriteFilter = key;
  selectedDomain = selectedApp = selectedDevice = null;
  $('favoritesDialog').close();
  showPage('traffic');
  render();
}
function listFavorites() {
  $('showFavorites').disabled = !pins.size;
  $('favoriteList').replaceChildren(...[...pins].sort().map(key => {
    const row = element('div', 'pin-row');
    const open = element('button', '', key);
    open.onclick = () => filterFavorites(key);
    const remove = element('button', '', 'Unpin');
    remove.onclick = () => { pins.delete(key); savePins(); listFavorites(); };
    row.append(open, remove);
    return row;
  }));
}
$('favoritesButton').onclick = () => { listFavorites(); $('favoritesDialog').showModal(); };
$('closeFavorites').onclick = () => $('favoritesDialog').close();
$('showFavorites').onclick = () => filterFavorites('*');
let selectedApp = null;
let selectedDevice = null;
let currentRecord = null;
let renderQueued = false;
let detailVersion = 0;
let noticeTimer = null;
let currentPage = 'traffic';
let currentSettingsSection = 'connection';
let contextRecord = null;
let networkProfile = null;
let listenerPreference = 'auto';

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}
function bytes(value = 0) { return value < 1024 ? `${value} B` : value < 1048576 ? `${(value / 1024).toFixed(1)} KB` : `${(value / 1048576).toFixed(1)} MB`; }
function colorHue(value) { return [...value].reduce((hash, character) => (hash * 31 + character.charCodeAt(0)) % 360, 0); }
function ruleLines(id) { return $(id).value.split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith('#')); }
function doNotInspectLines() { return ruleLines('doNotInspectRules'); }
function updateRuleCount() {
  const count = doNotInspectLines().length + ruleLines('excludeInspectApps').length;
  $('doNotInspectCount').textContent = `${count} ${count === 1 ? 'rule' : 'rules'}`;
}
function settingsFromForm() {
  return {
    doNotInspect: doNotInspectLines(),
    excludeInspectApps: ruleLines('excludeInspectApps'),
    excludeCaptureHosts: [],
    excludeCaptureApps: [],
    listenerInterface: listenerPreference
  };
}
function showSavedSettings(saved) {
  $('doNotInspectRules').value = [...new Set([...(saved.doNotInspect || []), ...(saved.excludeCaptureHosts || [])])].join('\n');
  $('excludeInspectApps').value = [...new Set([...(saved.excludeInspectApps || []), ...(saved.excludeCaptureApps || [])])].join('\n');
  listenerPreference = saved.listenerInterface || 'auto';
  updateRuleCount();
}

function vpnGuidance(profile) {
  if (!profile?.vpn?.detected) return '';
  const provider = profile.vpn.provider;
  if (provider === 'NordVPN') return 'NordVPN: keep Proxyking inside the VPN tunnel. For remote-device capture, turn off “Stay invisible on LAN.”';
  if (provider === 'ExpressVPN') return 'ExpressVPN: keep Proxyking inside the VPN tunnel. For remote-device capture, enable “Allow access to devices on local network.”';
  return `${provider}: keep Proxyking inside the VPN tunnel and allow access to local-network devices for mobile capture.`;
}

function renderNetworkProfile(profile) {
  if (!profile) return;
  networkProfile = profile;
  listenerPreference = profile.listenerPreference || listenerPreference;
  const select = $('listenerInterface');
  const options = [
    { value: 'auto', label: `Automatic LAN${profile.interfaces[0] ? ` — ${profile.interfaces[0].name} ${profile.interfaces[0].address}` : ''}` },
    { value: 'localhost', label: 'Localhost only — 127.0.0.1' },
    ...profile.interfaces.map(item => ({ value: item.id, label: `${item.name} — ${item.address}` }))
  ];
  select.replaceChildren(...options.map(item => { const option = element('option', '', item.label); option.value = item.value; return option; }));
  select.value = options.some(item => item.value === listenerPreference) ? listenerPreference : 'auto';
  $('listenerPath').textContent = `${profile.listener.name} · ${profile.listener.address}:${state.port}`;
  $('outboundPath').textContent = profile.outbound.address ? `${profile.outbound.interface} · ${profile.outbound.address}` : 'Route unavailable';
  $('outboundDetail').textContent = profile.vpn.detected ? `Traffic exits through ${profile.vpn.provider}` : 'Uses the normal system route';
  $('networkRouteBadge').textContent = profile.vpn.detected ? `${profile.vpn.provider} detected` : 'Direct system route';
  $('networkRouteBadge').classList.toggle('vpn', profile.vpn.detected);
  $('networkWarning').textContent = (profile.warnings || []).join(' ');
  const guidance = vpnGuidance(profile);
  $('vpnGuidance').textContent = guidance;
  $('vpnGuidance').hidden = !guidance;
  $('deviceVpnGuidance').textContent = guidance ? `${guidance} The API sees the desktop VPN exit, not a VPN running on the phone.` : '';
  $('deviceVpnGuidance').hidden = !guidance;
}
function showPage(page) {
  currentPage = page;
  $('mainArea').hidden = page !== 'traffic';
  $('settingsPage').hidden = page !== 'settings';
  $('settingsButton').classList.toggle('active', page === 'settings');
  $('allTraffic').classList.toggle('active', page === 'traffic' && !favoriteFilter && !selectedDomain && !selectedApp && !selectedDevice);
  $('favoritesButton').classList.toggle('active', page === 'traffic' && !!favoriteFilter);
}
function showSettingsSection(section = 'connection') {
  if (!['connection', 'https', 'exclusions', 'appearance'].includes(section)) section = 'connection';
  $('settingsAppearance').hidden = section !== 'appearance';
  currentSettingsSection = section;
  showPage('settings');
  document.querySelectorAll('[data-settings-section]').forEach(button => {
    button.classList.toggle('active', button.dataset.settingsSection === section);
    button.setAttribute('aria-current', button.dataset.settingsSection === section ? 'page' : 'false');
  });
  $('settingsConnection').hidden = section !== 'connection';
  $('settingsHttps').hidden = section !== 'https';
  $('settingsExclusions').hidden = section !== 'exclusions';
  if (section === 'https') refreshCertificateStatus();
}
function recordHostname(record) {
  try { return new URL(record.url.replace(/^tls:/, 'https:')).hostname; }
  catch { return String(record.host || '').replace(/:\d+$/, ''); }
}
function closeContextMenu() {
  $('connectionContextMenu').hidden = true;
  contextRecord = null;
}
function openContextMenu(event, record) {
  event.preventDefault();
  contextRecord = record;
  const menu = $('connectionContextMenu');
  const pin = menu.querySelector('[data-action="favorite"]');
  pin.hidden = !!record.tunneled;
  pin.textContent = pins.has(endpoint(record)) ? '★ Unpin endpoint' : '☆ Pin endpoint';
  const appIdentified = Boolean(record.application && record.application !== 'Unknown app');
  const excludeApp = menu.querySelector('[data-action="exclude-app"]');
  excludeApp.disabled = !appIdentified;
  excludeApp.textContent = appIdentified ? `Exclude ${record.application} from capture` : 'App cannot be identified for exclusion';
  menu.hidden = false;
  const bounds = menu.getBoundingClientRect();
  menu.style.left = `${Math.max(6, Math.min(event.clientX, innerWidth - bounds.width - 6))}px`;
  menu.style.top = `${Math.max(6, Math.min(event.clientY, innerHeight - bounds.height - 6))}px`;
  menu.querySelector('button:not(:disabled)')?.focus();
}
function notify(message) {
  clearTimeout(noticeTimer);
  noticeTimer = null;
  $('notice').textContent = message;
  $('notice').hidden = !message;
  if (message) noticeTimer = setTimeout(() => {
    $('notice').hidden = true;
    $('notice').textContent = '';
    noticeTimer = null;
  }, 6000);
}
async function action(fn) { try { return await fn(); } catch (error) { notify(error.message.replace(/^Error invoking remote method '[^']+': (Error: )?/, '')); return null; } }

let currentRoot;
function updateRootControls() {
  const blocked = state.running || state.busy || state.recoveryPending;
  $('renewCertificate').disabled = !currentRoot || blocked;
  $('renewHint').textContent = (blocked ? 'Stop capture and restore proxy settings to renew. ' : '') +
    'Renewal requires installing the new root on desktop and mobile. Website certificates renew automatically.';
}
function showCertificateStatus(status) {
  if (!status) return;
  currentRoot = status.root;
  const { validity, start, end, days, fingerprint } = currentRoot;
  const warning = validity !== 'valid';
  const label = validity === 'expired' ? 'Root CA expired' : validity === 'future' ? 'CA not yet valid'
    : 'CA expires in ' + days + (days === 1 ? ' day' : ' days');
  $('rootValidity').textContent = label;
  $('rootValidity').classList.toggle('warning', warning);
  $('rootDates').textContent = new Date(start).toLocaleDateString() + ' – ' + new Date(end).toLocaleString();
  $('rootFingerprint').textContent = fingerprint;
  $('rootReminder').hidden = !warning;
  $('rootReminder').textContent = label;
  updateRootControls();
  const sidebar = $('certificateStatusSidebar');
  const modal = $('certificateStatusModal');
  sidebar.className = `certificate-status-dot ${warning ? 'untrusted' : status.state}`;
  sidebar.title = status.label;
  sidebar.setAttribute('aria-label', `Certificate status: ${status.label}`);
  $('removeCertificate').disabled = !['trusted', 'untrusted'].includes(status.state);
  modal.textContent = status.state === 'trusted' ? '✓ Proxyking CA is installed in your trust store.'
    : status.state === 'untrusted' ? 'Proxyking CA is installed but is not trusted for SSL.'
      : status.state === 'missing' ? 'Proxyking CA is not installed in your user trust store.'
        : 'Certificate trust must be configured manually on this platform.';
  modal.className = `certificate-status-detail ${status.state}`;
}
async function refreshCertificateStatus() {
  const status = await action(() => api.certificateStatus());
  if (status) showCertificateStatus(status);
}

function updateState(next) {
  state = next;
  const mode = state.busy ? 'Updating' : !state.running ? 'Stopped' : state.paused ? 'Paused' : 'Running';
  const className = `status-indicator ${state.busy ? 'busy' : state.running && !state.paused ? '' : 'paused'}`;
  $('statusIndicator').className = className;
  $('footerStatus').className = className;
  $('statusText').textContent = mode;
  $('captureIcon').className = `capture-icon ${state.running && !state.paused ? 'pause' : 'play'}`;
  $('captureButton').title = !state.running ? 'Start capture' : state.paused ? 'Resume capture' : 'Pause capture';
  $('captureButton').setAttribute('aria-label', $('captureButton').title);
  const endpoint = `${state.host || '127.0.0.1'}:${state.port}`;
  $('headerEndpoint').textContent = endpoint;
  $('setupEndpoint').textContent = endpoint;
  $('port').disabled = state.running || state.busy;
  $('automaticProxy').disabled = state.running || state.busy || state.recoveryPending;
  $('listenerInterface').disabled = state.running || state.busy || state.recoveryPending;
  $('refreshNetwork').disabled = state.busy;
  $('captureButton').disabled = state.busy || (!state.running && state.recoveryPending);
  $('stopButton').disabled = state.busy || !state.running;
  updateRootControls();
  $('newButton').disabled = state.busy || state.recoveryPending && !state.systemProxy;
  $('recoverButton').hidden = !state.recoveryPending || state.running;
  $('recoverButton').disabled = state.busy;
  $('routingStatus').textContent = state.busy ? 'Updating system proxy…' : state.recoveryPending && !state.systemProxy ? 'Proxy recovery needed' : state.systemProxy ? `System proxy → ${endpoint}${state.paused ? ' · capture paused' : ''}` : state.running ? `Manual proxy → ${endpoint}${state.paused ? ' · capture paused' : ''}` : 'System proxy restored';
  if (networkProfile) renderNetworkProfile(networkProfile);
}

function scheduleRender() {
  if (renderQueued) return;
  renderQueued = true;
  setTimeout(() => { renderQueued = false; render(); }, 70);
}

function filteredRecords() {
  const search = $('search').value.toLowerCase();
  const filter = $('typeFilter').value;
  return [...records.values()].filter(record => {
    if (favoriteFilter && (record.tunneled || !(favoriteFilter === '*' ? pins.has(endpoint(record)) : endpoint(record) === favoriteFilter))) return false;
    if (hiddenRecordIds.has(record.id) || hiddenHosts.has(recordHostname(record))) return false;
    if (selectedDomain && (record.domain || record.host) !== selectedDomain || selectedApp && record.application !== selectedApp || selectedDevice && record.remoteDevice !== selectedDevice) return false;
    if (!`${record.url} ${record.method} ${record.status || ''}`.toLowerCase().includes(search)) return false;
    const basicMatch = filter === 'all' || filter === 'https' && record.secure || filter === 'errors' && (record.state === 'failed' || record.status >= 400) || filter === 'json' && /json/i.test(record.contentType || '') || filter === 'tunnels' && record.tunneled;
    return basicMatch && (!filterUI.isFiltering() || filterUI.matches(record));
  }).reverse();
}

function render() {
  const all = [...records.values()];
  const visible = filteredRecords();
  const rows = visible.map(record => {
    const highlighted = filterUI.isHighlighting() && filterUI.matches(record);
    const row = element('button', `request-row${selectedId === record.id ? ' selected' : ''}${highlighted ? ' filter-match' : ''}`);
    row.setAttribute('aria-label', `${record.method} ${record.url}, status ${record.status || record.state}`);
    const target = element('div', 'request-target');
    const pinned = pins.size && !record.tunneled && pins.has(endpoint(record));
    target.append(element('div', 'request-host', (pinned ? '★ ' : '') + record.host), element('div', 'request-path', record.path));
    const type = (record.imported ? 'HAR · ' : '') + (record.tunneled ? 'TUNNEL' : record.secure ? 'HTTPS' : 'HTTP');
    row.append(
      element('span', 'method', record.method), target,
      element('span', record.state === 'failed' || record.status >= 400 ? 'status-bad' : record.status ? 'status-good' : 'status-pending', record.state === 'failed' ? 'Error' : record.status || '…'),
      element('span', 'protocol-badge', type),
      element('span', 'cell-muted', record.duration === null ? '…' : `${record.duration} ms`),
      element('span', 'cell-muted', bytes(record.size))
    );
    const select = () => {
      if (selectedId === record.id && currentRecord?.id === record.id) return;
      selectedId = record.id;
      render();
      loadDetail();
    };
    // Live records can replace a row between mouse-down and mouse-up, which
    // cancels the resulting click (especially noticeable with macOS trackpads).
    // Select on the initial pointer press; retain click for keyboard activation.
    row.addEventListener('pointerdown', event => { if (event.button === 0) select(); });
    row.addEventListener('click', event => { if (event.detail === 0) select(); });
    row.addEventListener('contextmenu', event => openContextMenu(event, record));
    return row;
  });
  $('requests').replaceChildren(...rows);
  $('empty').hidden = visible.length > 0;
  $('empty').querySelector('h2').textContent = all.length ? 'No matching connections' : state.paused ? 'Capture paused' : state.running ? 'Waiting for traffic' : 'Ready to capture';
  $('empty').querySelector('p').textContent = all.length ? 'Change the domain, search, or filter.' : state.paused ? 'Traffic continues through Proxyking without being recorded.' : state.running ? 'Browse normally to populate this list.' : 'Press Start, then browse normally.';
  $('requestCount').textContent = all.length;
  $('totalBadge').textContent = all.length;
  $('visibleCount').textContent = `${visible.length} of ${all.length} requests`;
  $('requestTraffic').textContent = bytes(all.reduce((total, record) => total + (record.requestSize || 0), 0));
  $('responseTraffic').textContent = bytes(all.reduce((total, record) => total + record.size, 0));
  const hosts = [...new Set(all.map(record => record.domain || record.host))].sort();
  const apps = [...new Set(all.map(record => record.application || 'Unknown app'))].sort();
  const devices = [...new Set([...knownDevices.keys(), ...all.map(record => record.remoteDevice).filter(Boolean)])].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  $('hostCount').textContent = hosts.length;
  $('footerHosts').textContent = hosts.length;
  $('appCount').textContent = apps.length;
  $('deviceCount').textContent = devices.length;
  $('favoriteCount').textContent = pins.size;
  $('favoritesButton').title = favoriteFilter && favoriteFilter !== '*' ? favoriteFilter : 'Favorites';
  $('favoritesButton').classList.toggle('active', currentPage === 'traffic' && !!favoriteFilter);
  $('allTraffic').classList.toggle('active', currentPage === 'traffic' && !favoriteFilter && !selectedDomain && !selectedApp && !selectedDevice);
  $('apps').replaceChildren(...apps.map(app => {
    const button = element('button', `host-button${app === selectedApp ? ' selected' : ''}`);
    const icon = element('span', 'app-icon', app.slice(0, 1).toUpperCase());
    icon.style.setProperty('--icon-hue', colorHue(app));
    button.append(icon, element('span', 'app-name', app));
    button.title = app;
    button.addEventListener('click', () => { selectedApp = app === selectedApp ? null : app; selectedDomain = null; selectedDevice = null; render(); });
    return button;
  }));
  if (!apps.length) $('apps').append(element('p', 'subtle', 'Apps appear as traffic arrives.'));
  $('devices').replaceChildren(...devices.map(device => {
    const info = knownDevices.get(device);
    const button = element('button', `host-button device-button${device === selectedDevice ? ' selected' : ''}`);
    const count = all.filter(record => record.remoteDevice === device).length;
    const identity = element('span', 'device-identity');
    if (info?.platform && info.platform !== 'Unknown device') identity.append(element('span', 'device-platform', info.platform));
    identity.append(element('span', 'device-name', device));
    const trust = element('span', `device-trust${info?.trustedAt ? ' trusted' : ''}`);
    trust.title = info?.trustedAt ? 'HTTPS verified' : 'HTTPS not verified';
    button.append(element('span', 'device-icon', info?.platform === 'Android' ? 'A' : info?.platform === 'iOS' ? 'i' : '◇'), identity, trust, element('span', 'device-traffic-count', String(count)));
    button.title = `${info?.platform || 'Remote device'} · ${device} · ${info?.trustedAt ? 'HTTPS verified' : 'HTTPS not verified'}`;
    button.addEventListener('click', () => { selectedDevice = device === selectedDevice ? null : device; selectedApp = null; selectedDomain = null; render(); });
    return button;
  }));
  if (!devices.length) $('devices').append(element('p', 'subtle', 'Remote devices appear when they use this proxy.'));
  $('hosts').replaceChildren(...hosts.map(domain => {
    const button = element('button', `host-button domain-button${domain === selectedDomain ? ' selected' : ''}`);
    button.append(element('span', 'domain-icon', '◌'), element('span', 'domain-name', domain));
    button.title = domain;
    button.addEventListener('click', () => { selectedDomain = domain === selectedDomain ? null : domain; selectedApp = null; selectedDevice = null; render(); });
    return button;
  }));
  if (!hosts.length) $('hosts').append(element('p', 'subtle', 'Domains appear as traffic arrives.'));
  if (selectedId && !records.has(selectedId)) resetSelection();
}

function resetSelection() {
  selectedId = null; currentRecord = null;
  $('selectedMethod').textContent = '—';
  $('selectedUrl').textContent = 'Select a connection to inspect its URL';
  $('selectedUrl').title = '';
  $('copyUrl').disabled = true;
  $('exportSelected').disabled = true;
  $('replaySelected').disabled = true;
  $('requestBreakpoint').disabled = true;
  $('responseBreakpoint').disabled = true;
  $('requestSummary').textContent = 'No request selected';
  $('responseSummary').textContent = 'No response selected';
  $('requestContent').replaceChildren(element('div', 'placeholder', 'Select a connection above.'));
  $('responseContent').replaceChildren(element('div', 'placeholder', 'Select a connection above.'));
}

async function loadDetail() {
  const version = ++detailVersion;
  const detail = await action(() => api.detail(selectedId));
  if (version !== detailVersion || !detail || detail.id !== selectedId) return;
  currentRecord = detail;
  $('selectedMethod').textContent = detail.method;
  $('selectedUrl').textContent = detail.url;
  $('selectedUrl').title = detail.url;
  $('copyUrl').disabled = false;
  $('exportSelected').disabled = false;
  const replayable = detail.state === 'complete' && !detail.tunneled && !detail.requestBody?.truncated && detail.requestBody?.encoding !== 'base64' && ['', 'identity'].includes(String(detail.requestHeaders?.['content-encoding'] || '').toLowerCase());
  $('replaySelected').disabled = !replayable;
  for (const side of ['request', 'response']) {
    const button = $(side + 'Breakpoint');
    button.disabled = !!detail.tunneled;
    button.classList.toggle('tool-active', breakpointRules.has(side + ':' + detail.host.toLowerCase()));
  }
  $('requestSummary').textContent = `${bytes(detail.requestBody?.size)} · ${Object.keys(detail.requestHeaders || {}).length} headers`;
  $('responseSummary').textContent = `${detail.status || detail.state} · ${bytes(detail.size)} · ${detail.duration ?? '…'} ms`;
  renderMessages();
}

function highlightedText(value, matchers = []) {
  const text = String(value ?? '');
  const fragment = document.createDocumentFragment();
  if (!matchers.length || !text) { fragment.append(document.createTextNode(text)); return fragment; }
  const ranges = [];
  const lower = text.toLowerCase();
  for (const matcher of matchers) {
    if (matcher instanceof RegExp) {
      const regex = new RegExp(matcher.source, matcher.flags.includes('g') ? matcher.flags : matcher.flags + 'g');
      let match;
      while ((match = regex.exec(text)) && ranges.length < 500) {
        if (!match[0].length) { regex.lastIndex += 1; continue; }
        ranges.push([match.index, match.index + match[0].length]);
      }
    } else {
      const needle = String(matcher).toLowerCase();
      let from = 0; let index;
      while (needle && (index = lower.indexOf(needle, from)) >= 0 && ranges.length < 500) {
        ranges.push([index, index + needle.length]); from = index + needle.length;
      }
    }
  }
  ranges.sort((a, b) => a[0] - b[0]);
  const merged = [];
  for (const range of ranges) {
    const last = merged.at(-1);
    if (last && range[0] <= last[1]) last[1] = Math.max(last[1], range[1]); else merged.push([...range]);
  }
  let cursor = 0;
  for (const [start, end] of merged) {
    if (start > cursor) fragment.append(document.createTextNode(text.slice(cursor, start)));
    const mark = element('mark', 'filter-text-match', text.slice(start, end)); fragment.append(mark); cursor = end;
  }
  if (cursor < text.length) fragment.append(document.createTextNode(text.slice(cursor)));
  return fragment;
}

function pairs(values, emptyText, matchers = []) {
  const entries = Object.entries(values || {});
  if (!entries.length) return element('div', 'placeholder', emptyText);
  const fragment = document.createDocumentFragment();
  for (const [key, raw] of entries) {
    const row = element('div', 'kv');
    const keyNode = element('span', 'key'); keyNode.append(highlightedText(key, matchers));
    const valueNode = element('span', 'value'); valueNode.append(highlightedText(Array.isArray(raw) ? raw.join('\n') : String(raw ?? ''), matchers));
    row.append(keyNode, valueNode);
    fragment.append(row);
  }
  return fragment;
}

function prettyBody(body, pending, matchers = []) {
  const container = document.createDocumentFragment();
  if (body?.note) container.append(element('p', 'body-note', body.note));
  let value = body?.text || (pending ? 'Waiting for body…' : 'No body');
  if (body?.encoding !== 'base64' && !body?.truncated && body?.text) { try { value = JSON.stringify(JSON.parse(body.text), null, 2); } catch {} }
  const pre = element('pre'); pre.append(highlightedText(value, matchers)); container.append(pre);
  return container;
}

function rawMessage(side, record) {
  const request = side === 'request';
  const headers = request ? record.requestHeaders : record.responseHeaders;
  const first = request ? `${record.method} ${record.path} ${record.httpVersion || 'HTTP/1.1'}` : `${record.httpVersion || 'HTTP/1.1'} ${record.status || 0}`;
  const lines = Object.entries(headers || {}).map(([key, value]) => `${key}: ${Array.isArray(value) ? value.join(', ') : value}`);
  const body = request ? record.requestBody : record.responseBody;
  return [first, ...lines, '', body?.text || ''].join('\n');
}

function queryValues(side, record) {
  const source = side === 'request' ? record.url : record.responseHeaders?.location;
  if (!source) return {};
  try { return Object.fromEntries(new URL(source, record.url).searchParams); } catch { return {}; }
}

function renderSide(side) {
  const content = $(`${side}Content`);
  if (!currentRecord) return;
  const view = views[side];
  const matchers = filterUI.isHighlighting() && records.has(currentRecord.id) && filterUI.matches(records.get(currentRecord.id)) ? filterUI.matchers(side, view) : [];
  if (view === 'headers') content.replaceChildren(pairs(currentRecord[`${side}Headers`], `No ${side} headers.`, matchers));
  else if (view === 'query') content.replaceChildren(pairs(queryValues(side, currentRecord), side === 'request' ? 'No query parameters.' : 'No redirect query parameters.', matchers));
  else if (view === 'body') content.replaceChildren(prettyBody(currentRecord[`${side}Body`], currentRecord.state === 'pending', matchers));
  else {
    const rawMatchers = rawSearches[side] ? [rawSearches[side]] : matchers;
    const pre = element('pre', 'raw-message'); pre.append(highlightedText(rawMessage(side, currentRecord), rawMatchers)); content.replaceChildren(pre);
  }
}
function renderMessages() { renderSide('request'); renderSide('response'); }

async function openDeviceSetup() {
  if (!$('deviceSetupDialog').open) $('deviceSetupDialog').showModal();
  const details = await action(() => api.deviceSetup());
  if (!details) return;
  $('deviceSetupUrl').textContent = details.url;
  $('deviceSetupUnavailable').hidden = details.available;
  $('deviceSetupAvailable').hidden = !details.available;
  if (details.available) $('deviceSetupQr').src = details.qrDataUrl;
  if (details.network) renderNetworkProfile(details.network);
}
function showNextBreakpoint() {
  if (activeBreakpoint || !pendingBreakpoints.size) return;
  const next = pendingBreakpoints.values().next().value;
  activeBreakpoint = next.id;
  $('breakpointTitle').textContent = next.side === 'request' ? 'Request breakpoint' : 'Response breakpoint';
  $('breakpointTarget').textContent = next.method + ' ' + next.url;
  $('breakpointBody').value = next.body;
  $('breakpointDialog').showModal();
}
async function resolveActiveBreakpoint(actionName) {
  const id = activeBreakpoint;
  if (!id) return;
  const body = $('breakpointBody').value;
  const result = await action(() => api.resolveBreakpoint(id, actionName === 'edit' ? { action: 'edit', body } : { action: 'continue' }));
  if (result === null) return;
}
function openReplay() {
  if (!currentRecord || $('replaySelected').disabled) return;
  $('replayMethod').value = currentRecord.method;
  $('replayUrl').value = currentRecord.url;
  $('replayHeaders').value = JSON.stringify(currentRecord.requestHeaders || {}, null, 2);
  $('replayBody').value = currentRecord.requestBody?.text || '';
  $('replayDialog').showModal();
}
function setupSectionToggle(buttonId, contentId, collapsedClass) {
  const button = $(buttonId);
  const content = $(contentId);
  button.addEventListener('click', () => {
    const expanded = button.getAttribute('aria-expanded') !== 'true';
    button.setAttribute('aria-expanded', String(expanded));
    content.hidden = !expanded;
    document.querySelector('.sidebar').classList.toggle(collapsedClass, !expanded);
  });
}
function addSplitter(selector, label, property, second, horizontal = false) {
  const panel = document.querySelector(selector);
  const group = panel.parentElement;
  const divider = element('div', 'splitter');
  panel.after(divider);
  divider.tabIndex = 0;
  divider.title = label + ' · Drag or use arrow keys · Double-click to reset';
  divider.setAttribute('role', 'separator');
  divider.setAttribute('aria-label', label);
  divider.setAttribute('aria-orientation', horizontal ? 'horizontal' : 'vertical');
  const key = 'panel.' + property;
  const dimension = horizontal ? 'height' : 'width';
  const axis = horizontal ? 'clientY' : 'clientX';
  const size = node => node.getBoundingClientRect()[dimension];
  const total = () => second ? size(panel) + size(group.lastElementChild) : size(group);
  function apply(value) {
    if (second) {
      group.style.setProperty(property, value + 'fr');
      group.style.setProperty(second, (100 - value) + 'fr');
    } else panel.style.setProperty(property, value + 'px');
  }
  function resize(pixels) {
    const span = total();
    const min = horizontal ? 150 : second ? 310 : 180;
    const max = horizontal ? span - 180 : second ? span - 310 : Math.min(440, span - 670);
    const width = Math.max(min, Math.min(max, pixels));
    const value = second ? 100 * width / span : width;
    apply(value);
    localStorage.setItem(key, String(value));
  }
  function reset() {
    (second ? group : panel).style.removeProperty(property);
    if (second) group.style.removeProperty(second);
    localStorage.removeItem(key);
  }
  const saved = Number(localStorage.getItem(key));
  if (saved > 0 && saved < (second ? 100 : 441)) apply(saved);
  new ResizeObserver(() => {
    if (total()) divider.setAttribute('aria-valuenow', Math.round(100 * size(panel) / total()));
  }).observe(panel);
  let start;
  divider.onpointerdown = event => {
    if (event.button !== 0 || !event.isPrimary) return;
    start = size(panel) - event[axis];
    divider.setPointerCapture(event.pointerId);
    divider.classList.add('dragging');
  };
  divider.onpointermove = event => {
    if (divider.hasPointerCapture(event.pointerId)) resize(start + event[axis]);
  };
  divider.onlostpointercapture = () => divider.classList.remove('dragging');
  divider.ondblclick = reset;
  divider.onkeydown = event => {
    const keys = horizontal ? ['ArrowUp', 'ArrowDown'] : ['ArrowLeft', 'ArrowRight'];
    if (event.key === 'Enter') reset();
    else if (keys.includes(event.key)) resize(size(panel) + (keys.indexOf(event.key) ? 16 : -16));
    else return;
    event.preventDefault();
  };
}
addSplitter('#trafficSidebar', 'Sidebar width', '--sidebar');
addSplitter('.connections-panel', 'Connections height', '--list', '--details', true);
addSplitter('.message-panel', 'Request width', '--request', '--response');

const sidebarToggle = $('sidebarToggle');
function setSidebarCollapsed(collapsed) {
  $('trafficSidebar').hidden = collapsed;
  sidebarToggle.setAttribute('aria-expanded', String(!collapsed));
  sidebarToggle.title = collapsed ? 'Expand sidebar' : 'Collapse sidebar';
  sidebarToggle.setAttribute('aria-label', sidebarToggle.title);
}
setSidebarCollapsed(localStorage.getItem('sidebarCollapsed') === 'true');
sidebarToggle.addEventListener('click', () => {
  const collapsed = !$('trafficSidebar').hidden;
  setSidebarCollapsed(collapsed);
  localStorage.setItem('sidebarCollapsed', String(collapsed));
});

setupSectionToggle('appsToggle', 'apps', 'apps-collapsed');
setupSectionToggle('devicesToggle', 'devices', 'devices-collapsed');
setupSectionToggle('domainsToggle', 'hosts', 'domains-collapsed');
$('emptySetup').addEventListener('click', () => showSettingsSection('connection'));
document.querySelectorAll('[data-settings-section]').forEach(button => button.addEventListener('click', () => showSettingsSection(button.dataset.settingsSection)));
$('deviceSetupButton').addEventListener('click', openDeviceSetup);
$('closeDeviceSetup').addEventListener('click', () => $('deviceSetupDialog').close());
$('copyDeviceSetupUrl').addEventListener('click', () => action(async () => { await api.copyText($('deviceSetupUrl').textContent); notify('Mobile setup URL copied.'); }));
$('copyYtDlpOption').addEventListener('click', () => action(async () => { await api.copyText('--compat-options no-certifi'); notify('yt-dlp certificate option copied.'); }));
$('copyYtDlpBypass').addEventListener('click', () => action(async () => { await api.copyText('--proxy ""'); notify('yt-dlp proxy bypass copied.'); }));
$('listenerInterface').addEventListener('change', event => action(async () => {
  const profile = await api.selectListener(event.target.value);
  if (profile) renderNetworkProfile(profile);
}));
$('refreshNetwork').addEventListener('click', () => action(async () => {
  $('refreshNetwork').disabled = true;
  try { const profile = await api.refreshNetwork(); if (profile) renderNetworkProfile(profile); }
  finally { $('refreshNetwork').disabled = state.busy; }
}));
$('captureButton').addEventListener('click', async () => {
  notify('');
  const next = await action(() => !state.running ? api.start(Number($('port').value), $('automaticProxy').checked) : state.paused ? api.resume() : api.pause());
  if (next) updateState(next);
});
$('stopButton').addEventListener('click', async () => {
  notify('');
  const next = await action(() => api.stop());
  if (next) updateState(next);
});
function sessionFor(id) {
  if (!sessions.has(id)) sessions.set(id, { records: new Map(), hiddenRecordIds: new Set(), hiddenHosts: new Set() });
  return sessions.get(id);
}
function drawTabs({ active, tabs }) {
  if (active !== activeTab) {
    if (activeTab) Object.assign(sessionFor(activeTab), {
      selectedId, selectedDomain, selectedApp, selectedDevice, favoriteFilter, search: $('search').value,
      type: $('typeFilter').value, filters: filterUI.snapshot(), scroll: $('requests').scrollTop,
      views: { ...views }, raw: { ...rawSearches }
    });
    activeTab = active;
    const tab = sessionFor(active);
    ({ records, hiddenRecordIds, hiddenHosts } = tab);
    resetSelection();
    selectedId = tab.selectedId || null;
    selectedDomain = tab.selectedDomain || null;
    favoriteFilter = tab.favoriteFilter || null;
    selectedDevice = tab.selectedDevice || null;
    selectedApp = tab.selectedApp || null;
    $('search').value = tab.search || '';
    $('typeFilter').value = tab.type || 'all';
    filterUI.restore(tab.filters);
    for (const side of ['request', 'response']) {
      $(side + 'RawSearch').value = rawSearches[side] = tab.raw?.[side] || '';
      document.querySelector('[data-side="' + side + '"] [data-view="' + (tab.views?.[side] || 'headers') + '"]').click();
    }
    render();
    $('requests').scrollTop = tab.scroll || 0;
    if (selectedId) loadDetail();
  }
  const ids = new Set(tabs.map(([id]) => id));
  for (const id of sessions.keys()) if (!ids.has(id)) sessions.delete(id);
  $('sessionTabs').replaceChildren(...tabs.map(([id, name]) => {
    const tab = sessionFor(id);
    const item = element('div', 'session-tab' + (id === active ? ' active' : ''));
    const label = element('button', '', name);
    label.title = name + ' · Double-click or press F2 to rename';
    label.setAttribute('aria-pressed', String(id === active));
    label.onclick = () => id === active ? showPage('traffic') : changeSession('select', id);
    function rename() {
      const input = element('input');
      input.maxLength = 60;
      input.value = name;
      input.setAttribute('aria-label', 'Session name');
      label.replaceWith(input);
      input.onkeydown = event => {
        if (event.key === 'Escape') input.value = name;
        if (['Escape', 'Enter'].includes(event.key)) input.blur();
      };
      input.onblur = () => {
        input.replaceWith(label);
        if (input.value.trim() && input.value.trim() !== name) changeSession('rename', id, input.value);
      };
      input.select();
    }
    label.ondblclick = rename;
    label.onkeydown = event => { if (event.key === 'F2') rename(); };
    const close = element('button', '', '×');
    close.setAttribute('aria-label', 'Close ' + name);
    close.onclick = () => changeSession('close', id);
    tab.count = element('small', '', tab.records.size);
    item.append(label, tab.count, close);
    return item;
  }));
  $('sessionTabs').querySelector('.active').scrollIntoView({ block: 'nearest', inline: 'nearest' });
}
async function changeSession(kind, id, name) {
  const result = await action(() => api.tab(kind, id, name));
  if (!result) return;
  showPage('traffic');
  drawTabs(result);
}
for (const button of ['newButton', 'addTab']) $(button).onclick = () => changeSession('new');
$('clearButton').addEventListener('click', () => action(() => api.clear()));
$('recoverButton').addEventListener('click', () => action(async () => updateState(await api.recover())));
$('importButton').addEventListener('click', () => action(async () => {
  const result = await api.importHar();
  if (!result) return;
  for (const record of result.records) storeRecord(record);
  showPage('traffic');
  render();
  const visible = new Set(filteredRecords().map(record => record.id));
  const shown = result.records.filter(record => visible.has(record.id)).length;
  notify('Imported ' + result.records.length + ' HAR entries. ' + shown + ' visible with current filters.' +
    (result.skipped ? ' Skipped ' + result.skipped + ' unsupported entries.' : ''));
}));
$('exportButton').addEventListener('click', () => action(async () => { if (await api.export()) notify('Session exported as HAR.'); }));
$('exportSelected').addEventListener('click', () => action(async () => { if (currentRecord && await api.export(currentRecord.id)) notify('Selected request exported as HAR.'); }));
$('exportCertificate').addEventListener('click', () => action(async () => { if (await api.certificate()) notify('Public certificate exported. Install it, then restart the browser.'); }));
$('trustCertificate').addEventListener('click', () => action(async () => {
  $('trustCertificate').disabled = true;
  try {
    if (await api.trustCertificate()) {
      await refreshCertificateStatus();
      notify('Proxyking CA installed and trusted for this user. Restart browsers and apps to use it.');
    }
  } finally { $('trustCertificate').disabled = false; }
}));
$('removeCertificate').addEventListener('click', () => action(async () => {
  $('removeCertificate').disabled = true;
  try {
    const result = await api.removeCertificate();
    if (!result?.canceled) {
      await refreshCertificateStatus();
      notify(result.systemCopy ? 'Login-keychain CA removed. A matching System-keychain copy remains; remove it with Keychain Access.' : result.removed ? 'Proxyking CA trust revoked and certificate removed. Restart browsers and apps.' : 'Proxyking CA was not present in the login keychain.');
    }
  } finally { await refreshCertificateStatus(); }
}));
$('copyUrl').addEventListener('click', () => action(async () => { await api.copyText(currentRecord.url); notify('Request URL copied.'); }));
$('replaySelected').addEventListener('click', openReplay);
$('closeReplay').addEventListener('click', () => $('replayDialog').close());
$('sendReplay').addEventListener('click', async () => {
  let headers;
  try { headers = JSON.parse($('replayHeaders').value); } catch { notify('Headers must be valid JSON.'); return; }
  $('sendReplay').disabled = true;
  try {
    const result = await action(() => api.replay(currentRecord.id, {
      method: $('replayMethod').value, url: $('replayUrl').value, headers, body: $('replayBody').value
    }));
    if (result) {
      $('replayDialog').close();
      selectedDomain = selectedApp = selectedDevice = null;
      selectedId = result.id;
      render(); loadDetail();
      notify('Replay completed.');
    }
  } finally { $('sendReplay').disabled = false; }
});
for (const side of ['request', 'response']) $(side + 'Breakpoint').addEventListener('click', async () => {
  if (!currentRecord || currentRecord.tunneled) return;
  const host = currentRecord.host;
  const key = side + ':' + host.toLowerCase();
  const rules = await action(() => api.setBreakpoint(host, side, !breakpointRules.has(key)));
  if (rules) {
    breakpointRules.clear(); rules.forEach(rule => breakpointRules.add(rule));
    loadDetail();
    notify((breakpointRules.has(key) ? 'Enabled' : 'Disabled') + ' ' + side + ' breakpoint for ' + host + '.');
  }
});
$('continueBreakpoint').addEventListener('click', () => resolveActiveBreakpoint('continue'));
$('sendBreakpoint').addEventListener('click', () => resolveActiveBreakpoint('edit'));
$('breakpointDialog').addEventListener('cancel', event => { event.preventDefault(); resolveActiveBreakpoint('continue'); });

$('allTraffic').addEventListener('click', () => filterFavorites(null));
$('rootReminder').addEventListener('click', () => showSettingsSection('https'));
setInterval(refreshCertificateStatus, 3600000);
$('renewCertificate').addEventListener('click', () => action(async () => {
  $('renewCertificate').disabled = true;
  try {
    const result = await api.renewCertificate();
    if (!result) return;
    knownDevices.clear();
    render();
    $('renewResult').hidden = false;
    $('renewResult').textContent = 'Root renewed. Use Install & Trust CA, then restart browsers. Remove the old mobile profile and repeat Device Setup. On iOS, enable full trust in Certificate Trust Settings.' +
      (result.systemCopy ? ' Remove the previous system root in Keychain Access.' : '') +
      (result.cleanupPending ? ' Restart Proxyking to finish removing old key files.' : '');
  } finally { await refreshCertificateStatus(); updateRootControls(); }
}));
$('backToTraffic').addEventListener('click', () => showPage('traffic'));
$('settingsButton').addEventListener('click', () => showSettingsSection(currentSettingsSection));
$('doNotInspectRules').addEventListener('input', updateRuleCount);
$('excludeInspectApps').addEventListener('input', updateRuleCount);
$('addTelegramRules').addEventListener('click', () => {
  const rules = new Set(doNotInspectLines());
  ['*.telegram.org', '*.telegram.me', '*.t.me', '*.telegra.ph', '*.telegram-cdn.org'].forEach(rule => rules.add(rule));
  $('doNotInspectRules').value = [...rules].join('\n');
  updateRuleCount();
});
$('connectionContextMenu').addEventListener('click', event => action(async () => {
  const actionName = event.target.closest('button')?.dataset.action;
  const record = contextRecord;
  if (!actionName || !record) return;
  closeContextMenu();
  const hostname = recordHostname(record);
  if (actionName === 'favorite') {
    const key = endpoint(record);
    if (!pins.delete(key)) pins.add(key);
    savePins();
  } else if (actionName === 'copy') {
    await api.copyText(record.url);
    notify('Request URL copied.');
  } else if (actionName === 'hide-request') {
    hiddenRecordIds.add(record.id);
    if (selectedId === record.id) resetSelection();
    render();
  } else if (actionName === 'hide-host') {
    hiddenHosts.add(hostname);
    if (currentRecord && recordHostname(currentRecord) === hostname) resetSelection();
    render();
  } else {
    const next = settingsFromForm();
    if (actionName === 'exclude-host' && !next.doNotInspect.includes(hostname)) next.doNotInspect.push(hostname);
    if (actionName === 'exclude-app' && record.application && !next.excludeInspectApps.some(app => app.toLowerCase() === record.application.toLowerCase())) next.excludeInspectApps.push(record.application);
    const saved = await api.updateSettings(next);
    showSavedSettings(saved);
    notify('Capture exclusion saved for new connections.');
  }
}));
$('saveSettings').addEventListener('click', () => action(async () => {
  $('saveSettings').disabled = true;
  try {
    const saved = await api.updateSettings(settingsFromForm());
    showSavedSettings(saved);
    notify('Settings saved. New matching traffic will be excluded from capture.');
  } finally { $('saveSettings').disabled = false; }
}));
$('search').addEventListener('input', scheduleRender);
$('typeFilter').addEventListener('change', render);
$('port').addEventListener('input', () => { if (!state.running) updateState({ ...state, port: Number($('port').value) }); });
$('automaticProxy').addEventListener('change', render);
document.querySelectorAll('.data-tabs').forEach(nav => nav.querySelectorAll('button').forEach(button => button.addEventListener('click', () => {
  const side = nav.dataset.side; views[side] = button.dataset.view;
  nav.querySelectorAll('button').forEach(item => item.classList.toggle('selected', item === button));
  nav.querySelector('.raw-search').hidden = views[side] !== 'raw';
  renderSide(side);
})));
for (const side of ['request', 'response']) $(`${side}RawSearch`).addEventListener('input', event => {
  rawSearches[side] = event.target.value;
  if (views[side] === 'raw') renderSide(side);
});
document.addEventListener('pointerdown', event => { if (!$('connectionContextMenu').hidden && !$('connectionContextMenu').contains(event.target)) closeContextMenu(); });
document.addEventListener('keydown', event => {
  if (event.key === 'Escape') {
    closeContextMenu();
    if (!$('advancedFilterPanel').hidden) {
      $('advancedFilterPanel').hidden = true;
      $('advancedFilterToggle').setAttribute('aria-expanded', 'false');
    }
  }
  const filterShortcut = /Mac|iPhone|iPad|iPod/.test(navigator.platform)
    ? event.metaKey && !event.ctrlKey
    : event.ctrlKey && !event.metaKey;
  if (filterShortcut && event.key.toLowerCase() === 'f' && !document.querySelector('dialog[open]')) {
    event.preventDefault();
    showPage('traffic');
    $('advancedFilterPanel').hidden = false;
    $('advancedFilterToggle').setAttribute('aria-expanded', 'true');
    $('advancedFilterGroups').querySelector('.filter-value')?.focus();
  }
});
window.addEventListener('blur', closeContextMenu);
window.addEventListener('resize', closeContextMenu);
document.addEventListener('keydown', event => { if (event.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement.tagName) && !document.querySelector('dialog[open]')) { event.preventDefault(); $('search').focus(); } });

function storeRecord(record) {
  const tab = sessionFor(record.tabId);
  tab.records.set(record.id, record);
  if (tab.count) tab.count.textContent = tab.records.size;
}
api.on('record', record => {
  storeRecord(record);
  if (record.tabId !== activeTab) return;
  scheduleRender();
  if (selectedId === record.id) loadDetail();
});
api.on('device', device => { knownDevices.set(device.address, device); render(); });
api.on('state', next => { updateState(next); if ($('deviceSetupDialog').open) openDeviceSetup(); });
api.on('notice', notify);
api.on('network', renderNetworkProfile);
api.on('breakpoint', item => { pendingBreakpoints.set(item.id, item); showNextBreakpoint(); });
api.on('breakpoint-rules', rules => { breakpointRules.clear(); rules.forEach(rule => breakpointRules.add(rule)); if (currentRecord) loadDetail(); });
api.on('breakpoint-resolved', id => {
  pendingBreakpoints.delete(id);
  if (activeBreakpoint === id) { activeBreakpoint = null; $('breakpointDialog').close(); }
  showNextBreakpoint();
});

api.on('cleared', id => {
  const tab = sessionFor(id);
  tab.records.clear(); tab.hiddenRecordIds.clear(); tab.hiddenHosts.clear();
  if (tab.count) tab.count.textContent = '0';
  if (id !== activeTab) return;
  selectedDomain = selectedApp = selectedDevice = null;
  resetSelection(); render();
});

filterUI.initialize(() => { scheduleRender(); if (currentRecord) renderMessages(); });

action(async () => {
  const snapshot = await api.snapshot();
  $('footerVersion').textContent = `v${snapshot.version}`;
  snapshot.records.forEach(storeRecord);
  drawTabs(snapshot.sessions);
  (snapshot.devices || []).forEach(device => knownDevices.set(device.address, device));
  (snapshot.breakpoints || []).forEach(rule => breakpointRules.add(rule));
  showSavedSettings(snapshot.settings || { doNotInspect: [], excludeInspectApps: [], excludeCaptureHosts: [], excludeCaptureApps: [] });
  renderNetworkProfile(snapshot.network);
  updateState(snapshot.state);
  if (snapshot.notice) notify(snapshot.notice);
  if (snapshot.state.running) $('automaticProxy').checked = snapshot.state.mode === 'automatic';
  const mac = snapshot.platform === 'darwin';
  const windows = snapshot.platform === 'win32';
  const automaticCertificateTrust = mac || windows;
  $('trustCertificate').hidden = !automaticCertificateTrust;
  $('removeCertificate').hidden = !automaticCertificateTrust;
  $('windowsCliTrust').hidden = !windows;
  $('systemGuide').textContent = mac ? 'macOS may ask for administrator permission. Existing proxy settings are restored on Stop.' : 'Windows user proxy settings are updated automatically and restored on Stop.';
  $('trustGuide').textContent = mac ? 'Install & Trust adds the CA to your login keychain with SSL trust. System-wide automatic installation requires a signed privileged helper.' : windows ? 'Install & Trust adds the CA to your Current User Trusted Root Certification Authorities store. Windows may show a security confirmation.' : 'Install the exported CA in your system or browser trust store, then restart the browser.';
  await refreshCertificateStatus();
  render();
});
