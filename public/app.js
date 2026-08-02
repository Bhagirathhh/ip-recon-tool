const form = document.getElementById('lookup-form');
const input = document.getElementById('target-input');
const typeSelect = document.getElementById('type-select');
const runBtn = document.getElementById('run-btn');
const consoleEl = document.querySelector('.console');
const statusLine = document.getElementById('status-line');
const resultsEl = document.getElementById('results');
const resultsGrid = document.getElementById('results-grid');
const emptyState = document.getElementById('empty-state');
const clockEl = document.getElementById('clock');

setInterval(() => {
  clockEl.textContent = new Date().toTimeString().split(' ')[0];
}, 1000);

function esc(str) {
  if (str === null || str === undefined) return '';
  return String(str).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

function setStatus(msg, isError = false) {
  statusLine.hidden = !msg;
  statusLine.textContent = msg;
  statusLine.classList.toggle('error', isError);
}

function panel(title, bodyHtml, { full = false, extraHeader = '' } = {}) {
  return `
    <div class="panel ${full ? 'full' : ''}">
      <div class="panel-title"><span>[ ${esc(title)} ]</span>${extraHeader}</div>
      <div class="panel-body">${bodyHtml}</div>
    </div>`;
}

function kv(pairs) {
  return `<div class="kv">${pairs
    .filter(([, v]) => v !== undefined && v !== null && v !== '')
    .map(([k, v]) => `<span class="k">${esc(k)}</span><span class="v">${esc(v)}</span>`)
    .join('')}</div>`;
}

function tagList(items, cls = '') {
  if (!items || !items.length) return '<span class="empty-note">none found</span>';
  return `<div class="tag-list">${items.map((i) => `<span class="tag ${cls}">${esc(i)}</span>`).join('')}</div>`;
}

function geoLine(geo) {
  if (!geo) return 'no geolocation data';
  return [geo.city, geo.regionName, geo.country].filter(Boolean).join(', ') +
    (geo.isp ? ` · ${geo.isp}` : '') + (geo.org && geo.org !== geo.isp ? ` (${geo.org})` : '');
}

// ---------- renderers per lookup type ----------

function renderDomain(data) {
  const panels = [];

  panels.push(panel('IP ADDRESSES', `
    <div style="margin-bottom:8px">${tagList(data.ipAddresses.ipv4, 'ip')}</div>
    ${data.ipAddresses.ipv6 && data.ipAddresses.ipv6.length ? `<div class="empty-note" style="margin-bottom:4px">IPv6:</div>${tagList(data.ipAddresses.ipv6, 'ip')}` : ''}
  `));

  if (data.ipDetails && data.ipDetails.length) {
    const rows = data.ipDetails.map((d) => `
      <div style="margin-bottom:14px;padding-bottom:12px;border-bottom:1px dashed var(--panel-border)">
        ${kv([
          ['IP', d.ip],
          ['ASN', d.asn ? `AS${d.asn.asn} — ${esc(d.asn.asName || '')}` : 'unknown'],
          ['Location', geoLine(d.geo)],
          ['Reverse DNS', (d.reverseDns || []).join(', ') || '—'],
        ])}
      </div>`).join('');
    panels.push(panel('ASN / GEOLOCATION (per IP)', rows));
  }

  const dnsRows = Object.entries(data.dns || {}).filter(([, v]) => v).map(([type, val]) => {
    const display = Array.isArray(val)
      ? val.map((v) => (typeof v === 'string' ? v : JSON.stringify(v))).join('<br>')
      : JSON.stringify(val);
    return `<div class="kv"><span class="k">${esc(type)}</span><span class="v">${display}</span></div>`;
  }).join('');
  panels.push(panel('DNS RECORDS', dnsRows || '<span class="empty-note">no records found</span>'));

  if (data.nameServerIPs && data.nameServerIPs.length) {
    const rows = data.nameServerIPs.map((ns) => kv([[ns.hostname, ns.ips.join(', ') || '—']])).join('');
    panels.push(panel('DNS SERVER IPs', rows));
  }

  if (data.mailServerIPs && data.mailServerIPs.length) {
    const rows = data.mailServerIPs.map((mx) => kv([[`${mx.hostname} (pri ${mx.priority})`, mx.ips.join(', ') || '—']])).join('');
    panels.push(panel('MAIL SERVER IPs', rows));
  }

  if (data.ssl && !data.ssl.error) {
    panels.push(panel('SSL CERTIFICATE', kv([
      ['Subject CN', data.ssl.subject && data.ssl.subject.CN],
      ['Issuer', data.ssl.issuer && (data.ssl.issuer.O || data.ssl.issuer.CN)],
      ['Valid From', data.ssl.validFrom],
      ['Valid To', data.ssl.validTo],
      ['SAN', data.ssl.subjectAltName],
    ])));
  } else if (data.ssl && data.ssl.error) {
    panels.push(panel('SSL CERTIFICATE', `<span class="empty-note">${esc(data.ssl.error)}</span>`));
  }

  if (data.http) {
    const rows = Object.entries(data.http).map(([scheme, info]) => {
      if (info.error) return `<div class="empty-note">${scheme}: ${esc(info.error)}</div>`;
      const cdn = info.cdnGuess && info.cdnGuess.length ? `CDN: ${info.cdnGuess.join(', ')}` : 'no CDN signature detected';
      return kv([
        [`${scheme} status`, info.status],
        ['server', info.headers['server']],
        ['cdn', cdn],
      ]);
    }).join('');
    panels.push(panel('HTTP / CDN FINGERPRINT', rows));
  }

  panels.push(panel('SUBDOMAINS (certificate transparency)',
    `<div class="subdomain-list">${(data.subdomains || []).map((s) => esc(s)).join('<br>') || '<span class="empty-note">none found</span>'}</div>`,
    { full: true }
  ));

  panels.push(panel('WHOIS', `<div class="raw-block">${esc((data.whois && data.whois.raw) || data.whois.error || 'no data')}</div>`, { full: true }));

  panels.push(panel('COMMON PORTS', `
    <div id="portscan-area">
      <button class="scan-btn" id="portscan-btn" data-host="${esc(data.host)}">RUN PORT CHECK</button>
      <div id="portscan-results" style="margin-top:10px"></div>
    </div>`, { full: true }));

  return panels.join('');
}

function renderIp(data) {
  const panels = [];
  panels.push(panel('HOST INFO', kv([
    ['IP', data.ip],
    ['ASN', data.asn ? `AS${data.asn.asn} — ${data.asn.asName || ''}` : 'unknown'],
    ['Location', geoLine(data.geo)],
    ['Reverse DNS', (data.reverseDns || []).join(', ') || '—'],
  ])));
  panels.push(panel('WHOIS', `<div class="raw-block">${esc((data.whois && data.whois.raw) || 'no data')}</div>`, { full: true }));
  panels.push(panel('COMMON PORTS', `
    <div id="portscan-area">
      <button class="scan-btn" id="portscan-btn" data-host="${esc(data.ip)}">RUN PORT CHECK</button>
      <div id="portscan-results" style="margin-top:10px"></div>
    </div>`, { full: true }));
  return panels.join('');
}

function renderCidr(data) {
  const panels = [];
  panels.push(panel('RANGE INFO', kv([
    ['CIDR', data.cidr],
    ['Sample IP', data.sampleIp],
    ['ASN', data.asn ? `AS${data.asn.asn} — ${data.asn.asName || ''}` : 'unknown'],
    ['Location', geoLine(data.geo)],
  ])));
  panels.push(panel('WHOIS', `<div class="raw-block">${esc((data.whois && data.whois.raw) || 'no data')}</div>`, { full: true }));
  return panels.join('');
}

function renderAsn(data) {
  const panels = [];
  const info = data.info || {};
  panels.push(panel('ASN INFO', kv([
    ['ASN', 'AS' + data.asn],
    ['Name', info.name],
    ['Description', info.description_short],
    ['Country', info.country_code],
  ])));
  const prefixes = (data.prefixes && data.prefixes.ipv4_prefixes) || [];
  panels.push(panel('ANNOUNCED IPv4 PREFIXES',
    tagList(prefixes.slice(0, 60).map((p) => p.prefix), 'ip'), { full: true }));
  return panels.join('');
}

function renderEmail(data) {
  const panels = [];
  panels.push(panel('MAIL SERVERS (MX)', data.mailServers.map((mx) => `
    <div style="margin-bottom:12px;padding-bottom:10px;border-bottom:1px dashed var(--panel-border)">
      ${kv([
        ['Host', mx.hostname],
        ['Priority', mx.priority],
        ['IP', mx.ips.join(', ') || '—'],
        ['ASN', mx.asn ? `AS${mx.asn.asn} — ${mx.asn.asName || ''}` : 'unknown'],
        ['Location', geoLine(mx.geo)],
      ])}
    </div>`).join('') || '<span class="empty-note">no MX records found</span>', { full: true }));
  return panels.join('');
}

// ---------- port scan ----------

async function runPortScan(btn) {
  const host = btn.dataset.host;
  const out = document.getElementById('portscan-results');
  btn.disabled = true;
  btn.textContent = 'SCANNING…';
  try {
    const res = await fetch('/api/portscan', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ host }),
    });
    const data = await res.json();
    if (data.error) throw new Error(data.error);
    out.innerHTML = data.results.map((r) => `
      <div class="port-row">
        <span>${esc(r.port)} — ${esc(r.service)}</span>
        <span class="${r.status === 'open' ? 'port-open' : 'port-closed'}">${esc(r.status)}</span>
      </div>`).join('');
  } catch (err) {
    out.innerHTML = `<span class="empty-note">${esc(err.message)}</span>`;
  }
  btn.remove();
}

resultsGrid.addEventListener('click', (e) => {
  if (e.target && e.target.id === 'portscan-btn') runPortScan(e.target);
});

// ---------- main submit ----------

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const value = input.value.trim();
  if (!value) return;

  runBtn.disabled = true;
  consoleEl.classList.add('scanning');
  setStatus(`Resolving ${value} ...`);
  resultsEl.hidden = true;
  emptyState.hidden = true;

  try {
    const res = await fetch('/api/lookup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ input: value, type: typeSelect.value }),
    });
    const data = await res.json();
    if (data.error) throw new Error(data.error);

    let html = '';
    if (data.type === 'domain') html = renderDomain(data);
    else if (data.type === 'ip') html = renderIp(data);
    else if (data.type === 'cidr') html = renderCidr(data);
    else if (data.type === 'asn') html = renderAsn(data);
    else if (data.type === 'email') html = renderEmail(data);

    resultsGrid.innerHTML = html;
    resultsEl.hidden = false;
    setStatus(`Done · detected type: ${data.type}`);
  } catch (err) {
    setStatus(`Error: ${err.message}`, true);
    emptyState.hidden = false;
  } finally {
    runBtn.disabled = false;
    consoleEl.classList.remove('scanning');
  }
});
