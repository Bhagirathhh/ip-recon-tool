const express = require('express');
const dns = require('dns').promises;
const router = express.Router();

const { resolveAll, reverseLookup, resolve4 } = require('../services/dnsLookup');
const { whoisDomain, whoisIP } = require('../services/whois');
const { ipToAsn } = require('../services/asn');
const { geoLookup } = require('../services/geoip');
const { findSubdomains } = require('../services/certTransparency');
const { getCertificate } = require('../services/sslCert');
const { getHeaders } = require('../services/httpInfo');
const { scanCommonPorts } = require('../services/portScan');

const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
const CIDR_RE = /^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/;

function detectInputType(raw) {
  const input = raw.trim();
  if (CIDR_RE.test(input)) return 'cidr';
  if (IPV4_RE.test(input)) return 'ip';
  if (/^AS\d+$/i.test(input)) return 'asn';
  if (input.includes('@')) return 'email';
  return 'domain'; // covers domain / subdomain / hostname / full URL
}

function normalizeHost(raw) {
  let h = raw.trim().replace(/^https?:\/\//i, '');
  h = h.split('/')[0].split(':')[0];
  return h.toLowerCase();
}

async function lookupDomain(rawInput) {
  const host = normalizeHost(rawInput);
  const result = { host };

  result.dns = await resolveAll(host);

  const ipv4 = result.dns.A || [];
  const ipv6 = result.dns.AAAA || [];
  result.ipAddresses = { ipv4, ipv6 };

  // Per-resolved-IP detail: ASN, geolocation, reverse DNS
  result.ipDetails = await Promise.all(
    ipv4.map(async (ip) => {
      const [asnInfo, geo, ptr] = await Promise.all([ipToAsn(ip), geoLookup(ip), reverseLookup(ip)]);
      return { ip, asn: asnInfo, geo, reverseDns: ptr };
    })
  );

  // Name server IPs (the DNS servers authoritative for this domain)
  result.nameServerIPs = await Promise.all(
    (result.dns.NS || []).map(async (ns) => ({ hostname: ns, ips: await resolve4(ns) }))
  );

  // Mail server IPs
  result.mailServerIPs = await Promise.all(
    (result.dns.MX || []).map(async (mx) => ({
      hostname: mx.exchange,
      priority: mx.priority,
      ips: await resolve4(mx.exchange),
    }))
  );

  result.whois = await whoisDomain(host);

  try {
    result.ssl = await getCertificate(host);
  } catch (err) {
    result.ssl = { error: err.message };
  }

  result.http = await getHeaders(host);

  const rootDomain = host.split('.').slice(-2).join('.');
  result.subdomains = await findSubdomains(rootDomain);

  return result;
}

async function lookupEmail(rawInput) {
  const domain = rawInput.split('@')[1];
  const result = { emailDomain: domain };
  const mxRecords = await dns.resolveMx(domain).catch(() => []);
  result.mxRecords = mxRecords;

  result.mailServers = await Promise.all(
    mxRecords.map(async (mx) => {
      const ips = await resolve4(mx.exchange);
      const [asnInfo, geo] = ips.length
        ? await Promise.all([ipToAsn(ips[0]), geoLookup(ips[0])])
        : [null, null];
      return { hostname: mx.exchange, priority: mx.priority, ips, asn: asnInfo, geo };
    })
  );

  return result;
}

async function lookupIp(ip) {
  const [reverseDns, asn, geo, whois] = await Promise.all([
    reverseLookup(ip),
    ipToAsn(ip),
    geoLookup(ip),
    whoisIP(ip),
  ]);
  return { ip, reverseDns, asn, geo, whois };
}

async function lookupCidr(cidr) {
  const [base] = cidr.split('/');
  const [asn, geo, whois] = await Promise.all([ipToAsn(base), geoLookup(base), whoisIP(base)]);
  return { cidr, sampleIp: base, asn, geo, whois };
}

async function lookupAsn(rawInput) {
  const asnNum = rawInput.replace(/^AS/i, '');
  const result = { asn: asnNum };

  try {
    const r = await fetch(`https://api.bgpview.io/asn/${asnNum}`);
    const data = await r.json();
    result.info = data.data || null;
  } catch (err) {
    result.info = null;
  }

  try {
    const r = await fetch(`https://api.bgpview.io/asn/${asnNum}/prefixes`);
    const data = await r.json();
    result.prefixes = data.data || null;
  } catch (err) {
    result.prefixes = null;
  }

  return result;
}

router.post('/lookup', async (req, res) => {
  const { input } = req.body || {};
  if (!input || !input.trim()) return res.status(400).json({ error: 'Input required' });

  const type = detectInputType(input);

  try {
    let data;
    if (type === 'email') data = await lookupEmail(input.trim());
    else if (type === 'ip') data = await lookupIp(input.trim());
    else if (type === 'cidr') data = await lookupCidr(input.trim());
    else if (type === 'asn') data = await lookupAsn(input.trim());
    else data = await lookupDomain(input.trim());

    res.json({ input, type, ...data });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/portscan', async (req, res) => {
  const { host } = req.body || {};
  if (!host || !host.trim()) return res.status(400).json({ error: 'Host required' });

  try {
    const target = normalizeHost(host);
    const results = await scanCommonPorts(target);
    res.json({ host: target, results });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
