const dns = require('dns').promises;

const RECORD_TYPES = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'CAA'];

/**
 * Resolve every common DNS record type for a hostname.
 * Missing record types simply come back as null instead of throwing,
 * since it's normal for a host not to have e.g. an MX record.
 */
async function resolveAll(hostname) {
  const results = {};
  await Promise.all(
    RECORD_TYPES.map(async (type) => {
      try {
        results[type] = await dns.resolve(hostname, type);
      } catch (err) {
        results[type] = null;
      }
    })
  );
  return results;
}

async function reverseLookup(ip) {
  try {
    return await dns.reverse(ip);
  } catch (err) {
    return [];
  }
}

async function resolve4(hostname) {
  try {
    return await dns.resolve4(hostname);
  } catch (err) {
    return [];
  }
}

async function resolve6(hostname) {
  try {
    return await dns.resolve6(hostname);
  } catch (err) {
    return [];
  }
}

module.exports = { resolveAll, reverseLookup, resolve4, resolve6 };
