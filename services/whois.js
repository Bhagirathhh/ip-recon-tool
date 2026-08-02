const net = require('net');

function queryWhois(server, query, { port = 43, timeout = 8000 } = {}) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(port, server);
    let data = '';
    socket.setTimeout(timeout);

    socket.on('connect', () => socket.write(query + '\r\n'));
    socket.on('data', (chunk) => { data += chunk.toString('utf8'); });
    socket.on('end', () => resolve(data));
    socket.on('timeout', () => { socket.destroy(); reject(new Error(`WHOIS timeout contacting ${server}`)); });
    socket.on('error', (err) => reject(err));
  });
}

/**
 * Domain WHOIS: ask IANA which registry runs this TLD, then query that
 * registry directly. This is the same referral chain `whois` on Linux uses.
 */
async function whoisDomain(domain) {
  const tld = domain.split('.').pop();
  let server = 'whois.iana.org';
  let raw = '';

  try {
    const ianaResponse = await queryWhois(server, tld);
    const referral = ianaResponse.match(/refer:\s*(\S+)/i);
    if (referral) server = referral[1];
    else raw = ianaResponse; // no referral found, IANA response is all we get
  } catch (err) {
    return { server, raw: '', error: err.message };
  }

  try {
    raw = await queryWhois(server, domain);
  } catch (err) {
    return { server, raw: '', error: err.message };
  }

  return { server, raw };
}

/**
 * IP WHOIS: starts at ARIN (the North American registry) and follows the
 * ReferralServer pointer to RIPE/APNIC/LACNIC/AFRINIC when the IP belongs
 * to a different region.
 */
async function whoisIP(ip) {
  let server = 'whois.arin.org';
  let raw;

  try {
    raw = await queryWhois(server, ip);
    const referral = raw.match(/ReferralServer:\s*whois:\/\/([^\s:/]+)/i);
    if (referral) {
      server = referral[1];
      raw = await queryWhois(server, ip);
    }
  } catch (err) {
    return { server, raw: '', error: err.message };
  }

  return { server, raw };
}

module.exports = { whoisDomain, whoisIP };
