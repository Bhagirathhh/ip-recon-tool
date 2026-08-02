const dns = require('dns').promises;

/**
 * Team Cymru run a free DNS-based lookup: reverse the IP octets and query
 * it as a TXT record under origin.asn.cymru.com. This is the same method
 * tools like `whois -h whois.cymru.com` and many router looking-glasses use.
 * IPv4 only in this simple implementation.
 */
async function ipToAsn(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;

  const reversed = parts.slice().reverse().join('.');
  try {
    const txt = await dns.resolveTxt(`${reversed}.origin.asn.cymru.com`);
    const flat = txt.map((r) => r.join('')).join(' ');
    const [asn, prefix, country, registry, allocated] = flat.split('|').map((s) => s.trim());
    const asName = asn ? await asnName(asn) : null;
    return { asn, prefix, country, registry, allocated, asName };
  } catch (err) {
    return null;
  }
}

async function asnName(asn) {
  try {
    const txt = await dns.resolveTxt(`AS${asn}.asn.cymru.com`);
    const flat = txt.map((r) => r.join('')).join(' ');
    const parts = flat.split('|').map((s) => s.trim());
    return parts[4] || null; // ASN | CC | Registry | Allocated | AS Name
  } catch (err) {
    return null;
  }
}

module.exports = { ipToAsn };
