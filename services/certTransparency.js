/**
 * crt.sh mirrors the public Certificate Transparency logs that every
 * publicly-trusted CA is required to publish to. Any subdomain that ever
 * had a TLS certificate issued for it shows up here — a purely passive
 * lookup, nothing is probed on the target itself.
 */
async function findSubdomains(domain) {
  try {
    const res = await fetch(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, {
      headers: { 'User-Agent': 'ip-recon-tool/1.0' },
    });
    if (!res.ok) return [];
    const data = await res.json();

    const names = new Set();
    data.forEach((entry) => {
      String(entry.name_value)
        .split('\n')
        .forEach((n) => {
          const clean = n.trim().toLowerCase();
          if (clean && !clean.startsWith('*.')) names.add(clean);
        });
    });
    return Array.from(names).sort();
  } catch (err) {
    return [];
  }
}

module.exports = { findSubdomains };
