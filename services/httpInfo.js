const CDN_HINTS = [
  { header: 'cf-ray', label: 'Cloudflare' },
  { header: 'x-amz-cf-id', label: 'Amazon CloudFront' },
  { header: 'x-akamai-transformed', label: 'Akamai' },
  { header: 'x-fastly-request-id', label: 'Fastly' },
  { header: 'x-vercel-id', label: 'Vercel' },
  { header: 'x-served-by', label: 'Fastly / Varnish' },
];

function detectCdn(headers) {
  const found = [];
  for (const { header, label } of CDN_HINTS) {
    if (headers[header]) found.push(label);
  }
  const server = (headers['server'] || '').toLowerCase();
  if (server.includes('cloudflare') && !found.includes('Cloudflare')) found.push('Cloudflare');
  return found;
}

async function getHeaders(host) {
  const results = {};
  for (const scheme of ['https', 'http']) {
    try {
      const res = await fetch(`${scheme}://${host}/`, { method: 'GET', redirect: 'manual' });
      const headers = Object.fromEntries(res.headers.entries());
      results[scheme] = { status: res.status, headers, cdnGuess: detectCdn(headers) };
    } catch (err) {
      results[scheme] = { error: err.message };
    }
  }
  return results;
}

module.exports = { getHeaders };
