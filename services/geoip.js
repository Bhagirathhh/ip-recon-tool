/**
 * ip-api.com's free tier needs no API key (45 req/min limit, HTTP only).
 * For production use, swap in a paid key-based provider (ipinfo.io, etc.)
 * to get HTTPS and a higher rate limit.
 */
async function geoLookup(ip) {
  try {
    const res = await fetch(
      `http://ip-api.com/json/${ip}?fields=status,message,country,regionName,city,zip,lat,lon,isp,org,as,query`
    );
    const data = await res.json();
    if (data.status !== 'success') return null;
    return data;
  } catch (err) {
    return null;
  }
}

module.exports = { geoLookup };
