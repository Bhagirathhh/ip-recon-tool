# NETRACE — IP & Network Recon Tool

A real, working OSINT tool: enter a **domain, subdomain, URL, IP, CIDR range,
ASN, or email domain**, and it resolves the associated IP addresses plus
network intelligence (DNS, WHOIS, ASN/geolocation, TLS certificate,
subdomains, CDN fingerprint, open common ports).

Everything is pulled from sources that are already public — DNS, WHOIS/RDAP
registries, TLS handshakes, and Certificate Transparency logs. No account
lookups, no bypassing of protections, no scanning of the internet at large.

## Quick start

```bash
npm install
npm start
```

Open `http://localhost:3000`.

Requires **Node.js 18+** (for built-in `fetch`) and an outbound internet
connection (the server itself makes the DNS/WHOIS/HTTPS calls, not your
browser).

## What it does, input by input

| You enter | You get back |
|---|---|
| `example.com` / `sub.example.com` / `https://example.com/page` | A/AAAA records (the site's real IPs), MX/NS host IPs, WHOIS, TLS cert details (issuer, validity, SAN), CDN fingerprint from HTTP headers, subdomains discovered via certificate transparency, and per-IP ASN + geolocation |
| `8.8.8.8` (an IP) | Reverse DNS, ASN & owning organization, geolocation, WHOIS |
| `8.8.8.0/24` (CIDR) | ASN, WHOIS/registry owner for the block |
| `AS15169` (ASN) | Organization info + every IPv4 prefix that ASN announces |
| `user@example.com` (email domain) | The domain's MX mail servers and their IPs |

Every result panel also has a **"RUN PORT CHECK"** button that does a plain
TCP-connect test against ~26 common service ports (SSH, RDP, databases,
Minecraft, VoIP, etc.) on the resolved host — the same thing sites like
`canyouseeme.org` do, not a stealth or exploit scan.

## Where the data comes from

- **DNS records** — Node's built-in `dns` module (A/AAAA/MX/NS/TXT/CNAME/SOA/CAA)
- **WHOIS** — raw socket queries to the IANA→registry referral chain (domains) and ARIN→RIR chain (IPs), same as the `whois` CLI
- **ASN / IP ownership** — Team Cymru's public DNS whois service
- **Geolocation** — [ip-api.com](https://ip-api.com) free tier (45 req/min, no key needed)
- **ASN prefixes** — [bgpview.io](https://bgpview.io) public API
- **Subdomains** — [crt.sh](https://crt.sh) Certificate Transparency log search — purely passive, nothing is probed on the target
- **TLS certificate** — a standard TLS handshake to port 443 (what every browser does)
- **CDN fingerprint** — response header patterns (`cf-ray`, `x-amz-cf-id`, etc.)

## Architecture

```
server.js              Express app, serves public/ and mounts /api
routes/lookup.js        input-type detection + orchestrates all services
services/
  dnsLookup.js           DNS record resolution + reverse DNS
  whois.js               raw WHOIS socket client (domain + IP)
  asn.js                 Team Cymru ASN lookup
  geoip.js                ip-api.com geolocation
  certTransparency.js    crt.sh subdomain discovery
  sslCert.js              TLS certificate reader
  httpInfo.js             HTTP header + CDN fingerprint
  portScan.js            common-port TCP connect check
public/                 frontend (HTML/CSS/vanilla JS, no build step)
```

Swap any service's implementation independently — e.g. drop in a paid
geolocation API in `geoip.js` for higher rate limits, or add RIPE/APNIC RDAP
directly instead of the ARIN referral chain in `whois.js`.

## Honest limits — what this can't do

- **It only finds what's already public.** A device only shows up here if it
  has a public hostname/IP and is genuinely reachable from the internet — a
  home router, IP camera, or NAS sitting behind NAT with no port forwarding
  simply isn't discoverable by name from outside the network. There's no way
  around that without either access to the local network or a request going
  to the router/ISP itself.
- **Social platforms don't leak IPs.** Instagram, WhatsApp, Telegram,
  Discord, LinkedIn, X, YouTube — a username or profile alone will never
  yield an IP, because those platforms don't expose users' IPs by design.
  This tool intentionally doesn't pretend otherwise.
- **A CDN's edge IP isn't the origin server's real IP.** If a site is behind
  Cloudflare/CloudFront/Akamai/etc., the A record you get back is the CDN
  edge, not the backend server — this tool reports that honestly (see the
  CDN fingerprint panel) rather than trying to unmask the origin.
- No mass internet-wide scanning (à la Shodan/Censys) is built in — every
  lookup targets one host you provide by name, on demand.

## Use responsibly

Run lookups only against domains, servers, and accounts you own or are
explicitly authorized to assess (e.g. your own infrastructure, a bug-bounty
scope, a client engagement). WHOIS, DNS, and certificate-transparency data
are public by design, but the port-check feature actively connects to the
target host — treat it the same as any other authorized network test.
