const net = require('net');

// A short list of well-known service ports. This does a plain TCP connect
// (the same thing your browser does when it opens a page) and reports
// open/closed — it does not send exploit payloads or grab banners.
const COMMON_PORTS = {
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
  80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB',
  465: 'SMTPS', 587: 'SMTP Submission', 993: 'IMAPS', 995: 'POP3S',
  1433: 'MSSQL', 1521: 'Oracle DB', 3306: 'MySQL', 3389: 'RDP',
  5432: 'PostgreSQL', 5900: 'VNC', 5060: 'SIP / VoIP', 6379: 'Redis',
  8080: 'HTTP Alt', 8443: 'HTTPS Alt', 9200: 'Elasticsearch',
  27017: 'MongoDB', 25565: 'Minecraft',
};

function checkPort(host, port, timeout = 1500) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let status = 'closed';
    socket.setTimeout(timeout);
    socket.once('connect', () => { status = 'open'; socket.destroy(); });
    socket.once('timeout', () => socket.destroy());
    socket.once('error', () => {});
    socket.once('close', () => resolve({ port, service: COMMON_PORTS[port] || 'unknown', status }));
    socket.connect(port, host);
  });
}

async function scanCommonPorts(host) {
  const ports = Object.keys(COMMON_PORTS).map(Number);
  // Small batches so we don't open 26 sockets at once
  const results = [];
  const batchSize = 6;
  for (let i = 0; i < ports.length; i += batchSize) {
    const batch = ports.slice(i, i + batchSize);
    const batchResults = await Promise.all(batch.map((p) => checkPort(host, p)));
    results.push(...batchResults);
  }
  return results;
}

module.exports = { scanCommonPorts, COMMON_PORTS };
