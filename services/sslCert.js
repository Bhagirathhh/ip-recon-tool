const tls = require('tls');

function getCertificate(host, port = 443, timeout = 8000) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      { host, port, servername: host, rejectUnauthorized: false, timeout },
      () => {
        const cert = socket.getPeerCertificate();
        socket.end();
        if (!cert || Object.keys(cert).length === 0) {
          return reject(new Error('Server did not present a certificate'));
        }
        resolve({
          subject: cert.subject,
          issuer: cert.issuer,
          validFrom: cert.valid_from,
          validTo: cert.valid_to,
          subjectAltName: cert.subjectaltname || null,
          serialNumber: cert.serialNumber,
        });
      }
    );
    socket.on('timeout', () => { socket.destroy(); reject(new Error('TLS connection timed out')); });
    socket.on('error', (err) => reject(err));
  });
}

module.exports = { getCertificate };
