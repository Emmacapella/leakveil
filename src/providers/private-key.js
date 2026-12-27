'use strict';

module.exports = [
  {
    id: 'private-key-pem',
    provider: 'crypto',
    title: 'PEM or OpenSSH Private Key Block',
    severity: 'critical',
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----[\s\S]{32,8192}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----/
  }
];
