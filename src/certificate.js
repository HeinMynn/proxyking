const fs = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const forge = require('node-forge');

const LEAF_CACHE_VERSION = 'ios-compatible-v1';

async function refreshLeafCertificateCache(directory) {
  const markerPath = path.join(directory, '.leaf-cache-version');
  try {
    if ((await fs.readFile(markerPath, 'utf8')).trim() === LEAF_CACHE_VERSION) return false;
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const locations = [
    { directory: path.join(directory, 'certs'), keep: new Set(['ca.pem']), extension: '.pem' },
    { directory: path.join(directory, 'keys'), keep: new Set(['ca.private.key', 'ca.public.key']), extension: '.key' }
  ];
  for (const location of locations) {
    const entries = await fs.readdir(location.directory, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isFile() && entry.name.endsWith(location.extension) && !location.keep.has(entry.name)) {
        await fs.unlink(path.join(location.directory, entry.name));
      }
    }
  }
  await fs.writeFile(markerPath, LEAF_CACHE_VERSION, { mode: 0o600 });
  return true;
}

async function ensureCertificate(directory) {
  await fs.mkdir(path.join(directory, 'keys'), { recursive: true, mode: 0o700 });
  await fs.mkdir(path.join(directory, 'certs'), { recursive: true, mode: 0o700 });
  const certPath = path.join(directory, 'certs', 'ca.pem');
  try { await fs.access(certPath); return certPath; } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const keys = await promisify(crypto.generateKeyPair)('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
  const cert = forge.pki.createCertificate();
  cert.publicKey = forge.pki.publicKeyFromPem(keys.publicKey);
  cert.serialNumber = '01' + crypto.randomBytes(15).toString('hex');
  cert.validity.notBefore = new Date(Date.now() - 86400000);
  cert.validity.notAfter = new Date(Date.now() + 365 * 86400000);
  const subject = [{ name: 'commonName', value: 'Proxyking Local CA' }, { name: 'organizationName', value: 'Proxyking' }];
  cert.setSubject(subject);
  cert.setIssuer(subject);
  cert.setExtensions([
    { name: 'basicConstraints', cA: true, critical: true },
    { name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true },
    { name: 'subjectKeyIdentifier' }
  ]);
  cert.sign(forge.pki.privateKeyFromPem(keys.privateKey), forge.md.sha256.create());
  await fs.writeFile(path.join(directory, 'keys', 'ca.private.key'), keys.privateKey, { mode: 0o600 });
  await fs.writeFile(path.join(directory, 'keys', 'ca.public.key'), keys.publicKey, { mode: 0o600 });
  // Write the certificate last, so its presence indicates a complete key pair.
  await fs.writeFile(certPath, forge.pki.certificateToPem(cert), { mode: 0o600 });
  return certPath;
}

function rootDetails(pem, now = Date.now()) {
  const cert = new crypto.X509Certificate(pem);
  const start = Date.parse(cert.validFrom);
  const end = Date.parse(cert.validTo);
  const remaining = end - now;
  const day = 86400000;
  return {
    start, end, fingerprint: cert.fingerprint256,
    days: Math.max(0, Math.ceil(remaining / day)),
    validity: now < start ? 'future' : remaining <= 0 ? 'expired' : remaining <= 30 * day ? 'expiring' : 'valid'
  };
}

// Recover a shutdown between the two directory renames before issuing any certificates.
async function recoverRoot(directory) {
  const previous = directory + '.previous';
  try { await fs.access(previous); } catch (error) {
    if (error.code === 'ENOENT') return;
    throw error;
  }
  try { await fs.access(path.join(directory, 'certs', 'ca.pem')); } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    return fs.rename(previous, directory);
  }
  await fs.rm(previous, { recursive: true, force: true });
}

async function renewRoot(directory, removeTrust) {
  await recoverRoot(directory);
  const staged = await fs.mkdtemp(directory + '.next-');
  const previous = directory + '.previous';
  try {
    const next = await ensureCertificate(staged);
    await refreshLeafCertificateCache(staged);
    const cert = new crypto.X509Certificate(await fs.readFile(next));
    const key = crypto.createPrivateKey(await fs.readFile(path.join(staged, 'keys', 'ca.private.key')));
    if (!cert.ca || !cert.checkPrivateKey(key)) throw new Error('New root verification failed.');
    const result = await removeTrust(path.join(directory, 'certs', 'ca.pem'));
    await fs.rename(directory, previous);
    try { await fs.rename(staged, directory); }
    catch (error) {
      await fs.rename(previous, directory);
      throw error;
    }
    const cleanupPending = await fs.rm(previous, { recursive: true, force: true }).then(() => false, () => true);
    return { ...result, cleanupPending };
  } finally {
    await fs.rm(staged, { recursive: true, force: true });
  }
}

module.exports = { ensureCertificate, refreshLeafCertificateCache, LEAF_CACHE_VERSION, rootDetails, recoverRoot, renewRoot };
