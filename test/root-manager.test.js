const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { ensureCertificate, rootDetails, renewRoot, recoverRoot } = require('../src/certificate');

test('root reminders and renewal preserve the original on cancellation and replace stale leaves on success', async t => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'proxyking-root-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const store = path.join(dir, 'certificates');
  const file = await ensureCertificate(store);
  const original = await fs.readFile(file);
  const { end, fingerprint } = rootDetails(original);
  const boundary = end - 30 * 86400000;
  assert.equal(rootDetails(original, boundary - 1).validity, 'valid');
  assert.equal(rootDetails(original, boundary).validity, 'expiring');
  assert.equal(rootDetails(original, end).validity, 'expired');
  await fs.rename(store, store + '.previous');
  await recoverRoot(store);
  const leaf = path.join(store, 'certs', 'localhost.pem');
  await fs.writeFile(leaf, 'old');
  await assert.rejects(renewRoot(store, async () => { throw new Error('cancelled'); }), /cancelled/);
  assert.deepEqual(await fs.readFile(file), original);
  await renewRoot(store, async old => {
    assert.deepEqual(await fs.readFile(old), original);
    return { removed: true };
  });
  assert.notEqual(rootDetails(await fs.readFile(file)).fingerprint, fingerprint);
  await assert.rejects(fs.access(leaf), { code: 'ENOENT' });
  assert.deepEqual(await fs.readdir(dir), ['certificates']);
});
