const test = require('node:test');
const assert = require('node:assert/strict');
const { CaptureEngine } = require('../src/engine');

test('HAR imports preserve binary bodies, duplicate headers and incomplete request flags', () => {
  const engine = new CaptureEngine();
  const entry = {
    request: { method: 'POST', url: 'https://api.example.com/path?a=1', bodySize: 25 },
    response: { status: 200, headers: ['a', 'b'].map(value => ({ name: 'Set-Cookie', value })),
      content: { text: 'AAEC', encoding: 'base64' } }
  };
  const result = engine.importHar({ log: { entries: [null, entry] } });
  assert.equal(result.skipped, 1);
  const record = engine.detail(result.records[0].id);
  assert.equal(record.requestBody.truncated, true);
  assert.deepEqual(record.responseHeaders['set-cookie'], ['a', 'b']);
  assert.equal(record.responseBody.size, 3);
  assert.equal(engine.exportHar().log.entries[0].response.content.encoding, 'base64');
  assert.throws(() => engine.importHar({}), /Invalid HAR/);
  assert.equal(engine.list().length, 1);
});
