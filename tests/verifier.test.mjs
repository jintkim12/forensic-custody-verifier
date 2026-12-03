import assert from 'node:assert/strict';
import { createPrivateKey, sign } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { anchorMessage, canonical, receiptHash, sha256 } from '../encoding.mjs';
import { buildReport, inputs } from '../cli.mjs';
import { verifyBundle } from '../verifier.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const failed = input => verifyBundle(input).checks.filter(check => !check.ok).map(check => check.id);
for (const [id, bad] of Object.entries({
  reference: [], 'missing-receipt': ['signatures'], 'truncated-log': ['checkpoint'],
  'altered-bytes': ['bytes'], 'unauthorized-transfer': ['authority'], 'clock-regression': ['time']
})) {
  test(id + ' isolates its expected verdict', () => {
    const input = inputs(id);
    assert.deepEqual(failed(input), bad);
    assert.equal(verifyBundle(input).decision, bad.length ? 'HOLD' : 'ACCEPT');
  });
}
test('checkpoint authenticity is checked before a bundle can be accepted', () => {
  const data = inputs('reference');
  data.envelope.payload.sequence--;
  assert.throws(() => verifyBundle(data), /witness signature/);
});
test('even a genuinely signed earlier checkpoint cannot replace the pinned snapshot', () => {
  const data = inputs('truncated-log');
  const witnessSeed = sha256(Buffer.from('published custody lab fixture seed / notary'));
  const fixtureKey = createPrivateKey({ format: 'der', type: 'pkcs8',
    key: Buffer.from('302e020100300506032b657004220420' + witnessSeed, 'hex') });
  data.envelope.payload.sequence = data.receipts.length;
  data.envelope.payload.head = receiptHash(data.receipts.at(-1).payload);
  data.envelope.signature = sign(null, anchorMessage(data.envelope.payload), fixtureKey).toString('base64');
  assert.throws(() => verifyBundle(data), /pinned snapshot/);
});
test('modifying the key directory fails closed', () => {
  const data = inputs('reference');
  data.policy.principals[0].publicKey = data.policy.principals[1].publicKey;
  assert.throws(() => verifyBundle(data), /pinned fingerprint/);
});
test('a checkpoint signed for a different exercise cannot be substituted', () => {
  const data = inputs('unauthorized-transfer');
  data.envelope = inputs('clock-regression').envelope;
  assert.throws(() => verifyBundle(data), /pinned snapshot/);
});
test('the release and receiving signatures cannot be interchanged', () => {
  const data = inputs('reference');
  const s = data.receipts[1].signatures;
  [s.release, s.receive] = [s.receive, s.release];
  assert.deepEqual(failed(data), ['signatures']);
});
test('a copied receipt at another position breaks continuity', () => {
  const data = inputs('reference');
  data.receipts.splice(2, 0, structuredClone(data.receipts[1]));
  assert.ok(failed(data).includes('continuity'));
});
test('unrecognized recipient cannot borrow authority or a signature', () => {
  const data = inputs('reference');
  data.receipts[3].payload.to = 'unregistered';
  const failures = failed(data);
  assert.ok(failures.includes('authority') && failures.includes('signatures'));
});
test('empty bundles cannot yield vacuous success', () => {
  const data = inputs('reference');
  data.receipts = [];
  assert.deepEqual(failed(data), ['signatures', 'authority', 'continuity', 'time', 'checkpoint']);
});
test('reject invalid calendar days and post-checkpoint times', () => {
  for (const timestamp of ['2026-11-31T11:24:00Z', '2026-11-19T13:12:00Z']) {
    const data = inputs('reference');
    data.receipts[3].payload.at = timestamp;
    assert.ok(failed(data).includes('time'));
  }
});
test('extra signed payload fields require a new schema version', () => {
  const data = inputs('reference');
  data.receipts[0].payload.extra = 'unsupported';
  assert.throws(() => verifyBundle(data), /Unexpected receipt schema/);
});
test('JSON property order does not change the signature or digest', () => {
  const data = inputs('reference');
  for (const row of data.receipts) row.payload = Object.fromEntries(Object.entries(row.payload).reverse());
  assert.deepEqual(failed(data), []);
  assert.throws(() => canonical({ quantity: 1.5 }), /Unsupported/);
});
test('CLI distinguishes acceptance, review holds and unreadable input', () => {
  const run = args => spawnSync(process.execPath, ['cli.mjs', ...args], { cwd: root, encoding: 'utf8' });
  assert.equal(run(['--case', 'reference']).status, 0);
  const altered = run(['--artifact', 'fixtures/changed.ndjson']);
  assert.equal(altered.status, 2);
  assert.equal(JSON.parse(altered.stdout).decision, 'HOLD');
  assert.equal(run(['--bundle', 'fixtures/no-such-file.json']).status, 1);
});
test('all published fixture bytes reproduce from public test vectors', () => {
  const dest = mkdtempSync(join(tmpdir(), 'custody-fixtures-'));
  try {
    execFileSync(process.execPath, ['tools/build-fixtures.mjs', dest], { cwd: root });
    for (const dir of ['fixtures', 'trust']) {
      const files = readdirSync(join(root, dir)).sort();
      assert.deepEqual(readdirSync(join(dest, dir)).sort(), files);
      for (const file of files) assert.deepEqual(readFileSync(join(dest, dir, file)), readFileSync(join(root, dir, file)));
    }
  } finally { rmSync(dest, { recursive: true, force: true }); }
});
test('published report equals computed case evidence', () => {
  assert.deepEqual(JSON.parse(readFileSync(join(root, 'evidence/report.json'), 'utf8')), buildReport());
});
