// Public test vectors only. These keys are reproducible by anyone. Never reuse them.
import { createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { anchorMessage, encoded, receiptHash, roleMessage, sha256 } from '../encoding.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const dest = process.argv[2] || root;
const emit = (name, value) => writeFileSync(join(dest, name), JSON.stringify(value, null, 2) + '\n');
for (const dir of ['trust', 'fixtures']) mkdirSync(join(dest, dir), { recursive: true });

const people = [
  ['field', 'Field collector', 'collector'],
  ['bench', 'Forensics analyst', 'analyst'],
  ['vault', 'Evidence custodian', 'custodian'],
  ['archive', 'Records archivist', 'archivist'],
  ['observer', 'Case observer', 'observer'],
  ['notary', 'Checkpoint witness', 'witness']
];
function demoKey(id) {
  const seed = sha256(Buffer.from('published custody lab fixture seed / ' + id));
  return createPrivateKey({
    key: Buffer.from('302e020100300506032b657004220420' + seed, 'hex'),
    type: 'pkcs8', format: 'der'
  });
}
const keys = Object.fromEntries(people.map(([id]) => [id, demoKey(id)]));
const principals = people.map(([id, name, role]) => ({
  id, name, role,
  publicKey: createPublicKey(keys[id]).export({ type: 'spki', format: 'pem' })
}));
const policy = {
  schema: 'custody/v1', principals, witness: 'notary',
  transitions: [['collect', null, 'collector'], ['transfer', 'collector', 'analyst'],
    ['transfer', 'analyst', 'custodian'], ['archive', 'custodian', 'archivist']]
};
emit('trust/policy.json', policy);
const signAs = (id, msg) => sign(null, msg, keys[id]).toString('base64');
const original = Buffer.from(
  '{"minute":"08:00","node":"demo-relay","queued":3}\n' +
  '{"minute":"08:01","node":"demo-relay","queued":5}\n' +
  '{"minute":"08:02","node":"demo-relay","queued":1}\n'
);
const asset = { id: 'EV-014', name: 'relay-queue.ndjson', bytes: original.length, sha256: sha256(original) };
writeFileSync(join(dest, 'fixtures', asset.name), original);
writeFileSync(join(dest, 'fixtures/changed.ndjson'), Buffer.from(original.toString().replace('"queued":5', '"queued":8')));
const steps = [
  ['collect', null, 'field', '09:12:00'],
  ['transfer', 'field', 'bench', '09:36:00'],
  ['transfer', 'bench', 'vault', '10:08:00'],
  ['archive', 'vault', 'archive', '11:24:00']
];
function writeHistory(stream, schedule) {
  const receipts = [];
  let prior = null;
  for (const [action, from, to, clock] of schedule) {
    const payload = { stream, artifact: asset.id, digest: asset.sha256, sequence: receipts.length + 1,
      at: '2026-11-19T' + clock + 'Z', action, from, to, previous: prior };
    const signatures = { receive: signAs(to, roleMessage('receive', payload)) };
    if (from) signatures.release = signAs(from, roleMessage('release', payload));
    receipts.push({ payload, signatures });
    prior = receiptHash(payload);
  }
  const anchor = { stream, artifact: asset, sequence: receipts.length, head: prior,
    asOf: '2026-11-19T12:00:00Z' };
  emit('trust/' + stream + '.json', { payload: anchor, signature: signAs('notary', anchorMessage(anchor)) });
  return receipts;
}
const good = writeHistory('reference', steps);
emit('fixtures/reference.json', good);
const noReceipt = structuredClone(good);
delete noReceipt[2].signatures.receive;
emit('fixtures/missing-receipt.json', noReceipt);
emit('fixtures/truncated-log.json', good.slice(0, -1));
const unauthorized = structuredClone(steps);
unauthorized[3][2] = 'observer';
emit('fixtures/unauthorized-transfer.json', writeHistory('unauthorized-transfer', unauthorized));
const reversedTime = structuredClone(steps);
reversedTime[2][3] = '09:18:00';
emit('fixtures/clock-regression.json', writeHistory('clock-regression', reversedTime));
console.log('Policy fingerprint:', sha256(encoded('custody/v1/policy', policy)));
