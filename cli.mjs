import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { verifyBundle } from './verifier.mjs';

const root = fileURLToPath(new URL('.', import.meta.url));
export const catalog = [
  ['reference', 'Complete transfer', 'Four signed receipts follow the item from collection through archival.'],
  ['missing-receipt', 'Missing countersignature', 'The item and all four entries arrived, but one handoff lacks an acknowledgment.'],
  ['altered-bytes', 'Same size, different bytes', 'A single digit changed in the artifact while the custody log remained intact.'],
  ['truncated-log', 'Authentic but incomplete', 'A bundle ends after the move to the evidence vault. Can the reviewer accept it?'],
  ['unauthorized-transfer', 'Signed by the wrong role', 'A registered observer signs for an archival deposit.'],
  ['clock-regression', 'Clock runs backward', 'A later signed handoff has a timestamp earlier than the preceding one.']
];
const read = name => JSON.parse(readFileSync(name, 'utf8'));
export function inputs(id) {
  if (!catalog.some(([known]) => known === id)) throw new Error('Unknown case: ' + id);
  const stream = ['unauthorized-transfer', 'clock-regression'].includes(id) ? id : 'reference';
  return {
    policy: read(join(root, 'trust/policy.json')), expectedStream: stream,
    envelope: read(join(root, 'trust/' + stream + '.json')),
    receipts: read(join(root, 'fixtures/' + (id === 'altered-bytes' ? 'reference' : id) + '.json')),
    bytes: readFileSync(join(root, 'fixtures/' + (id === 'altered-bytes' ? 'changed.ndjson' : 'relay-queue.ndjson')))
  };
}
export function buildReport() {
  const baseline = inputs('reference');
  return { title: 'Forensic Custody Verifier', artifact: baseline.envelope.payload.artifact,
    principals: baseline.policy.principals.map(({ id, name, role }) => ({ id, name, role })),
    cases: catalog.map(([id, title, context]) => ({ id, title, context, ...verifyBundle(inputs(id)) })) };
}
function main() {
  const { values } = parseArgs({ options: {
    case: { type: 'string' }, bundle: { type: 'string' }, artifact: { type: 'string' },
    report: { type: 'string' }, check: { type: 'boolean' }
  } });
  if (values.report || values.check) {
    if (values.case || values.bundle || values.artifact) throw new Error('Choose case verification or full report generation.');
    const output = JSON.stringify(buildReport(), null, 2) + '\n';
    const destination = values.report || join(root, 'evidence/report.json');
    if (values.check) {
      if (readFileSync(destination, 'utf8').replaceAll('\r\n', '\n') !== output) throw new Error('Stale evidence report.');
      console.log('Verified all six cases and reproduced the published report.');
    } else writeFileSync(destination, output);
    return;
  }
  const evidence = inputs(values.case || 'reference');
  if (values.bundle) evidence.receipts = read(values.bundle);
  if (values.artifact) evidence.bytes = readFileSync(values.artifact);
  const result = verifyBundle(evidence);
  console.log(JSON.stringify(result, null, 2));
  if (result.decision === 'HOLD') process.exitCode = 2;
}
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try { main(); } catch (error) {
    console.error('Verification stopped: ' + error.message);
    process.exitCode = 1;
  }
}
