import { verify } from 'node:crypto';
import { anchorMessage, encoded, receiptHash, roleMessage, sha256 } from './encoding.mjs';

// The verifier's distribution is the trust boundary. The presented bundle cannot
// nominate signing keys, role-transition policy, a witness key or a checkpoint.
const POLICY_PIN = 'b5aab591388ad0d9eedbdfcdb23b0f05c39715a1331851e7e8abf2d3082b7d6f';
const CHECKPOINT_PINS = new Map([
  ['reference', '854c97f66ad02b1c6a851c49ada69986e5477cc2dccb9b11418441606d9d5764'],
  ['clock-regression', '0ced5ea4b22213054dc9b799be2b877eb9c5265ab40854e66a37c4ce0c939fbb'],
  ['unauthorized-transfer', '4c373974706211bcb69564f8bc02d768d7f0fcf50d4647ff8da9fc1371c7e7e3']
]);
export const result = (id, label, ok, detail) => ({ id, label, ok, detail });
const hexDigest = /^[a-f0-9]{64}$/;
const payloadFields = ['action', 'artifact', 'at', 'digest', 'from', 'previous', 'sequence', 'stream', 'to'];

function trustedSignature(key, message, signature) {
  if (!key || typeof signature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(signature)) return false;
  const bytes = Buffer.from(signature, 'base64');
  return bytes.toString('base64') === signature && verify(null, message, key.publicKey, bytes);
}

function utc(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value)) return NaN;
  const ms = Date.parse(value);
  return Number.isFinite(ms) && new Date(ms).toISOString().replace('.000Z', 'Z') === value ? ms : NaN;
}

function readReference(policy, envelope, expectedStream) {
  if (sha256(encoded('custody/v1/policy', policy)) !== POLICY_PIN) {
    throw new Error('Untrusted policy or key directory: pinned fingerprint mismatch.');
  }
  const directory = new Map(policy.principals.map(person => [person.id, person]));
  const anchor = envelope.payload;
  if (!trustedSignature(directory.get(policy.witness), anchorMessage(anchor), envelope.signature)) {
    throw new Error('Checkpoint witness signature did not verify.');
  }
  if (CHECKPOINT_PINS.get(expectedStream) !== sha256(anchorMessage(anchor))) {
    throw new Error('Checkpoint differs from the independently pinned snapshot for this stream.');
  }
  if (anchor.stream !== expectedStream || !Number.isSafeInteger(anchor.sequence) || anchor.sequence <= 0 ||
      !hexDigest.test(anchor.head) || !hexDigest.test(anchor.artifact.sha256) ||
      !Number.isSafeInteger(anchor.artifact.bytes) || anchor.artifact.bytes < 0 || !Number.isFinite(utc(anchor.asOf))) {
    throw new Error('Checkpoint does not satisfy the selected reference scope.');
  }
  return { anchor, directory };
}

export function verifyBundle({ policy, envelope, expectedStream, receipts, bytes }) {
  const { anchor, directory } = readReference(policy, envelope, expectedStream);
  if (!Array.isArray(receipts)) throw new Error('A receipt bundle must be an array.');
  const observedDigest = sha256(bytes);
  const observedBytes = bytes.length;
  let previousHash = null;
  let previousHolder = null;
  let previousTime = -Infinity;
  const timeline = receipts.map((row, index) => {
    const step = row?.payload;
    if (!step || Object.keys(step).sort().join('|') !== payloadFields.join('|')) {
      throw new Error('Unexpected receipt schema at position ' + (index + 1));
    }
    const hash = receiptHash(step);
    const at = utc(step.at);
    const from = directory.get(step.from);
    const to = directory.get(step.to);
    const hasFrom = step.from !== null;
    const collector = !hasFrom && step.action === 'collect' && index === 0;
    const sig = row.signatures || {};
    const receive = trustedSignature(to, roleMessage('receive', step), sig.receive);
    const release = hasFrom && trustedSignature(from, roleMessage('release', step), sig.release);
    const signOk = receive && (hasFrom ? release : collector);
    const signDetail = signOk ? (collector ? 'Collector signature verified.' : 'Release and receipt signatures verified.') :
      [!receive && 'Recipient signature missing or invalid.', hasFrom && !release && 'Release signature missing or invalid.',
        !hasFrom && !collector && 'Missing releasing custodian.'].filter(Boolean).join(' ');
    const permitted = policy.transitions.some(([action, sourceRole, nextRole]) =>
      action === step.action && (hasFrom ? from?.role : null) === sourceRole && to?.role === nextRole);
    const noRestart = index === 0 ? collector : hasFrom && step.action !== 'collect';
    const authorityOk = permitted && noRestart && step.from === previousHolder;
    const scoped = step.stream === expectedStream && step.artifact === anchor.artifact.id && step.digest === anchor.artifact.sha256;
    const continuous = step.previous === previousHash && step.sequence === index + 1 && scoped;
    const ordered = Number.isFinite(at) && at >= previousTime && at <= utc(anchor.asOf);
    const checks = [
      result('signatures', 'Handoff signatures', signOk, signDetail),
      result('authority', 'Custody authority', authorityOk, authorityOk ? 'Holder and role transition permitted.' :
        'Sender must hold the item and both roles must permit this action.'),
      result('continuity', 'Receipt chain', continuous, continuous ? 'Sequence, prior hash and artifact binding agree.' :
        'Sequence, prior hash or artifact binding differs from the reference.'),
      result('time', 'Time order', ordered, ordered ? 'UTC event time falls within the recorded chronology.' :
        'Timestamp is invalid, earlier than its predecessor or later than the checkpoint.')
    ];
    previousHash = hash;
    previousHolder = step.to;
    previousTime = Number.isFinite(at) ? Math.max(previousTime, at) : previousTime;
    return { sequence: step.sequence, at: step.at, action: step.action, from: step.from,
      to: step.to, hash, checks };
  });
  const matches = observedDigest === anchor.artifact.sha256 && observedBytes === anchor.artifact.bytes;
  const checkpointOk = timeline.length === anchor.sequence && previousHash === anchor.head;
  const checks = [result('bytes', 'Artifact integrity', matches, matches ?
    'Byte count and SHA-256 match the witnessed acquisition.' : 'Presented artifact differs from the witnessed acquisition.')];
  for (const [id, label] of [['signatures', 'Handoff signatures'], ['authority', 'Custody authority'],
      ['continuity', 'Receipt chain'], ['time', 'Time order']]) {
    const failed = timeline.filter(row => !row.checks.find(check => check.id === id).ok);
    const ok = timeline.length > 0 && failed.length === 0;
    const detail = !timeline.length ? 'No receipts presented.' : ok ? 'Passed on all ' + timeline.length + ' presented receipts.' :
      'Review receipt ' + failed.map(row => row.sequence).join(', ') + '.';
    checks.push(result(id, label, ok, detail));
  }
  checks.push(result('checkpoint', 'Witness checkpoint', checkpointOk, checkpointOk ?
    'Signed checkpoint count and head match the presented log.' :
    'Presented count or final receipt hash differs from the signed checkpoint.'));
  const failures = checks.filter(check => !check.ok);
  return {
    decision: failures.length ? 'HOLD' : 'ACCEPT',
    summary: failures.length ? 'Hold for review. ' + failures.map(check => check.label + ': ' + check.detail).join(' ') :
      'Artifact, handoffs and witnessed endpoint all verify.',
    expectedDigest: anchor.artifact.sha256, observedDigest, observedBytes, checks, timeline,
    checkpoint: { expectedSequence: anchor.sequence, presentedSequence: timeline.length,
      expectedHead: anchor.head, presentedHead: previousHash, asOf: anchor.asOf }
  };
}
