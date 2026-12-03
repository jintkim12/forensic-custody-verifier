import { createHash } from 'node:crypto';

// This lab's receipts contain JSON strings, null, integers, arrays and objects.
// Sort object keys recursively. Arrays preserve order. All signatures cover UTF-8.
export function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value !== null && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(key =>
      JSON.stringify(key) + ':' + canonical(value[key])
    ).join(',') + '}';
  }
  if (value === null || typeof value === 'string' || Number.isSafeInteger(value)) {
    return JSON.stringify(value);
  }
  throw new TypeError('Unsupported value in signed JSON');
}

export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
export const encoded = (purpose, payload) => Buffer.from(purpose + '\0' + canonical(payload), 'utf8');
export const receiptHash = payload => sha256(encoded('custody/v1/receipt', payload));
export const roleMessage = (slot, payload) => encoded('custody/v1/sign/' + slot, payload);
export const anchorMessage = payload => encoded('custody/v1/anchor', payload);
