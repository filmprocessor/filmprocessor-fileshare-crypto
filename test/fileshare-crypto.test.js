import test from 'node:test';
import assert from 'node:assert/strict';
import {
  arrayBufferToBase64,
  base64ToArrayBuffer,
  calculateChunkCount,
  createKeyFragment,
  decryptChunk,
  deriveChunkIV,
  encryptChunk,
  generateTransferKey,
  importKey,
  parseKeyFragment,
} from '../src/index.js';

test('base64 helpers round-trip bytes', () => {
  const input = new Uint8Array([0, 1, 2, 253, 254, 255]);
  const base64 = arrayBufferToBase64(input);
  assert.deepEqual(Array.from(new Uint8Array(base64ToArrayBuffer(base64))), Array.from(input));
});

test('deriveChunkIV changes only the final 32 bits', () => {
  const baseIV = new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7, 0xaa, 0xbb, 0xcc, 0xdd]);
  const iv = deriveChunkIV(baseIV, 0x000000ff);
  assert.deepEqual(Array.from(iv.slice(0, 8)), Array.from(baseIV.slice(0, 8)));
  assert.deepEqual(Array.from(iv.slice(8)), [0xaa, 0xbb, 0xcc, 0x22]);
});

test('chunk encryption decrypts with matching key and chunk index', async () => {
  const { key, keyRaw } = await generateTransferKey();
  const imported = await importKey(key, ['decrypt']);
  const baseIV = new Uint8Array(12);
  const plaintext = new TextEncoder().encode('filmprocessor zero-knowledge test');
  const encrypted = await encryptChunk(keyRaw, baseIV, 3, plaintext);
  const decrypted = await decryptChunk(imported, baseIV, 3, encrypted);
  assert.equal(new TextDecoder().decode(decrypted), 'filmprocessor zero-knowledge test');
});

test('chunk authentication fails with the wrong chunk index', async () => {
  const { keyRaw } = await generateTransferKey();
  const baseIV = new Uint8Array(12);
  const plaintext = new TextEncoder().encode('authenticated data');
  const encrypted = await encryptChunk(keyRaw, baseIV, 1, plaintext);
  await assert.rejects(() => decryptChunk(keyRaw, baseIV, 2, encrypted));
});

test('chunk count and URL fragment helpers behave predictably', () => {
  assert.equal(calculateChunkCount(0), 0);
  assert.equal(calculateChunkCount(1), 1);
  assert.equal(calculateChunkCount(65, 64), 2);

  const fragment = createKeyFragment('key-base64', 'iv-base64');
  assert.equal(fragment, '#key-base64~iv-base64');
  assert.deepEqual(parseKeyFragment(fragment), { key: 'key-base64', iv: 'iv-base64' });
});
