export const CHUNK_SIZE = 64 * 1024 * 1024;
export const GCM_TAG_SIZE = 16;
export const AES_GCM_KEY_BITS = 256;
export const AES_GCM_IV_BYTES = 12;

async function getWebCrypto() {
  if (globalThis.crypto?.subtle) return globalThis.crypto;
  try {
    const { webcrypto } = await import("node:crypto");
    return webcrypto;
  } catch {
    throw new Error("Web Crypto API is not available in this environment");
  }
}

function assertBaseIV(baseIV) {
  if (!(baseIV instanceof Uint8Array) || baseIV.byteLength !== AES_GCM_IV_BYTES) {
    throw new TypeError(`baseIV must be a ${AES_GCM_IV_BYTES}-byte Uint8Array`);
  }
}

function toUint8Array(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  throw new TypeError("Expected ArrayBuffer or Uint8Array");
}

export async function generateTransferKey() {
  const cryptoApi = await getWebCrypto();
  const keyRaw = await cryptoApi.subtle.generateKey(
    { name: "AES-GCM", length: AES_GCM_KEY_BITS },
    true,
    ["encrypt", "decrypt"],
  );
  const exportedKey = await cryptoApi.subtle.exportKey("raw", keyRaw);
  return {
    key: arrayBufferToBase64(exportedKey),
    keyRaw,
  };
}

export async function importKey(keyBase64, usages = ["decrypt"]) {
  const cryptoApi = await getWebCrypto();
  const keyBuffer = base64ToArrayBuffer(keyBase64);
  return cryptoApi.subtle.importKey(
    "raw",
    keyBuffer,
    { name: "AES-GCM", length: AES_GCM_KEY_BITS },
    false,
    usages,
  );
}

export function createBaseIV() {
  const iv = new Uint8Array(AES_GCM_IV_BYTES);
  globalThis.crypto?.getRandomValues?.(iv);
  if (iv.some((byte) => byte !== 0)) return iv;
  throw new Error("Secure random values are not available in this environment");
}

export function deriveChunkIV(baseIV, chunkIndex) {
  assertBaseIV(baseIV);
  if (!Number.isSafeInteger(chunkIndex) || chunkIndex < 0) {
    throw new RangeError("chunkIndex must be a non-negative safe integer");
  }
  if (chunkIndex > 0xffffffff) {
    throw new RangeError("chunkIndex must fit in 32 bits for this IV derivation");
  }

  const iv = new Uint8Array(baseIV);
  const view = new DataView(iv.buffer, iv.byteOffset, iv.byteLength);
  const current = view.getUint32(8, false);
  view.setUint32(8, current ^ chunkIndex, false);
  return iv;
}

export async function encryptChunk(key, baseIV, chunkIndex, chunkData) {
  const cryptoApi = await getWebCrypto();
  const iv = deriveChunkIV(baseIV, chunkIndex);
  return cryptoApi.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    toUint8Array(chunkData),
  );
}

export async function decryptChunk(key, baseIV, chunkIndex, encryptedData) {
  const cryptoApi = await getWebCrypto();
  const iv = deriveChunkIV(baseIV, chunkIndex);
  return cryptoApi.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    toUint8Array(encryptedData),
  );
}

export function calculateChunkCount(fileSize, chunkSize = CHUNK_SIZE) {
  if (!Number.isSafeInteger(fileSize) || fileSize < 0) {
    throw new RangeError("fileSize must be a non-negative safe integer");
  }
  if (!Number.isSafeInteger(chunkSize) || chunkSize <= 0) {
    throw new RangeError("chunkSize must be a positive safe integer");
  }
  return Math.ceil(fileSize / chunkSize);
}

export function arrayBufferToBase64(buffer) {
  const bytes = toUint8Array(buffer);
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function base64ToArrayBuffer(base64) {
  if (typeof base64 !== "string" || base64.length === 0) {
    throw new TypeError("base64 must be a non-empty string");
  }
  if (typeof Buffer !== "undefined") {
    const buffer = Buffer.from(base64, "base64");
    return buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength);
  }
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

export function parseKeyFragment(hash) {
  if (!hash || !hash.startsWith("#")) return null;
  const fragment = hash.slice(1);
  const [key, iv] = fragment.split("~");
  if (!key) return null;
  return { key, iv: iv || null };
}

export function createKeyFragment(key, iv = null) {
  if (!key) throw new TypeError("key is required");
  return iv ? `#${key}~${iv}` : `#${key}`;
}

export function isCryptoAvailable() {
  return !!globalThis.crypto?.subtle;
}
