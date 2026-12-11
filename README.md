# FilmProcessor Fileshare Crypto

Browser-first AES-256-GCM primitives for zero-knowledge file-transfer links.

This package contains only cryptographic helpers. It does not include
FilmProcessor's upload manager, download manager, presigned URL flow, account
metadata, billing, recovery, server APIs, or product UI.

## Install

```bash
npm install @filmprocessor/fileshare-crypto
```

## Example

```js
import {
  generateTransferKey,
  createBaseIV,
  encryptChunk,
  decryptChunk,
  createKeyFragment,
} from "@filmprocessor/fileshare-crypto";

const { key, keyRaw } = await generateTransferKey();
const baseIV = createBaseIV();
const encrypted = await encryptChunk(keyRaw, baseIV, 0, plaintextBytes);
const decrypted = await decryptChunk(keyRaw, baseIV, 0, encrypted);
const urlFragment = createKeyFragment(key);
```

## API

- `importKey(keyBase64, usages?)`: resolves to a non-extractable AES-GCM
  `CryptoKey` from a base64 raw key; `usages` defaults to `["decrypt"]`.
- `deriveChunkIV(baseIV, chunkIndex)`: returns the 12-byte `Uint8Array` IV for
  a chunk index from 0 to 2^32 - 1.
- `calculateChunkCount(fileSize, chunkSize?)`: returns the number of chunks
  for a byte length; `chunkSize` defaults to `CHUNK_SIZE`.
- `arrayBufferToBase64(buffer)`: returns the base64 string for an
  `ArrayBuffer` or typed array.
- `base64ToArrayBuffer(base64)`: returns the decoded bytes as an `ArrayBuffer`.
- `parseKeyFragment(hash)`: returns `{ key, iv }` from a `#key` or `#key~iv`
  URL fragment, with `iv` null when absent, or null when there is no key.
- `isCryptoAvailable()`: returns true when `crypto.subtle` is present.
- `CHUNK_SIZE`, `GCM_TAG_SIZE`, `AES_GCM_KEY_BITS`, `AES_GCM_IV_BYTES`: the
  default chunk size in bytes (64 MiB), the GCM tag size in bytes (16), the
  key length in bits (256) and the IV length in bytes (12).

## Design

- AES-256-GCM via the Web Crypto API.
- 96-bit base IVs.
- Per-chunk IV derivation by XORing the last 32 bits of the base IV with the
  zero-based chunk index.
- URL fragment helper for sharing keys out-of-band from HTTP requests.

## Important Limits

This is not a complete secure file-transfer application. A safe application
still needs authenticated metadata, upload integrity, expiry behavior, access
control, abuse handling, and recovery logic.

This package has not yet received a third-party cryptography audit.

## Development

Run `npm ci`, then `npm run lint`, `npm run format:check` and `npm test`.
`npm run format` applies the Prettier style. Type definitions sit beside the
sources in `src/*.d.ts`, and `test/types.test.js` checks that they declare
every export.

## License

Apache-2.0. See `LICENSE`.

## Licence history

Version 0.2.0 adopts Apache License 2.0 for this project. Earlier published
versions through 0.1.0 retain their MIT licence. Third-party dependencies
retain their own licences. See `LICENSE` and `NOTICE`.
