export interface TransferKey {
  key: string;
  keyRaw: CryptoKey;
}
export interface KeyFragment {
  key: string;
  iv: string | null;
}
export type BinaryData = ArrayBuffer | ArrayBufferView;
export function generateTransferKey(): Promise<TransferKey>;
export function importKey(keyBase64: string, usages?: KeyUsage[]): Promise<CryptoKey>;
export function createBaseIV(): Uint8Array;
export function deriveChunkIV(baseIV: Uint8Array, chunkIndex: number): Uint8Array;
export function encryptChunk(
  key: CryptoKey,
  baseIV: Uint8Array,
  chunkIndex: number,
  chunkData: BinaryData,
): Promise<ArrayBuffer>;
export function decryptChunk(
  key: CryptoKey,
  baseIV: Uint8Array,
  chunkIndex: number,
  encryptedData: BinaryData,
): Promise<ArrayBuffer>;
export function calculateChunkCount(fileSize: number, chunkSize?: number): number;
export function arrayBufferToBase64(buffer: BinaryData): string;
export function base64ToArrayBuffer(base64: string): ArrayBuffer;
export function parseKeyFragment(hash: string | null | undefined): KeyFragment | null;
export function createKeyFragment(key: string, iv?: string | null): string;
export function isCryptoAvailable(): boolean;
export const CHUNK_SIZE: number;
export const GCM_TAG_SIZE: number;
export const AES_GCM_KEY_BITS: number;
export const AES_GCM_IV_BYTES: number;
