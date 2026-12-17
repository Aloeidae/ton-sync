import { createHash, createPublicKey, sign as cryptoSign, verify as cryptoVerify, KeyObject } from 'node:crypto';

export const VERSION_V1 = 1;
export const MAX_PARENTS = 8;
export const MAX_PAYLOAD_SIZE = 64 * 1024;

// RFC 8410 SPKI DER prefix for 32-byte raw Ed25519 public keys.
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export enum Kind {
  Op = 1,
  CheckpointRef = 2,
}

export enum SignerType {
  TON = 1,
  Solana = 2,
  Ethereum = 3,
}

export enum CodecID {
  YjsV1 = 1,
  YjsV2Gzip = 2,
  RawJSON = 3,
}

export interface UnsignedEnvelope {
  version?: number;
  kind: Kind;
  signer: SignerType;
  codec: CodecID;
  collection: Uint8Array; // 32 bytes
  parents: Uint8Array[];  // each 32 bytes
  author: Uint8Array;     // 32 bytes (Ed25519 pubkey or 12x00 || evm20)
  aclEpoch: number;
  blockSeqno: number;
  blockHash: Uint8Array;  // 32 bytes
  timestamp: bigint;
  payload: Uint8Array;
}

export interface SignedEnvelope extends UnsignedEnvelope {
  version: number;
  signature: Uint8Array;
  hash: Uint8Array;
  raw: Uint8Array;
}

export interface OpSigner {
  readonly signerType: SignerType;
  readonly author: Uint8Array; // 32 bytes
  sign(opHash32: Uint8Array): Promise<Uint8Array> | Uint8Array;
}

export function deriveCollectionId(domain: string, name: string): Uint8Array {
  return new Uint8Array(
    createHash('sha256').update(`ton-sync:v1:${domain}:${name}`).digest(),
  );
}

export function authorFromEthAddress(hexAddr: string): Uint8Array {
  const clean = hexAddr.toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{40}$/.test(clean)) {
    throw new Error('Ethereum address must be 20 hex bytes');
  }
  const out = new Uint8Array(32);
  out.set(Buffer.from(clean, 'hex'), 12);
  return out;
}

export function createEd25519Signer(
  signerType: SignerType.TON | SignerType.Solana,
  privateKey: KeyObject,
  rawPublicKey32: Uint8Array,
): OpSigner {
  if (rawPublicKey32.length !== 32) {
    throw new Error('Ed25519 raw public key must be 32 bytes');
  }
  return {
    signerType,
    author: new Uint8Array(rawPublicKey32),
    sign(opHash32: Uint8Array): Uint8Array {
      return new Uint8Array(cryptoSign(null, opHash32, privateKey));
    },
  };
}

export function marshalUnsigned(env: UnsignedEnvelope): Uint8Array {
  const version = env.version ?? VERSION_V1;
  if (version !== VERSION_V1) throw new Error('unsupported envelope version');
  if (env.collection.length !== 32) throw new Error('collection must be 32 bytes');
  if (env.author.length !== 32) throw new Error('author must be 32 bytes');
  if (env.blockHash.length !== 32) throw new Error('blockHash must be 32 bytes');
  if (env.parents.length > MAX_PARENTS) throw new Error('too many parents');
  if (env.payload.length > MAX_PAYLOAD_SIZE) throw new Error('payload exceeds max size');

  const size = 4 + 32 + 1 + env.parents.length * 32 + 32 + 4 + 4 + 32 + 8 + 4 + env.payload.length;
  const buf = new Uint8Array(size);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);

  let pos = 0;
  buf[pos++] = version;
  buf[pos++] = env.kind;
  buf[pos++] = env.signer;
  buf[pos++] = env.codec;

  buf.set(env.collection, pos);
  pos += 32;

  buf[pos++] = env.parents.length;
  for (const p of env.parents) {
    if (p.length !== 32) throw new Error('parent hash must be 32 bytes');
    buf.set(p, pos);
    pos += 32;
  }

  buf.set(env.author, pos);
  pos += 32;

  view.setUint32(pos, env.aclEpoch >>> 0, false);
  pos += 4;
  view.setUint32(pos, env.blockSeqno >>> 0, false);
  pos += 4;

  buf.set(env.blockHash, pos);
  pos += 32;

  view.setBigInt64(pos, env.timestamp, false);
  pos += 8;

  view.setUint32(pos, env.payload.length >>> 0, false);
  pos += 4;

  buf.set(env.payload, pos);
  return buf;
}

export async function signEnvelope(
  env: Omit<UnsignedEnvelope, 'signer' | 'author'>,
  signer: OpSigner,
): Promise<SignedEnvelope> {
  const full: UnsignedEnvelope = {
    ...env,
    version: VERSION_V1,
    signer: signer.signerType,
    author: signer.author,
  };
  const unsigned = marshalUnsigned(full);
  const hash = new Uint8Array(createHash('sha256').update(unsigned).digest());
  const signature = await signer.sign(hash);

  const raw = new Uint8Array(unsigned.length + 1 + signature.length);
  raw.set(unsigned, 0);
  raw[unsigned.length] = signature.length;
  raw.set(signature, unsigned.length + 1);

  return {
    ...full,
    version: VERSION_V1,
    signature,
    hash,
    raw,
  };
}

export function verifyEnvelope(env: SignedEnvelope): boolean {
  if (env.signer === SignerType.TON || env.signer === SignerType.Solana) {
    if (env.signature.length !== 64 || env.author.length !== 32) {
      return false;
    }
    try {
      const der = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(env.author)]);
      const pubKey = createPublicKey({ key: der, format: 'der', type: 'spki' });
      return cryptoVerify(null, env.hash, pubKey, env.signature);
    } catch {
      return false;
    }
  }
  if (env.signer === SignerType.Ethereum) {
    if (env.signature.length !== 65 || env.author.length !== 32) {
      return false;
    }
    for (let i = 0; i < 12; i++) {
      if (env.author[i] !== 0) return false;
    }
    const v = env.signature[64];
    return v === 0 || v === 1 || v === 27 || v === 28;
  }
  return false;
}

export function decodeEnvelope(raw: Uint8Array): SignedEnvelope {
  const minHeader = 4 + 32 + 1 + 32 + 4 + 4 + 32 + 8 + 4 + 1;
  if (raw.length < minHeader) {
    throw new Error('malformed envelope');
  }
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  let pos = 0;

  const version = raw[pos++];
  if (version !== VERSION_V1) {
    throw new Error('unsupported envelope version');
  }
  const kind = raw[pos++] as Kind;
  if (kind !== Kind.Op && kind !== Kind.CheckpointRef) {
    throw new Error('invalid envelope kind');
  }
  const signer = raw[pos++] as SignerType;
  if (signer !== SignerType.TON && signer !== SignerType.Solana && signer !== SignerType.Ethereum) {
    throw new Error('invalid signer type');
  }
  const codec = raw[pos++] as CodecID;
  if (codec !== CodecID.YjsV1 && codec !== CodecID.YjsV2Gzip && codec !== CodecID.RawJSON) {
    throw new Error('invalid codec id');
  }

  const collection = raw.slice(pos, pos + 32);
  pos += 32;

  const parentCount = raw[pos++];
  if (parentCount > MAX_PARENTS) {
    throw new Error('too many parents');
  }
  const remainingAfterParents = raw.length - (pos + parentCount * 32);
  if (remainingAfterParents < 32 + 4 + 4 + 32 + 8 + 4 + 1) {
    throw new Error('malformed envelope');
  }

  const parents: Uint8Array[] = [];
  for (let i = 0; i < parentCount; i++) {
    parents.push(raw.slice(pos, pos + 32));
    pos += 32;
  }

  const author = raw.slice(pos, pos + 32);
  pos += 32;

  const aclEpoch = view.getUint32(pos, false);
  pos += 4;
  const blockSeqno = view.getUint32(pos, false);
  pos += 4;

  const blockHash = raw.slice(pos, pos + 32);
  pos += 32;

  const timestamp = view.getBigInt64(pos, false);
  pos += 8;

  const payloadLen = view.getUint32(pos, false);
  pos += 4;
  if (payloadLen > MAX_PAYLOAD_SIZE) {
    throw new Error('payload exceeds max size');
  }
  if (raw.length - pos < payloadLen + 1) {
    throw new Error('truncated payload');
  }

  const payload = raw.slice(pos, pos + payloadLen);
  pos += payloadLen;

  const unsignedEnd = pos;
  const sigLen = raw[pos++];
  if (raw.length - pos !== sigLen) {
    throw new Error('truncated or trailing signature bytes');
  }
  const signature = raw.slice(pos, pos + sigLen);
  const hash = new Uint8Array(createHash('sha256').update(raw.subarray(0, unsignedEnd)).digest());

  const env: SignedEnvelope = {
    version,
    kind,
    signer,
    codec,
    collection,
    parents,
    author,
    aclEpoch,
    blockSeqno,
    blockHash,
    timestamp,
    payload,
    signature,
    hash,
    raw: raw.slice(),
  };

  if (!verifyEnvelope(env)) {
    throw new Error('invalid signature');
  }
  return env;
}

export function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}
