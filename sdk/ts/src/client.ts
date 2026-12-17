import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import WebSocket from 'ws';
import * as Y from 'yjs';
import {
  CodecID,
  decodeEnvelope,
  Kind,
  OpSigner,
  signEnvelope,
  SignedEnvelope,
  toHex,
} from './envelope.js';

export interface X402Challenge {
  x402Version: number;
  accepts: Array<{
    scheme: string;
    network: string;
    asset: string;
    payTo: string;
    maxAmountRequired: string;
    memo: string;
    resource: string;
  }>;
}

export type X402PaymentCallback = (challenge: X402Challenge) => Promise<string>;

export interface ClientOptions {
  wsUrl: string;
  pinUrl?: string;
  collection: Uint8Array;
  signer: OpSigner;
  aclEpoch?: number;
  blockSeqno?: number;
  blockHash?: Uint8Array;
  onError?: (err: Error) => void;
}

export interface PinResult {
  collection: string;
  bagId: string;
  stateRoot: string;
  codec: number;
  sizeBytes: number;
  pinnedAt: number;
  expiresAt: number;
}

const REMOTE_ORIGIN = 'ton-sync-remote';

export class TonSyncClient {
  readonly doc = new Y.Doc();
  private readonly opts: ClientOptions;
  private readonly collectionHex: string;
  private ws: WebSocket | null = null;
  private offline = false;
  private nextId = 1;
  private pendingRpc = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  private seenHashes = new Set<string>();
  private heads = new Map<string, Uint8Array>();
  private referencedParents = new Set<string>();
  private outbox: SignedEnvelope[] = [];
  private signQueue: Promise<void> = Promise.resolve();
  private sessionToken = '';
  private updateListeners: Array<() => void> = [];

  constructor(opts: ClientOptions) {
    this.opts = opts;
    this.collectionHex = toHex(opts.collection);

    this.doc.on('update', (update: Uint8Array, origin: unknown) => {
      if (origin === REMOTE_ORIGIN) {
        return;
      }
      this.signQueue = this.signQueue
        .then(() => this.handleLocalUpdate(update))
        .catch((err) => {
          const e = err instanceof Error ? err : new Error(String(err));
          if (this.opts.onError) {
            this.opts.onError(e);
          }
        });
    });
  }

  onChange(fn: () => void): void {
    this.updateListeners.push(fn);
  }

  private emitChange(): void {
    for (const fn of this.updateListeners) {
      fn();
    }
  }

  async waitIdle(): Promise<void> {
    await this.signQueue;
  }

  getHeads(): Uint8Array[] {
    return Array.from(this.heads.values());
  }

  async connect(): Promise<void> {
    await this.signQueue;
    this.offline = false;
    await new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(this.opts.wsUrl);
      this.ws = ws;
      ws.once('open', () => resolve());
      ws.once('error', (err) => reject(err));
      ws.on('message', (data) => this.handleMessage(String(data)));
    });

    await this.rpc('ton_sync_subscribe', { collection: this.collectionHex });
    await this.reconcile();
    await this.flushOutbox();
  }

  async setOffline(offline: boolean): Promise<void> {
    await this.signQueue;
    if (offline) {
      this.offline = true;
      if (this.ws) {
        this.ws.close();
        this.ws = null;
      }
      return;
    }
    await this.connect();
  }

  async close(): Promise<void> {
    await this.signQueue;
    this.offline = true;
    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
  }

  stateHash(): string {
    const state = Y.encodeStateAsUpdate(this.doc);
    return createHash('sha256').update(state).digest('hex');
  }

  async pinSnapshot(pay?: X402PaymentCallback): Promise<PinResult> {
    if (!this.opts.pinUrl) {
      throw new Error('pinUrl not configured');
    }
    const v2 = Y.encodeStateAsUpdateV2(this.doc);
    const gz = gzipSync(v2);
    const body = JSON.stringify({
      collection: this.collectionHex,
      stateRoot: this.stateHash(),
      codec: CodecID.YjsV2Gzip,
      snapshotBase64: Buffer.from(gz).toString('base64'),
      ttlHours: 24,
    });

    const send = async (xPayment?: string): Promise<Response> => {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (this.sessionToken && !xPayment) {
        headers['Authorization'] = `Bearer ${this.sessionToken}`;
      }
      if (xPayment) {
        headers['X-PAYMENT'] = xPayment;
      }
      const res = await fetch(`${this.opts.pinUrl!.replace(/\/$/, '')}/v1/pin`, {
        method: 'POST',
        headers,
        body,
      });
      const sess = res.headers.get('x-payment-session');
      if (sess) {
        this.sessionToken = sess;
      }
      return res;
    };

    let res = await send();
    if (res.status === 402) {
      if (!pay) {
        throw new Error('402 Payment Required and no payment callback provided');
      }
      const hdr = res.headers.get('payment-required');
      if (!hdr) {
        throw new Error('402 response missing PAYMENT-REQUIRED header');
      }
      const challenge = JSON.parse(Buffer.from(hdr, 'base64').toString('utf8')) as X402Challenge;
      const xPayment = await pay(challenge);
      res = await send(xPayment);
    }

    if (!res.ok) {
      throw new Error(`pin failed: HTTP ${res.status} ${await res.text()}`);
    }
    return (await res.json()) as PinResult;
  }

  private trackDagNode(hash: Uint8Array, parents: Uint8Array[]): void {
    const hashHex = toHex(hash);
    for (const p of parents) {
      const pHex = toHex(p);
      this.referencedParents.add(pHex);
      this.heads.delete(pHex);
    }
    if (!this.referencedParents.has(hashHex)) {
      this.heads.set(hashHex, hash);
    }
  }

  private async handleLocalUpdate(update: Uint8Array): Promise<void> {
    const parentList = Array.from(this.heads.values()).slice(0, 8);
    const signed = await signEnvelope(
      {
        kind: Kind.Op,
        codec: CodecID.YjsV1,
        collection: this.opts.collection,
        parents: parentList,
        aclEpoch: this.opts.aclEpoch ?? 1,
        blockSeqno: this.opts.blockSeqno ?? 1,
        blockHash: this.opts.blockHash ?? new Uint8Array(32),
        timestamp: BigInt(Date.now()),
        payload: update,
      },
      this.opts.signer,
    );

    const hashHex = toHex(signed.hash);
    this.seenHashes.add(hashHex);
    this.trackDagNode(signed.hash, signed.parents);

    if (this.offline || !this.ws || this.ws.readyState !== WebSocket.OPEN) {
      this.outbox.push(signed);
      return;
    }

    await this.publishSigned(signed);
  }

  private async publishSigned(signed: SignedEnvelope): Promise<void> {
    await this.rpc('ton_sync_publish', {
      collection: this.collectionHex,
      opBase64: Buffer.from(signed.raw).toString('base64'),
    });
  }

  async flushOutbox(): Promise<void> {
    await this.signQueue;
    while (this.outbox.length > 0 && !this.offline && this.ws?.readyState === WebSocket.OPEN) {
      const next = this.outbox[0];
      await this.publishSigned(next);
      this.outbox.shift();
    }
  }

  async reconcile(): Promise<number> {
    const res = (await this.rpc('ton_sync_reconcile', {
      collection: this.collectionHex,
      haveHashes: Array.from(this.seenHashes),
    })) as { missingOps: string[] };

    let applied = 0;
    for (const b64 of res.missingOps) {
      if (this.applyEncodedOp(b64)) {
        applied++;
      }
    }
    return applied;
  }

  private applyEncodedOp(b64: string): boolean {
    let env: SignedEnvelope;
    try {
      const raw = new Uint8Array(Buffer.from(b64, 'base64'));
      env = decodeEnvelope(raw);
    } catch {
      return false;
    }
    if (toHex(env.collection) !== this.collectionHex) {
      return false;
    }
    const hashHex = toHex(env.hash);
    if (this.seenHashes.has(hashHex)) {
      return false;
    }
    this.seenHashes.add(hashHex);
    this.trackDagNode(env.hash, env.parents);

    if (env.codec === CodecID.YjsV1) {
      Y.applyUpdate(this.doc, env.payload, REMOTE_ORIGIN);
    }
    this.emitChange();
    return true;
  }

  private handleMessage(text: string): void {
    const msg = JSON.parse(text) as {
      id?: number;
      method?: string;
      result?: unknown;
      error?: { code: number; message: string };
      params?: { opBase64?: string };
    };

    if (typeof msg.id === 'number') {
      const pending = this.pendingRpc.get(msg.id);
      if (pending) {
        this.pendingRpc.delete(msg.id);
        if (msg.error) {
          pending.reject(new Error(`RPC ${msg.error.code}: ${msg.error.message}`));
        } else {
          pending.resolve(msg.result);
        }
      }
      return;
    }

    if (msg.method === 'ton_sync_op' && msg.params?.opBase64) {
      this.applyEncodedOp(msg.params.opBase64);
    }
  }

  private rpc(method: string, params: Record<string, unknown>): Promise<unknown> {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error('WebSocket not connected'));
    }
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pendingRpc.set(id, { resolve, reject });
      this.ws!.send(JSON.stringify({ jsonrpc: '2.0', id, method, params }));
    });
  }
}
