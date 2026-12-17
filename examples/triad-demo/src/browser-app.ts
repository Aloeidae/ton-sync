import * as Y from 'yjs';

const VERSION_V1 = 1;
const KIND_OP = 1;
const SIGNER_TON = 1;
const CODEC_YJS_V1 = 1;
const CODEC_YJS_V2_GZIP = 2;
const REMOTE_ORIGIN = 'ton-sync-remote';

interface RelayEntry {
  id: string;
  endpoint: string;
  region: string;
  operator: string;
  healthy: boolean;
  updatedAt: number;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function toBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data as BufferSource));
}

async function deriveCollectionId(domain: string, name: string): Promise<Uint8Array> {
  return sha256(new TextEncoder().encode(`ton-sync:v1:${domain}:${name}`));
}

function marshalUnsigned(
  collection: Uint8Array,
  parents: Uint8Array[],
  author: Uint8Array,
  timestamp: bigint,
  payload: Uint8Array,
): Uint8Array {
  const size = 4 + 32 + 1 + parents.length * 32 + 32 + 4 + 4 + 32 + 8 + 4 + payload.length;
  const buf = new Uint8Array(size);
  const view = new DataView(buf.buffer);
  let pos = 0;

  buf[pos++] = VERSION_V1;
  buf[pos++] = KIND_OP;
  buf[pos++] = SIGNER_TON;
  buf[pos++] = CODEC_YJS_V1;

  buf.set(collection, pos);
  pos += 32;

  buf[pos++] = parents.length;
  for (const p of parents) {
    buf.set(p, pos);
    pos += 32;
  }

  buf.set(author, pos);
  pos += 32;

  view.setUint32(pos, 1, false);
  pos += 4;
  view.setUint32(pos, 1, false);
  pos += 4;

  pos += 32; // blockHash = 32x0x00

  view.setBigInt64(pos, timestamp, false);
  pos += 8;

  view.setUint32(pos, payload.length >>> 0, false);
  pos += 4;

  buf.set(payload, pos);
  return buf;
}

async function decodeAndVerify(raw: Uint8Array): Promise<{
  hash: Uint8Array;
  collection: Uint8Array;
  parents: Uint8Array[];
  payload: Uint8Array;
}> {
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  let pos = 4;
  const collection = raw.slice(pos, pos + 32);
  pos += 32;
  const parentCount = raw[pos++];
  const parents: Uint8Array[] = [];
  for (let i = 0; i < parentCount; i++) {
    parents.push(raw.slice(pos, pos + 32));
    pos += 32;
  }
  const author = raw.slice(pos, pos + 32);
  pos += 32 + 4 + 4 + 32 + 8;
  const payloadLen = view.getUint32(pos, false);
  pos += 4;
  const payload = raw.slice(pos, pos + payloadLen);
  pos += payloadLen;
  const unsignedEnd = pos;
  const sigLen = raw[pos++];
  const sig = raw.slice(pos, pos + sigLen);

  const hash = await sha256(raw.subarray(0, unsignedEnd));
  const pubKey = await crypto.subtle.importKey('raw', author, { name: 'Ed25519' }, false, ['verify']);
  const ok = await crypto.subtle.verify({ name: 'Ed25519' }, pubKey, sig, hash as BufferSource);
  if (!ok) {
    throw new Error('invalid Ed25519 signature');
  }
  return { hash, collection, parents, payload };
}

async function main() {
  const params = new URLSearchParams(window.location.search);
  const wsUrl = params.get('ws') || 'ws://127.0.0.1:8765';
  const pinUrl = params.get('pin') || 'http://127.0.0.1:8402';
  const userName = params.get('user') || 'Peer';
  const viaMesh = params.get('mesh') === '1';

  const elUser = document.getElementById('user-label')!;
  const elRoute = document.getElementById('route-pill')!;
  const elBag = document.getElementById('bag-pill')!;
  const elAuthor = document.getElementById('author-pill')!;
  const elHash = document.getElementById('state-hash')!;
  const elStatus = document.getElementById('conn-status')!;
  const elList = document.getElementById('relay-list')!;
  const elLog = document.getElementById('event-log')!;
  const btnOffline = document.getElementById('btn-offline') as HTMLButtonElement;
  const btnPin = document.getElementById('btn-pin') as HTMLButtonElement;
  const formAdd = document.getElementById('form-add') as HTMLFormElement;

  const log = (msg: string) => {
    const line = document.createElement('div');
    line.textContent = `[${new Date().toLocaleTimeString()}] ${msg}`;
    elLog.prepend(line);
  };

  elUser.textContent = userName;
  elRoute.textContent = viaMesh ? 'ton-mesh PQC Tunnel (X25519 + ML-KEM-768)' : 'Direct Local ton-syncd';
  elRoute.className = viaMesh ? 'pill pill-mesh' : 'pill pill-direct';

  // Read X-Ton-Bag-Id header set by ton-pages preview.
  try {
    const head = await fetch(window.location.pathname, { method: 'HEAD' });
    const bagId = head.headers.get('X-Ton-Bag-Id');
    elBag.textContent = bagId ? `BagID: ${bagId.slice(0, 14)}...` : 'BagID: local dev';
  } catch {
    elBag.textContent = 'BagID: unavailable';
  }

  // Generate browser-native Web Crypto Ed25519 keypair.
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const authorBytes = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  elAuthor.textContent = `Ed25519: ${toHex(authorBytes).slice(0, 12)}...`;

  const collection = await deriveCollectionId('directory.ton', 'relays');
  const colHex = toHex(collection);

  const doc = new Y.Doc();
  const relays = doc.getMap<string>('relays');
  const seen = new Set<string>();
  const heads = new Map<string, Uint8Array>();
  const outbox: Uint8Array[] = [];

  let ws: WebSocket | null = null;
  let offline = false;
  let nextId = 1;
  const pendingRpc = new Map<number, { resolve: (v: any) => void; reject: (e: Error) => void }>();

  const rpc = (method: string, rpcParams: Record<string, unknown>) =>
    new Promise<any>((resolve, reject) => {
      if (!ws || ws.readyState !== WebSocket.OPEN) return reject(new Error('WS closed'));
      const id = nextId++;
      pendingRpc.set(id, { resolve, reject });
      ws.send(JSON.stringify({ jsonrpc: '2.0', id, method, params: rpcParams }));
    });

  const render = async () => {
    const stateHash = toHex(await sha256(Y.encodeStateAsUpdate(doc)));
    elHash.textContent = stateHash.slice(0, 16);

    const rows: RelayEntry[] = [];
    relays.forEach((raw) => {
      try {
        rows.push(JSON.parse(raw) as RelayEntry);
      } catch {}
    });
    rows.sort((a, b) => a.id.localeCompare(b.id));

    elList.innerHTML = '';
    if (rows.length === 0) {
      elList.innerHTML = '<div class="empty">No relays yet. Add one above to sync live across peers.</div>';
      return;
    }

    for (const r of rows) {
      const card = document.createElement('div');
      card.className = 'relay-card';
      card.innerHTML = `
        <div>
          <strong>${r.id}</strong> <span class="badge ${r.healthy ? 'ok' : 'down'}">${r.healthy ? 'healthy' : 'offline'}</span>
          <div class="meta">${r.endpoint} &middot; ${r.region} &middot; op: ${r.operator}</div>
        </div>
        <div class="actions">
          <button data-toggle="${r.id}">Toggle</button>
          <button class="danger" data-del="${r.id}">Delete</button>
        </div>
      `;
      elList.appendChild(card);
    }

    elList.querySelectorAll<HTMLButtonElement>('[data-toggle]').forEach((btn) => {
      btn.onclick = () => {
        const id = btn.dataset.toggle!;
        const raw = relays.get(id);
        if (!raw) return;
        const entry = JSON.parse(raw) as RelayEntry;
        entry.healthy = !entry.healthy;
        entry.updatedAt = Date.now();
        relays.set(id, JSON.stringify(entry));
      };
    });
    elList.querySelectorAll<HTMLButtonElement>('[data-del]').forEach((btn) => {
      btn.onclick = () => relays.delete(btn.dataset.del!);
    });
  };

  const applyRemote = async (b64: string) => {
    try {
      const env = await decodeAndVerify(fromBase64(b64));
      if (toHex(env.collection) !== colHex) return;
      const hHex = toHex(env.hash);
      if (seen.has(hHex)) return;
      seen.add(hHex);
      for (const p of env.parents) heads.delete(toHex(p));
      heads.set(hHex, env.hash);
      Y.applyUpdate(doc, env.payload, REMOTE_ORIGIN);
      await render();
      log(`Verified & applied remote Ed25519 op ${hHex.slice(0, 10)}`);
    } catch (err) {
      log(`Rejected invalid op: ${err}`);
    }
  };

  const flushOutbox = async () => {
    while (outbox.length > 0 && !offline && ws?.readyState === WebSocket.OPEN) {
      const raw = outbox[0];
      await rpc('ton_sync_publish', { collection: colHex, opBase64: toBase64(raw) });
      outbox.shift();
    }
  };

  const connect = async () => {
    elStatus.textContent = 'Connecting...';
    elStatus.className = 'pill pill-warn';
    ws = new WebSocket(wsUrl);
    await new Promise<void>((res, rej) => {
      ws!.onopen = () => res();
      ws!.onerror = () => rej(new Error(`Failed to connect to ${wsUrl}`));
      ws!.onmessage = (ev) => {
        const msg = JSON.parse(String(ev.data));
        if (typeof msg.id === 'number') {
          const p = pendingRpc.get(msg.id);
          if (p) {
            pendingRpc.delete(msg.id);
            msg.error ? p.reject(new Error(msg.error.message)) : p.resolve(msg.result);
          }
        } else if (msg.method === 'ton_sync_op' && msg.params?.opBase64) {
          void applyRemote(msg.params.opBase64);
        }
      };
    });

    await rpc('ton_sync_subscribe', { collection: colHex });
    const rec = await rpc('ton_sync_reconcile', {
      collection: colHex,
      haveHashes: Array.from(seen),
    });
    for (const b64 of rec.missingOps || []) {
      await applyRemote(b64);
    }
    await flushOutbox();

    elStatus.textContent = viaMesh ? 'Online via ton-mesh' : 'Online (Direct)';
    elStatus.className = 'pill pill-ok';
    log(`Connected to ${wsUrl} (${(rec.missingOps || []).length} ops reconciled)`);
    await render();
  };

  doc.on('update', (update: Uint8Array, origin: unknown) => {
    if (origin === REMOTE_ORIGIN) return;
    void (async () => {
      const unsigned = marshalUnsigned(
        collection,
        Array.from(heads.values()).slice(0, 8),
        authorBytes,
        BigInt(Date.now()),
        update,
      );
      const hash = await sha256(unsigned);
      const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, hash as BufferSource));
      const raw = new Uint8Array(unsigned.length + 1 + sig.length);
      raw.set(unsigned, 0);
      raw[unsigned.length] = sig.length;
      raw.set(sig, unsigned.length + 1);

      const hHex = toHex(hash);
      seen.add(hHex);
      heads.clear();
      heads.set(hHex, hash);
      await render();

      if (offline || !ws || ws.readyState !== WebSocket.OPEN) {
        outbox.push(raw);
        log(`Buffered offline op ${hHex.slice(0, 10)} (outbox=${outbox.length})`);
        return;
      }
      await rpc('ton_sync_publish', { collection: colHex, opBase64: toBase64(raw) });
      log(`Published signed op ${hHex.slice(0, 10)}`);
    })();
  });

  formAdd.onsubmit = (e) => {
    e.preventDefault();
    const id = (document.getElementById('inp-id') as HTMLInputElement).value.trim();
    const endpoint = (document.getElementById('inp-endpoint') as HTMLInputElement).value.trim();
    const region = (document.getElementById('inp-region') as HTMLInputElement).value.trim();
    if (!id || !endpoint) return;
    relays.set(
      id,
      JSON.stringify({
        id,
        endpoint,
        region: region || 'eu-central',
        operator: `${userName.toLowerCase()}.ton`,
        healthy: true,
        updatedAt: Date.now(),
      } satisfies RelayEntry),
    );
    (document.getElementById('inp-id') as HTMLInputElement).value = '';
  };

  btnOffline.onclick = async () => {
    offline = !offline;
    if (offline) {
      ws?.close();
      ws = null;
      btnOffline.textContent = 'Go Online & Reconcile';
      elStatus.textContent = 'Offline (Local CRDT)';
      elStatus.className = 'pill pill-warn';
      log('Disconnected. Edits will queue locally and converge on reconnect.');
    } else {
      btnOffline.textContent = 'Simulate Offline';
      await connect();
    }
  };

  btnPin.onclick = async () => {
    const v2 = Y.encodeStateAsUpdateV2(doc);
    const stateRoot = toHex(await sha256(Y.encodeStateAsUpdate(doc)));
    const res = await fetch(`${pinUrl}/v1/pin`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        collection: colHex,
        stateRoot,
        codec: CODEC_YJS_V2_GZIP,
        snapshotBase64: toBase64(v2),
        ttlHours: 24,
      }),
    });
    const rec = await res.json();
    log(`Pinned TON Storage Bag ${rec.bagId.slice(0, 16)}... (${rec.sizeBytes} B)`);
  };

  await connect();
}

void main();
