import assert from 'node:assert/strict';
import { execFileSync, spawn, ChildProcess } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import {
  createEd25519Signer,
  deriveCollectionId,
  SignerType,
  TonSyncClient,
} from '../src/index.js';

function getFreePort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        reject(new Error('no port'));
        return;
      }
      const p = addr.port;
      srv.close(() => resolvePort(p));
    });
  });
}

function makeEd25519Key(signerType: SignerType.TON | SignerType.Solana) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  // SPKI DER for Ed25519 is 44 bytes: 12-byte header + 32-byte raw pubkey.
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const rawPub = new Uint8Array(spki.subarray(spki.length - 32));
  return createEd25519Signer(signerType, privateKey, rawPub);
}

async function waitForHealth(url: string, timeoutMs = 10000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${url}/_health`);
      if (res.ok) return;
    } catch {
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`ton-syncd did not become healthy at ${url}`);
}

test('Go ton-syncd + TS SDK: multi-chain signers, offline Yjs convergence, and Bag pin', async () => {
  const repoRoot = resolve(import.meta.dirname, '..', '..', '..');
  const tmpDir = mkdtempSync(join(tmpdir(), 'ton-sync-e2e-'));
  const binPath = join(tmpDir, process.platform === 'win32' ? 'ton-syncd.exe' : 'ton-syncd');
  const dataDir = join(tmpDir, 'bags');

  execFileSync('go', ['build', '-o', binPath, './cmd/ton-syncd'], {
    cwd: repoRoot,
    env: { ...process.env, GOARCH: 'amd64' },
    stdio: 'pipe',
  });

  const wsPort = await getFreePort();
  const httpPort = await getFreePort();
  const wsUrl = `ws://127.0.0.1:${wsPort}`;
  const pinUrl = `http://127.0.0.1:${httpPort}`;

  const proc: ChildProcess = spawn(
    binPath,
    [
      '-ws', `127.0.0.1:${wsPort}`,
      '-http', `127.0.0.1:${httpPort}`,
      '-data', dataDir,
      '-domain', 'directory.ton',
      '-collection', 'relays',
      '-open=true',
    ],
    { stdio: 'pipe' },
  );

  try {
    await waitForHealth(pinUrl);

    const collection = deriveCollectionId('directory.ton', 'relays');
    const tonSigner = makeEd25519Key(SignerType.TON);
    const solSigner = makeEd25519Key(SignerType.Solana);

    const clientA = new TonSyncClient({ wsUrl, pinUrl, collection, signer: tonSigner });
    const clientB = new TonSyncClient({ wsUrl, pinUrl, collection, signer: solSigner });

    await clientA.connect();
    await clientB.connect();

    const relaysA = clientA.doc.getMap<string>('relays');
    const relaysB = clientB.doc.getMap<string>('relays');

    const syncedOnline = new Promise<void>((res) => {
      clientB.onChange(() => {
        if (relaysB.get('relay-ton-1')) res();
      });
    });
    relaysA.set('relay-ton-1', JSON.stringify({ adnl: 'aa01', region: 'eu-west', healthy: true }));
    await syncedOnline;
    assert.equal(relaysB.get('relay-ton-1'), relaysA.get('relay-ton-1'));

    await clientA.setOffline(true);
    await clientB.setOffline(true);

    for (let i = 0; i < 10; i++) {
      relaysA.set(`relay-a-${i}`, JSON.stringify({ region: 'us-east', seq: i }));
      relaysB.set(`relay-b-${i}`, JSON.stringify({ region: 'ap-south', seq: i }));
    }

    assert.equal(relaysA.size, 11);
    assert.equal(relaysB.size, 11);

    await clientA.setOffline(false);
    await clientB.setOffline(false);
    await clientA.reconcile();
    await clientB.reconcile();

    assert.equal(relaysA.size, 21);
    assert.equal(relaysB.size, 21);
    assert.equal(clientA.stateHash(), clientB.stateHash());

    const pinned = await clientA.pinSnapshot();
    assert.equal(pinned.bagId.length, 64);
    assert.ok(pinned.sizeBytes > 0);

    await clientA.close();
    await clientB.close();
  } finally {
    proc.kill();
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
