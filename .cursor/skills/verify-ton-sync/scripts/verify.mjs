import { execFileSync, spawn } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const repoRoot = resolve(import.meta.dirname, '..', '..', '..', '..');
const evidenceDir = join(repoRoot, '.verify-evidence');
const evidencePath = join(evidenceDir, 'latest.json');

function getFreePort() {
  return new Promise((res, rej) => {
    const srv = createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') return rej(new Error('no port'));
      const p = addr.port;
      srv.close(() => res(p));
    });
  });
}

async function waitForHealth(pinUrl, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`${pinUrl}/_health`);
      if (r.ok) {
        return { status: r.status, body: await r.json() };
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Doctor failed: ${pinUrl}/_health did not return 200`);
}

function makeSigner(sdk, signerType) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const rawPub = new Uint8Array(spki.subarray(spki.length - 32));
  return sdk.createEd25519Signer(signerType, privateKey, rawPub);
}

async function main() {
  const sdkEntry = pathToFileURL(join(repoRoot, 'sdk', 'ts', 'dist', 'index.js')).href;
  const sdk = await import(sdkEntry);

  const scratchDir = mkdtempSync(join(tmpdir(), 'ton-sync-verify-'));
  const binPath = join(scratchDir, process.platform === 'win32' ? 'ton-syncd.exe' : 'ton-syncd');
  const dataDir = join(scratchDir, 'bags');

  execFileSync('go', ['build', '-o', binPath, './cmd/ton-syncd'], {
    cwd: repoRoot,
    env: { ...process.env, GOARCH: 'amd64' },
    stdio: 'pipe',
  });

  const wsPort = await getFreePort();
  const httpPort = await getFreePort();
  const wsUrl = `ws://127.0.0.1:${wsPort}`;
  const pinUrl = `http://127.0.0.1:${httpPort}`;

  const proc = spawn(
    binPath,
    [
      '-adnl', '127.0.0.1:0',
      '-ws', `127.0.0.1:${wsPort}`,
      '-http', `127.0.0.1:${httpPort}`,
      '-data', dataDir,
      '-domain', 'directory.ton',
      '-collection', 'relays',
      '-open=true',
    ],
    { stdio: 'pipe' },
  );

  let clientA;
  let clientB;
  try {
    const doctor = await waitForHealth(pinUrl);
    if (!doctor.body?.ok) {
      throw new Error(`Doctor unhealthy: ${JSON.stringify(doctor.body)}`);
    }

    const collection = sdk.deriveCollectionId('directory.ton', 'relays');
    const colHex = sdk.toHex(collection);

    clientA = new sdk.TonSyncClient({
      wsUrl,
      pinUrl,
      collection,
      signer: makeSigner(sdk, sdk.SignerType.TON),
    });
    clientB = new sdk.TonSyncClient({
      wsUrl,
      pinUrl,
      collection,
      signer: makeSigner(sdk, sdk.SignerType.Solana),
    });

    await clientA.connect();
    await clientB.connect();

    const mapA = clientA.doc.getMap('relays');
    const mapB = clientB.doc.getMap('relays');

    const gotOnline = new Promise((res) => {
      clientB.onChange(() => {
        if (mapB.get('verify-relay-1')) res();
      });
    });
    mapA.set('verify-relay-1', JSON.stringify({ region: 'eu-central', healthy: true }));
    await gotOnline;

    await clientA.setOffline(true);
    await clientB.setOffline(true);
    mapA.set('offline-a', JSON.stringify({ region: 'us-east' }));
    mapB.set('offline-b', JSON.stringify({ region: 'ap-south' }));

    await clientA.setOffline(false);
    await clientB.setOffline(false);
    await clientA.reconcile();
    await clientB.reconcile();

    const hashA = clientA.stateHash();
    const hashB = clientB.stateHash();
    if (hashA !== hashB || mapA.size !== 3 || mapB.size !== 3) {
      throw new Error(`Convergence failed: sizeA=${mapA.size} sizeB=${mapB.size} hashA=${hashA} hashB=${hashB}`);
    }

    const pinned = await clientA.pinSnapshot();
    const bagFileExists = existsSync(join(dataDir, `${pinned.bagId}.bag`));
    const readbackRes = await fetch(`${pinUrl}/v1/snapshots/${colHex}`);
    const readback = await readbackRes.json();
    if (readbackRes.status !== 200 || readback.bagId !== pinned.bagId || !bagFileExists) {
      throw new Error(`Pin readback failed: status=${readbackRes.status} bagFileExists=${bagFileExists}`);
    }

    mkdirSync(evidenceDir, { recursive: true });
    const evidence = {
      verifiedAt: new Date().toISOString(),
      pid: proc.pid,
      ports: { wsPort, httpPort },
      doctor,
      convergence: {
        entries: mapA.size,
        hashA,
        hashB,
        byteIdentical: hashA === hashB,
      },
      pin: {
        bagId: pinned.bagId,
        sizeBytes: pinned.sizeBytes,
        bagFileExists,
        readbackStatus: readbackRes.status,
      },
    };
    writeFileSync(evidencePath, JSON.stringify(evidence, null, 2));
    console.log(`VERIFIED: ${evidencePath}`);
    console.log(JSON.stringify(evidence, null, 2));
  } finally {
    if (clientA) await clientA.close().catch(() => {});
    if (clientB) await clientB.close().catch(() => {});
    proc.kill();
    await new Promise((r) => setTimeout(r, 150));
    try {
      rmSync(scratchDir, { recursive: true, force: true });
    } catch {}
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
