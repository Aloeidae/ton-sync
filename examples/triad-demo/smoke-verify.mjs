import { generateKeyPairSync } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const sdkUrl = pathToFileURL(resolve(import.meta.dirname, '..', '..', 'sdk', 'ts', 'dist', 'index.js')).href;
const sdk = await import(sdkUrl);

function makeSigner(kind) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  return sdk.createEd25519Signer(kind, privateKey, new Uint8Array(spki.subarray(spki.length - 32)));
}

async function main() {
  const pageRes = await fetch('http://127.0.0.1:8080/');
  const bagId = pageRes.headers.get('x-ton-bag-id');
  const html = await pageRes.text();
  if (pageRes.status !== 200 || !bagId || !html.includes('TON Triad Demo')) {
    throw new Error(`ton-pages preview check failed: status=${pageRes.status} bagId=${bagId}`);
  }

  const collection = sdk.deriveCollectionId('directory.ton', 'relays');
  const alice = new sdk.TonSyncClient({
    wsUrl: 'ws://127.0.0.1:8765',
    pinUrl: 'http://127.0.0.1:8402',
    collection,
    signer: makeSigner(sdk.SignerType.TON),
  });
  const bobOverMesh = new sdk.TonSyncClient({
    wsUrl: 'ws://127.0.0.1:8766',
    pinUrl: 'http://127.0.0.1:8402',
    collection,
    signer: makeSigner(sdk.SignerType.Solana),
  });

  await alice.connect();
  await bobOverMesh.connect();

  const mapA = alice.doc.getMap('relays');
  const mapB = bobOverMesh.doc.getMap('relays');

  const receivedOverMesh = new Promise((res) => {
    bobOverMesh.onChange(() => {
      if (mapB.get('fra-01')) res();
    });
  });
  mapA.set('fra-01', JSON.stringify({ id: 'fra-01', endpoint: '195.201.10.42:4433', region: 'eu-central', operator: 'alice.ton', healthy: true }));
  await receivedOverMesh;

  const receivedFromMesh = new Promise((res) => {
    alice.onChange(() => {
      if (mapA.get('sin-02')) res();
    });
  });
  mapB.set('sin-02', JSON.stringify({ id: 'sin-02', endpoint: '103.42.91.11:4433', region: 'ap-southeast', operator: 'bob.ton', healthy: true }));
  await receivedFromMesh;

  if (alice.stateHash() !== bobOverMesh.stateHash() || mapA.size !== 2) {
    throw new Error(`Diverged across ton-mesh tunnel: hashA=${alice.stateHash()} hashB=${bobOverMesh.stateHash()}`);
  }

  const pinned = await bobOverMesh.pinSnapshot();
  console.log(`TRIAD SMOKE PASS:`);
  console.log(`  ton-pages BagID   : ${bagId}`);
  console.log(`  ton-mesh + Yjs    : 2 entries converged across PQC tunnel (SHA-256 ${alice.stateHash().slice(0, 16)}...)`);
  console.log(`  ton-sync snapshot : BagID ${pinned.bagId} (${pinned.sizeBytes} bytes)`);

  await alice.close();
  await bobOverMesh.close();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
