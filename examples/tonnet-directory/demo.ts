import { generateKeyPairSync } from 'node:crypto';
import {
  createEd25519Signer,
  deriveCollectionId,
  SignerType,
  TonSyncClient,
} from '../../sdk/ts/src/index.js';
import { decodeRelay, encodeRelay, RelayEntry } from './schema.js';

function randomSigner(kind: SignerType.TON | SignerType.Solana) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  return createEd25519Signer(kind, privateKey, new Uint8Array(spki.subarray(spki.length - 32)));
}

async function main() {
  const wsUrl = process.env.TON_SYNC_WS ?? 'ws://127.0.0.1:8765';
  const pinUrl = process.env.TON_SYNC_PIN ?? 'http://127.0.0.1:8402';
  const collection = deriveCollectionId('directory.ton', 'relays');

  const operatorA = new TonSyncClient({
    wsUrl,
    pinUrl,
    collection,
    signer: randomSigner(SignerType.TON),
  });
  const operatorB = new TonSyncClient({
    wsUrl,
    pinUrl,
    collection,
    signer: randomSigner(SignerType.Solana),
  });

  await operatorA.connect();
  await operatorB.connect();

  const mapA = operatorA.doc.getMap<string>('relays');
  const mapB = operatorB.doc.getMap<string>('relays');

  const relay1: RelayEntry = {
    id: 'fra-01',
    adnlPubkey: '9f3a...01',
    endpoint: '195.201.10.42:4433',
    region: 'eu-central',
    operator: 'aloeidae.ton',
    healthy: true,
    updatedAt: Date.now(),
  };
  const relay2: RelayEntry = {
    id: 'sin-02',
    adnlPubkey: '4c8e...02',
    endpoint: '103.42.91.11:4433',
    region: 'ap-southeast',
    operator: 'resistor.ton',
    healthy: true,
    updatedAt: Date.now(),
  };

  mapA.set(relay1.id, encodeRelay(relay1));
  mapB.set(relay2.id, encodeRelay(relay2));

  await new Promise((r) => setTimeout(r, 150));
  await operatorA.reconcile();
  await operatorB.reconcile();

  console.log(`Converged state hash: ${operatorA.stateHash()}`);
  console.log(`Entries on Operator A (${mapA.size}):`);
  mapA.forEach((v) => {
    const r = decodeRelay(v);
    console.log(`  - ${r.id} (${r.region}) -> ${r.endpoint} [${r.operator}]`);
  });

  const pinned = await operatorA.pinSnapshot();
  console.log(`Pinned TON Storage BagID: ${pinned.bagId} (${pinned.sizeBytes} bytes gzipped Yjs V2)`);

  await operatorA.close();
  await operatorB.close();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
