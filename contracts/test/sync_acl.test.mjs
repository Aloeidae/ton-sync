import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import test from 'node:test';
import { beginCell, Cell, contractAddress, toNano } from '@ton/core';
import { Blockchain } from '@ton/sandbox';
import { runTolkCompiler } from '@ton/tolk-js';

const OP_GRANT_WRITER = 0x20000001;
const OP_REVOKE_WRITER = 0x20000002;
const OP_COMMIT_CHECKPOINT = 0x20000003;
const OP_SET_MODE = 0x20000004;

async function compileSyncACL() {
  const srcPath = resolve(import.meta.dirname, '..', 'sync_acl.tolk');
  const src = readFileSync(srcPath, 'utf8');
  const res = await runTolkCompiler({
    entrypointFileName: 'sync_acl.tolk',
    fsReadCallback: () => src,
  });
  assert.equal(res.status, 'ok', res.status === 'error' ? res.message : '');
  return Cell.fromBase64(res.codeBoc64);
}

function buildInitialData(owner, collectionId, mode) {
  const emptyCp = beginCell()
    .storeUint(0, 32)
    .storeUint(0, 32)
    .storeUint(0n, 256)
    .storeUint(0n, 256)
    .endCell();

  return beginCell()
    .storeAddress(owner)
    .storeUint(collectionId, 256)
    .storeUint(mode, 8)
    .storeUint(1, 32)
    .storeRef(emptyCp)
    .storeBit(false) // empty writers map
    .storeBit(false) // empty modeHistory map
    .endCell();
}

test('SyncACL TVM sandbox: grant, revoke, re-grant, mode history, and checkpoint', async () => {
  const code = await compileSyncACL();
  const blockchain = await Blockchain.create();
  const owner = await blockchain.treasury('owner');
  const outsider = await blockchain.treasury('outsider');

  const collectionId = 0x1234n;
  const data = buildInitialData(owner.address, collectionId, 0);
  const addr = contractAddress(0, { code, data });

  await owner.send({
    to: addr,
    value: toNano('0.2'),
    init: { code, data },
    body: beginCell().endCell(),
  });

  const isAuth = async (authorId, epoch) => {
    const res = await blockchain.runGetMethod(addr, 'is_authorized_at_epoch', [
      { type: 'int', value: authorId },
      { type: 'int', value: BigInt(epoch) },
    ]);
    assert.equal(res.exitCode, 0);
    return res.stackReader.readBigNumber();
  };

  const getAclInfo = async () => {
    const res = await blockchain.runGetMethod(addr, 'get_acl_info', []);
    assert.equal(res.exitCode, 0);
    res.stackReader.readAddress();
    res.stackReader.readBigNumber();
    const mode = Number(res.stackReader.readBigNumber());
    const epoch = Number(res.stackReader.readBigNumber());
    return { mode, epoch };
  };

  const stranger = 0xaaaa01n;
  const writerA = 0xbbbb02n;
  const stranger2 = 0xcccc03n;

  // Revoking an ungranted writer in whitelist mode must not grant retroactive access.
  assert.equal(await isAuth(stranger, 1), 0n);
  await owner.send({
    to: addr,
    value: toNano('0.05'),
    body: beginCell()
      .storeUint(OP_REVOKE_WRITER, 32)
      .storeUint(1, 64)
      .storeUint(stranger, 256)
      .endCell(),
  });
  assert.equal(await isAuth(stranger, 1), 0n);
  assert.equal((await getAclInfo()).epoch, 2);

  // Grant writerA at epoch 3, then update roles at epoch 4 without invalidating epoch 3.
  await owner.send({
    to: addr,
    value: toNano('0.05'),
    body: beginCell()
      .storeUint(OP_GRANT_WRITER, 32)
      .storeUint(2, 64)
      .storeUint(writerA, 256)
      .storeUint(1, 8)
      .storeUint(1, 32)
      .endCell(),
  });
  assert.equal(await isAuth(writerA, 3), -1n);

  await owner.send({
    to: addr,
    value: toNano('0.05'),
    body: beginCell()
      .storeUint(OP_GRANT_WRITER, 32)
      .storeUint(3, 64)
      .storeUint(writerA, 256)
      .storeUint(1, 8)
      .storeUint(3, 32)
      .endCell(),
  });
  assert.equal(await isAuth(writerA, 3), -1n);
  assert.equal(await isAuth(writerA, 4), -1n);

  // Switching to open mode at epoch 5 must keep epoch 1 whitelist-restricted.
  await owner.send({
    to: addr,
    value: toNano('0.05'),
    body: beginCell()
      .storeUint(OP_SET_MODE, 32)
      .storeUint(4, 64)
      .storeUint(1, 8)
      .endCell(),
  });
  assert.equal((await getAclInfo()).epoch, 5);
  assert.equal(await isAuth(stranger2, 1), 0n);
  assert.equal(await isAuth(stranger2, 5), -1n);

  // CommitCheckpoint stores BagID and StateRoot in Cell<Checkpoint> ref.
  const bagId = 0xdeadbeefn;
  const stateRoot = 0xcafebaben;
  await owner.send({
    to: addr,
    value: toNano('0.05'),
    body: beginCell()
      .storeUint(OP_COMMIT_CHECKPOINT, 32)
      .storeUint(5, 64)
      .storeUint(5, 32)
      .storeUint(42000, 32)
      .storeUint(bagId, 256)
      .storeUint(stateRoot, 256)
      .endCell(),
  });
  const cpRes = await blockchain.runGetMethod(addr, 'get_latest_checkpoint', []);
  assert.equal(cpRes.exitCode, 0);
  assert.equal(Number(cpRes.stackReader.readBigNumber()), 5);
  assert.equal(Number(cpRes.stackReader.readBigNumber()), 42000);
  assert.equal(cpRes.stackReader.readBigNumber(), bagId);
  assert.equal(cpRes.stackReader.readBigNumber(), stateRoot);

  // Unauthorized outsider cannot mutate ACL.
  const bad = await outsider.send({
    to: addr,
    value: toNano('0.05'),
    body: beginCell()
      .storeUint(OP_SET_MODE, 32)
      .storeUint(6, 64)
      .storeUint(0, 8)
      .endCell(),
  });
  assert.equal(bad.transactions[1].description.type, 'generic');
  assert.equal(bad.transactions[1].description.computePhase.exitCode, 401);
});
