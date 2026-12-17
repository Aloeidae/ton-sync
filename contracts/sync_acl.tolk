tolk 1.5

const ROLE_WRITER: uint32 = 1;
const ROLE_ADMIN: uint32 = 2;
const ROLE_CHECKPOINTER: uint32 = 4;

const SIGNER_TON: uint8 = 1;
const SIGNER_SOLANA: uint8 = 2;
const SIGNER_ETHEREUM: uint8 = 3;

const MODE_WHITELIST: uint8 = 0;
const MODE_OPEN_WITH_REVOCATION: uint8 = 1;
const REVOKED_EPOCH_NONE: uint32 = 0;

const ERR_INVALID_MODE = 400;
const ERR_UNAUTHORIZED = 401;
const ERR_WRITER_REVOKED = 403;
const ERR_INVALID_SIGNER = 405;
const ERR_STALE_CHECKPOINT = 409;
const ERR_UNKNOWN_OP = 0xFFFF;

struct WriterRecord {
    signerType: uint8
    roles: uint32
    grantedEpoch: uint32
    revokedEpoch: uint32
}

struct Checkpoint {
    epoch: uint32
    blockSeqno: uint32
    bagId: uint256
    stateRoot: uint256
}

struct Storage {
    owner: address
    collectionId: uint256
    mode: uint8
    currentEpoch: uint32
    latestCheckpoint: Cell<Checkpoint>
    writers: map<uint256, WriterRecord>
    modeHistory: map<uint32, uint8>
}

fun Storage.load(): Storage {
    return Storage.fromCell(contract.getData());
}

fun Storage.save(self) {
    contract.setData(self.toCell());
}

struct (0x20000001) GrantWriter {
    queryId: uint64
    authorId: uint256
    signerType: uint8
    roles: uint32
}

struct (0x20000002) RevokeWriter {
    queryId: uint64
    authorId: uint256
}

struct (0x20000003) CommitCheckpoint {
    queryId: uint64
    epoch: uint32
    blockSeqno: uint32
    bagId: uint256
    stateRoot: uint256
}

struct (0x20000004) SetMode {
    queryId: uint64
    mode: uint8
}

struct (0x20000005) TransferOwnership {
    queryId: uint64
    newOwner: address
}

type AllowedMessage =
    | GrantWriter
    | RevokeWriter
    | CommitCheckpoint
    | SetMode
    | TransferOwnership;

contract SyncACL {
    storage: Storage
    incomingMessages: AllowedMessage
}

fun modeAtEpoch(st: Storage, epoch: uint32): uint8 {
    val entry = st.modeHistory.findKeyLessOrEqual(epoch);
    if (entry.isFound) {
        return entry.loadValue();
    }
    return st.mode;
}

fun onInternalMessage(in: InMessage) {
    if (in.body.isEmpty()) {
        return;
    }

    val msg = lazy AllowedMessage.fromSlice(in.body);
    match (msg) {
        GrantWriter => {
            var st = lazy Storage.load();
            assert (in.senderAddress == st.owner) throw ERR_UNAUTHORIZED;
            assert (msg.signerType >= SIGNER_TON && msg.signerType <= SIGNER_ETHEREUM) throw ERR_INVALID_SIGNER;

            val existing = st.writers.get(msg.authorId);
            if (existing.isFound) {
                var rec = existing.loadValue();
                assert (rec.revokedEpoch == REVOKED_EPOCH_NONE) throw ERR_WRITER_REVOKED;
                st.currentEpoch += 1;
                rec.signerType = msg.signerType;
                rec.roles = msg.roles;
                st.writers.set(msg.authorId, rec);
            } else {
                st.currentEpoch += 1;
                st.writers.set(msg.authorId, {
                    signerType: msg.signerType,
                    roles: msg.roles,
                    grantedEpoch: st.currentEpoch,
                    revokedEpoch: REVOKED_EPOCH_NONE,
                });
            }
            st.save();
        }
        RevokeWriter => {
            var st = lazy Storage.load();
            assert (in.senderAddress == st.owner) throw ERR_UNAUTHORIZED;

            st.currentEpoch += 1;
            val existing = st.writers.get(msg.authorId);
            if (existing.isFound) {
                var rec = existing.loadValue();
                if (rec.revokedEpoch == REVOKED_EPOCH_NONE) {
                    rec.revokedEpoch = st.currentEpoch;
                    st.writers.set(msg.authorId, rec);
                }
            } else {
                st.writers.set(msg.authorId, {
                    signerType: SIGNER_TON,
                    roles: 0,
                    grantedEpoch: 0,
                    revokedEpoch: st.currentEpoch,
                });
            }
            st.save();
        }
        CommitCheckpoint => {
            var st = lazy Storage.load();
            assert (in.senderAddress == st.owner) throw ERR_UNAUTHORIZED;
            val curCp = st.latestCheckpoint.load();
            assert (msg.epoch >= curCp.epoch && msg.epoch <= st.currentEpoch) throw ERR_STALE_CHECKPOINT;

            val nextCp: Checkpoint = {
                epoch: msg.epoch,
                blockSeqno: msg.blockSeqno,
                bagId: msg.bagId,
                stateRoot: msg.stateRoot,
            };
            st.latestCheckpoint = nextCp.toCell();
            st.save();
        }
        SetMode => {
            var st = lazy Storage.load();
            assert (in.senderAddress == st.owner) throw ERR_UNAUTHORIZED;
            assert (msg.mode <= MODE_OPEN_WITH_REVOCATION) throw ERR_INVALID_MODE;
            if (!st.modeHistory.findKeyLessOrEqual(st.currentEpoch).isFound) {
                st.modeHistory.set(0, st.mode);
            }
            st.currentEpoch += 1;
            st.mode = msg.mode;
            st.modeHistory.set(st.currentEpoch, msg.mode);
            st.save();
        }
        TransferOwnership => {
            var st = lazy Storage.load();
            assert (in.senderAddress == st.owner) throw ERR_UNAUTHORIZED;
            st.owner = msg.newOwner;
            st.save();
        }
        else => {
            throw ERR_UNKNOWN_OP;
        }
    }
}

get fun get_acl_info(): (address, uint256, uint8, uint32) {
    val st = lazy Storage.load();
    return (st.owner, st.collectionId, st.mode, st.currentEpoch);
}

get fun get_latest_checkpoint(): (uint32, uint32, uint256, uint256) {
    val st = lazy Storage.load();
    val cp = st.latestCheckpoint.load();
    return (
        cp.epoch,
        cp.blockSeqno,
        cp.bagId,
        cp.stateRoot,
    );
}

get fun get_writer(author_id: uint256): (int, int, int, int, int) {
    val st = lazy Storage.load();
    val r = st.writers.get(author_id);
    if (r.isFound) {
        val w = r.loadValue();
        return (-1, w.signerType, w.roles, w.grantedEpoch, w.revokedEpoch);
    }
    return (0, 0, 0, 0, 0);
}

// TVM bools: -1 = true, 0 = false
get fun is_authorized_at_epoch(author_id: uint256, epoch: uint32): int {
    val st = lazy Storage.load();
    val effMode = modeAtEpoch(st, epoch);
    val r = st.writers.get(author_id);
    if (r.isFound) {
        val w = r.loadValue();
        if (w.revokedEpoch != REVOKED_EPOCH_NONE && epoch >= w.revokedEpoch) {
            return 0;
        }
        if (effMode == MODE_WHITELIST) {
            return (w.grantedEpoch > 0 && epoch >= w.grantedEpoch) ? -1 : 0;
        }
        return -1;
    }
    if (effMode == MODE_OPEN_WITH_REVOCATION) {
        return -1;
    }
    return 0;
}
