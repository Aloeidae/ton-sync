package acl

import (
	"context"
	"errors"
	"math/big"
	"sync"

	"github.com/Aloeidae/ton-sync/pkg/envelope"
	"github.com/xssnick/tonutils-go/address"
	"github.com/xssnick/tonutils-go/ton"
)

var (
	ErrAlreadyRevoked = errors.New("writer already revoked")
	ErrFutureBlock    = errors.New("block seqno ahead of local chain view")
)

type Mode uint8

const (
	ModeWhitelist          Mode = 0
	ModeOpenWithRevocation Mode = 1

	RevokedEpochNone uint32 = 0
)

type WriterRecord struct {
	SignerType   envelope.SignerType
	Roles        uint32
	GrantedEpoch uint32
	RevokedEpoch uint32
}

type Checkpoint struct {
	Epoch      uint32
	BlockSeqno uint32
	BagID      envelope.BagID
	StateRoot  [32]byte
}

type Provider interface {
	LocalSeqno(ctx context.Context) (uint32, error)
	CurrentEpoch(ctx context.Context) (uint32, error)
	EpochAtBlock(ctx context.Context, blockSeqno uint32) (uint32, error)
	IsAuthorizedAtEpoch(ctx context.Context, author envelope.AuthorID, epoch uint32) (bool, error)
	LatestCheckpoint(ctx context.Context) (Checkpoint, error)
}

type epochEvent struct {
	blockSeqno uint32
	epoch      uint32
}

type modeEvent struct {
	epoch uint32
	mode  Mode
}

// MemoryACL is an in-memory epoch-anchored ACL used in tests, local dev, and static configs.
type MemoryACL struct {
	mu           sync.RWMutex
	mode         Mode
	localSeqno   uint32
	currentEpoch uint32
	writers      map[envelope.AuthorID]WriterRecord
	history      []epochEvent
	modeHistory  []modeEvent
	checkpoint   Checkpoint
}

func NewMemoryACL(mode Mode, initialSeqno uint32) *MemoryACL {
	return &MemoryACL{
		mode:         mode,
		localSeqno:   initialSeqno,
		currentEpoch: 1,
		writers:      make(map[envelope.AuthorID]WriterRecord),
		history:      []epochEvent{{blockSeqno: initialSeqno, epoch: 1}},
		modeHistory:  []modeEvent{{epoch: 0, mode: mode}},
	}
}

func (m *MemoryACL) AdvanceBlock(seqno uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if seqno > m.localSeqno {
		m.localSeqno = seqno
	}
}

func (m *MemoryACL) GrantWriter(author envelope.AuthorID, signer envelope.SignerType, roles uint32, blockSeqno uint32) (uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.writers[author]; ok {
		if existing.RevokedEpoch != RevokedEpochNone {
			return 0, ErrAlreadyRevoked
		}
		m.currentEpoch++
		if blockSeqno > m.localSeqno {
			m.localSeqno = blockSeqno
		}
		existing.SignerType = signer
		existing.Roles = roles
		m.writers[author] = existing
		m.history = append(m.history, epochEvent{blockSeqno: blockSeqno, epoch: m.currentEpoch})
		return m.currentEpoch, nil
	}
	m.currentEpoch++
	if blockSeqno > m.localSeqno {
		m.localSeqno = blockSeqno
	}
	m.writers[author] = WriterRecord{
		SignerType:   signer,
		Roles:        roles,
		GrantedEpoch: m.currentEpoch,
	}
	m.history = append(m.history, epochEvent{blockSeqno: blockSeqno, epoch: m.currentEpoch})
	return m.currentEpoch, nil
}

func (m *MemoryACL) SetMode(mode Mode, blockSeqno uint32) uint32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.currentEpoch++
	if blockSeqno > m.localSeqno {
		m.localSeqno = blockSeqno
	}
	m.mode = mode
	m.history = append(m.history, epochEvent{blockSeqno: blockSeqno, epoch: m.currentEpoch})
	m.modeHistory = append(m.modeHistory, modeEvent{epoch: m.currentEpoch, mode: mode})
	return m.currentEpoch
}

func (m *MemoryACL) RevokeWriter(author envelope.AuthorID, blockSeqno uint32) uint32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.currentEpoch++
	if blockSeqno > m.localSeqno {
		m.localSeqno = blockSeqno
	}
	rec, ok := m.writers[author]
	if !ok {
		rec = WriterRecord{GrantedEpoch: 0}
	}
	if rec.RevokedEpoch == RevokedEpochNone {
		rec.RevokedEpoch = m.currentEpoch
	}
	m.writers[author] = rec
	m.history = append(m.history, epochEvent{blockSeqno: blockSeqno, epoch: m.currentEpoch})
	return m.currentEpoch
}

func (m *MemoryACL) CommitCheckpoint(cp Checkpoint) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cp.Epoch >= m.checkpoint.Epoch {
		m.checkpoint = cp
	}
	if cp.BlockSeqno > m.localSeqno {
		m.localSeqno = cp.BlockSeqno
	}
}

func (m *MemoryACL) LocalSeqno(_ context.Context) (uint32, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.localSeqno, nil
}

func (m *MemoryACL) CurrentEpoch(_ context.Context) (uint32, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.currentEpoch, nil
}

func (m *MemoryACL) EpochAtBlock(_ context.Context, blockSeqno uint32) (uint32, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if blockSeqno > m.localSeqno {
		return 0, ErrFutureBlock
	}
	epoch := uint32(1)
	for _, ev := range m.history {
		if ev.blockSeqno <= blockSeqno {
			epoch = ev.epoch
		} else {
			break
		}
	}
	return epoch, nil
}

func (m *MemoryACL) modeAtEpochLocked(epoch uint32) Mode {
	eff := m.mode
	for _, ev := range m.modeHistory {
		if ev.epoch <= epoch {
			eff = ev.mode
		} else {
			break
		}
	}
	return eff
}

func (m *MemoryACL) IsAuthorizedAtEpoch(_ context.Context, author envelope.AuthorID, epoch uint32) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	effMode := m.modeAtEpochLocked(epoch)
	rec, ok := m.writers[author]
	if ok {
		if rec.RevokedEpoch != RevokedEpochNone && epoch >= rec.RevokedEpoch {
			return false, nil
		}
		if effMode == ModeWhitelist {
			return rec.GrantedEpoch > 0 && epoch >= rec.GrantedEpoch, nil
		}
		return true, nil
	}
	return effMode == ModeOpenWithRevocation, nil
}

func (m *MemoryACL) LatestCheckpoint(_ context.Context) (Checkpoint, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.checkpoint, nil
}

// TONContractACL reads SyncACL contract state via a TON liteserver client.
type TONContractACL struct {
	api  ton.APIClientWrapped
	addr *address.Address
}

func NewTONContractACL(api ton.APIClientWrapped, addr *address.Address) *TONContractACL {
	return &TONContractACL{api: api, addr: addr}
}

func (t *TONContractACL) LocalSeqno(ctx context.Context) (uint32, error) {
	blk, err := t.api.CurrentMasterchainInfo(ctx)
	if err != nil {
		return 0, err
	}
	return blk.SeqNo, nil
}

func (t *TONContractACL) CurrentEpoch(ctx context.Context) (uint32, error) {
	blk, err := t.api.CurrentMasterchainInfo(ctx)
	if err != nil {
		return 0, err
	}
	res, err := t.api.RunGetMethod(ctx, blk, t.addr, "get_acl_info")
	if err != nil {
		return 0, err
	}
	epoch, err := res.Int(3)
	if err != nil {
		return 0, err
	}
	return uint32(epoch.Uint64()), nil
}

func (t *TONContractACL) EpochAtBlock(ctx context.Context, blockSeqno uint32) (uint32, error) {
	cur, err := t.api.CurrentMasterchainInfo(ctx)
	if err != nil {
		return 0, err
	}
	if blockSeqno > cur.SeqNo {
		return 0, ErrFutureBlock
	}
	blk, err := t.api.LookupBlock(ctx, cur.Workchain, cur.Shard, blockSeqno)
	if err != nil {
		return 0, err
	}
	res, err := t.api.RunGetMethod(ctx, blk, t.addr, "get_acl_info")
	if err != nil {
		return 0, err
	}
	epoch, err := res.Int(3)
	if err != nil {
		return 0, err
	}
	return uint32(epoch.Uint64()), nil
}

func (t *TONContractACL) IsAuthorizedAtEpoch(ctx context.Context, author envelope.AuthorID, epoch uint32) (bool, error) {
	blk, err := t.api.CurrentMasterchainInfo(ctx)
	if err != nil {
		return false, err
	}
	authorInt := new(big.Int).SetBytes(author[:])
	res, err := t.api.RunGetMethod(ctx, blk, t.addr, "is_authorized_at_epoch", authorInt, int64(epoch))
	if err != nil {
		return false, err
	}
	v, err := res.Int(0)
	if err != nil {
		return false, err
	}
	return v.Int64() != 0, nil
}

func (t *TONContractACL) LatestCheckpoint(ctx context.Context) (Checkpoint, error) {
	blk, err := t.api.CurrentMasterchainInfo(ctx)
	if err != nil {
		return Checkpoint{}, err
	}
	res, err := t.api.RunGetMethod(ctx, blk, t.addr, "get_latest_checkpoint")
	if err != nil {
		return Checkpoint{}, err
	}
	ep, err := res.Int(0)
	if err != nil {
		return Checkpoint{}, err
	}
	seq, err := res.Int(1)
	if err != nil {
		return Checkpoint{}, err
	}
	bagInt, err := res.Int(2)
	if err != nil {
		return Checkpoint{}, err
	}
	rootInt, err := res.Int(3)
	if err != nil {
		return Checkpoint{}, err
	}
	var cp Checkpoint
	cp.Epoch = uint32(ep.Uint64())
	cp.BlockSeqno = uint32(seq.Uint64())
	bagInt.FillBytes(cp.BagID[:])
	rootInt.FillBytes(cp.StateRoot[:])
	return cp, nil
}
