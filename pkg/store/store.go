package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sort"
	"sync"

	"github.com/Aloeidae/ton-sync/pkg/acl"
	"github.com/Aloeidae/ton-sync/pkg/envelope"
	"github.com/Aloeidae/ton-sync/pkg/rbsr"
)

const DefaultMaxPending = 4096

var (
	ErrCollectionMismatch = errors.New("op collection does not match store")
	ErrUnauthorized       = errors.New("author not authorized at op epoch")
	ErrEpochMismatch      = errors.New("op aclEpoch does not match chain epoch at blockSeqno")
	ErrBeforeCheckpoint   = errors.New("op epoch predates finalized checkpoint")
	ErrPendingFull        = errors.New("pending quarantine queue full")
)

type IngestStatus uint8

const (
	StatusAccepted IngestStatus = iota + 1
	StatusDuplicate
	StatusQuarantined
)

// Store owns the verified Merkle-DAG, pending-epoch quarantine queue, and RBSR index for one collection.
type Store struct {
	mu         sync.RWMutex
	collection envelope.CollectionID
	acl        acl.Provider
	maxPending int

	ops               map[envelope.OpHash]envelope.VerifiedOp
	heads             map[envelope.OpHash]struct{}
	referencedParents map[envelope.OpHash]struct{}
	childrenOf        map[envelope.OpHash][]envelope.OpHash
	rejected          map[envelope.OpHash]struct{}
	pending           map[envelope.OpHash]envelope.VerifiedOp
	wal               *walFile
}

func New(collection envelope.CollectionID, provider acl.Provider) *Store {
	return &Store{
		collection:        collection,
		acl:               provider,
		maxPending:        DefaultMaxPending,
		ops:               make(map[envelope.OpHash]envelope.VerifiedOp),
		heads:             make(map[envelope.OpHash]struct{}),
		referencedParents: make(map[envelope.OpHash]struct{}),
		childrenOf:        make(map[envelope.OpHash][]envelope.OpHash),
		rejected:          make(map[envelope.OpHash]struct{}),
		pending:           make(map[envelope.OpHash]envelope.VerifiedOp),
	}
}

func (s *Store) Collection() envelope.CollectionID { return s.collection }

func (s *Store) Ingest(ctx context.Context, op envelope.VerifiedOp) (IngestStatus, error) {
	env := op.Envelope()
	if env.Collection != s.collection {
		return 0, ErrCollectionMismatch
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.ops[op.Hash()]; exists {
		return StatusDuplicate, nil
	}
	if _, bad := s.rejected[op.Hash()]; bad {
		return 0, ErrEpochMismatch
	}

	status, err := s.validateLocked(ctx, op)
	if err != nil {
		return 0, err
	}
	if status == StatusQuarantined {
		if _, exists := s.pending[op.Hash()]; exists {
			return StatusQuarantined, nil
		}
		if len(s.pending) >= s.maxPending {
			return 0, ErrPendingFull
		}
		s.pending[op.Hash()] = op
		return StatusQuarantined, nil
	}

	s.admitLocked(op)
	if s.wal != nil {
		_ = s.wal.appendOp(op.Raw())
	}
	return StatusAccepted, nil
}

// DrainPending re-evaluates quarantined ops in canonical order after the local chain view advances.
func (s *Store) DrainPending(ctx context.Context) (accepted int, dropped int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ordered := make([]envelope.VerifiedOp, 0, len(s.pending))
	for _, op := range s.pending {
		ordered = append(ordered, op)
	}
	sort.Slice(ordered, func(i, j int) bool {
		ei, ej := ordered[i].Envelope(), ordered[j].Envelope()
		if ei.ACLEpoch != ej.ACLEpoch {
			return ei.ACLEpoch < ej.ACLEpoch
		}
		if ei.BlockSeqno != ej.BlockSeqno {
			return ei.BlockSeqno < ej.BlockSeqno
		}
		if ei.Timestamp != ej.Timestamp {
			return ei.Timestamp < ej.Timestamp
		}
		hi, hj := ordered[i].Hash(), ordered[j].Hash()
		return bytes.Compare(hi[:], hj[:]) < 0
	})

	for _, op := range ordered {
		h := op.Hash()
		status, err := s.validateLocked(ctx, op)
		if err != nil {
			delete(s.pending, h)
			dropped++
			continue
		}
		if status == StatusAccepted {
			delete(s.pending, h)
			s.admitLocked(op)
			if s.wal != nil {
				_ = s.wal.appendOp(op.Raw())
			}
			accepted++
		}
	}
	return accepted, dropped
}

func (s *Store) validateLocked(ctx context.Context, op envelope.VerifiedOp) (IngestStatus, error) {
	env := op.Envelope()

	cp, err := s.acl.LatestCheckpoint(ctx)
	if err != nil {
		return 0, err
	}
	if cp.Epoch > 0 && env.ACLEpoch < cp.Epoch {
		return 0, ErrBeforeCheckpoint
	}

	localSeqno, err := s.acl.LocalSeqno(ctx)
	if err != nil {
		return 0, err
	}
	curEpoch, err := s.acl.CurrentEpoch(ctx)
	if err != nil {
		return 0, err
	}
	if env.BlockSeqno > localSeqno || env.ACLEpoch > curEpoch {
		return StatusQuarantined, nil
	}

	chainEpoch, err := s.acl.EpochAtBlock(ctx, env.BlockSeqno)
	if err != nil {
		if errors.Is(err, acl.ErrFutureBlock) {
			return StatusQuarantined, nil
		}
		return 0, err
	}
	if chainEpoch != env.ACLEpoch {
		return 0, ErrEpochMismatch
	}

	ok, err := s.acl.IsAuthorizedAtEpoch(ctx, env.Author, env.ACLEpoch)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, ErrUnauthorized
	}

	for _, p := range env.Parents {
		if parent, found := s.ops[p]; found {
			if parent.Envelope().ACLEpoch > env.ACLEpoch {
				s.rejected[op.Hash()] = struct{}{}
				return 0, ErrEpochMismatch
			}
		}
	}

	return StatusAccepted, nil
}

func (s *Store) admitLocked(op envelope.VerifiedOp) {
	h := op.Hash()
	env := op.Envelope()
	s.ops[h] = op

	for _, p := range env.Parents {
		s.referencedParents[p] = struct{}{}
		s.childrenOf[p] = append(s.childrenOf[p], h)
		delete(s.heads, p)
	}

	if _, hasChild := s.referencedParents[h]; !hasChild {
		s.heads[h] = struct{}{}
	}

	// Evict any previously admitted child whose epoch violates monotonicity against this late-arriving parent.
	if children, ok := s.childrenOf[h]; ok {
		kept := children[:0]
		for _, ch := range children {
			childOp, exists := s.ops[ch]
			if !exists {
				continue
			}
			if childOp.Envelope().ACLEpoch < env.ACLEpoch {
				delete(s.ops, ch)
				delete(s.heads, ch)
				s.rejected[ch] = struct{}{}
				continue
			}
			kept = append(kept, ch)
		}
		s.childrenOf[h] = kept
		if len(kept) == 0 {
			delete(s.referencedParents, h)
			s.heads[h] = struct{}{}
		}
	}
}

func (s *Store) Get(hash envelope.OpHash) (envelope.VerifiedOp, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	op, ok := s.ops[hash]
	return op, ok
}

func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.ops)
}

func (s *Store) PendingCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.pending)
}

func (s *Store) Heads() []envelope.OpHash {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]envelope.OpHash, 0, len(s.heads))
	for h := range s.heads {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i][:], out[j][:]) < 0 })
	return out
}

func (s *Store) RBSRItems() []rbsr.Item {
	s.mu.RLock()
	defer s.mu.RUnlock()
	items := make([]rbsr.Item, 0, len(s.ops))
	for h, op := range s.ops {
		items = append(items, rbsr.Item{
			Timestamp: op.Envelope().Timestamp,
			Hash:      h,
		})
	}
	return items
}

func (s *Store) AllOpsSorted() []envelope.VerifiedOp {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]envelope.VerifiedOp, 0, len(s.ops))
	for _, op := range s.ops {
		out = append(out, op)
	}
	sort.Slice(out, func(i, j int) bool {
		ti, tj := out[i].Envelope().Timestamp, out[j].Envelope().Timestamp
		if ti != tj {
			return ti < tj
		}
		hi, hj := out[i].Hash(), out[j].Hash()
		return bytes.Compare(hi[:], hj[:]) < 0
	})
	return out
}

// StateRoot returns a deterministic SHA-256 over all admitted OpHashes in canonical sorted order.
func (s *Store) StateRoot() [32]byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	hashes := make([]envelope.OpHash, 0, len(s.ops))
	for h := range s.ops {
		hashes = append(hashes, h)
	}
	sort.Slice(hashes, func(i, j int) bool { return bytes.Compare(hashes[i][:], hashes[j][:]) < 0 })
	h := sha256.New()
	for _, x := range hashes {
		h.Write(x[:])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
