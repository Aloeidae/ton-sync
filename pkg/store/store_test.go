package store

import (
	"context"
	"crypto/ed25519"
	crand "crypto/rand"
	"errors"
	"math/rand/v2"
	"testing"

	"github.com/Aloeidae/ton-sync/pkg/acl"
	"github.com/Aloeidae/ton-sync/pkg/envelope"
)

func TestEpochAnchoredConvergenceAcross50ChaosSeeds(t *testing.T) {
	ctx := context.Background()
	col := envelope.DeriveCollectionID("directory.ton", "relays")

	for seed := uint64(1); seed <= 50; seed++ {
		rng := rand.New(rand.NewPCG(seed, seed*31))

		var privs [3]ed25519.PrivateKey
		var authors [3]envelope.AuthorID
		for i := 0; i < 3; i++ {
			pub, priv, err := ed25519.GenerateKey(crand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			privs[i] = priv
			authors[i], _ = envelope.AuthorFromEd25519(pub)
		}

		nodes := make([]*Store, 5)
		acls := make([]*acl.MemoryACL, 5)
		for i := 0; i < 5; i++ {
			acls[i] = acl.NewMemoryACL(acl.ModeWhitelist, 100)
			nodes[i] = New(col, acls[i])
		}

		for w := 0; w < 3; w++ {
			for i := 0; i < 5; i++ {
				if _, err := acls[i].GrantWriter(authors[w], envelope.SignerTON, 1, 100); err != nil {
					t.Fatal(err)
				}
			}
		}

		revokeBlock := uint32(150)
		for i := 2; i < 5; i++ {
			acls[i].RevokeWriter(authors[0], revokeBlock)
			acls[i].AdvanceBlock(200)
		}

		var ops []envelope.VerifiedOp
		var expectedValid int
		for k := 0; k < 10; k++ {
			w := rng.IntN(3)
			preRevoke := rng.IntN(2) == 0
			seq := uint32(120)
			ep := uint32(4)
			if !preRevoke {
				seq = 180
				ep = 5
			}
			op, err := envelope.SignEd25519(envelope.Envelope{
				Kind:       envelope.KindOp,
				Signer:     envelope.SignerTON,
				Codec:      envelope.CodecRawJSON,
				Collection: col,
				ACLEpoch:   ep,
				BlockSeqno: seq,
				Timestamp:  int64(1700000000000 + k*1000),
				Payload:    []byte{byte(seed), byte(k)},
			}, privs[w])
			if err != nil {
				t.Fatal(err)
			}
			ops = append(ops, op)
			if !(w == 0 && !preRevoke) {
				expectedValid++
			}
		}

		for i := 0; i < 5; i++ {
			perm := rng.Perm(len(ops))
			for _, idx := range perm {
				_, _ = nodes[i].Ingest(ctx, ops[idx])
			}
		}

		for i := 0; i < 2; i++ {
			acls[i].RevokeWriter(authors[0], revokeBlock)
			acls[i].AdvanceBlock(200)
			nodes[i].DrainPending(ctx)
		}

		wantRoot := nodes[0].StateRoot()
		for i := 0; i < 5; i++ {
			if nodes[i].Count() != expectedValid {
				t.Fatalf("seed %d node %d: got %d ops, want %d", seed, i, nodes[i].Count(), expectedValid)
			}
			if nodes[i].PendingCount() != 0 {
				t.Fatalf("seed %d node %d: pending=%d after heal", seed, i, nodes[i].PendingCount())
			}
			if nodes[i].StateRoot() != wantRoot {
				t.Fatalf("seed %d node %d: diverged root %x != %x", seed, i, nodes[i].StateRoot(), wantRoot)
			}
		}
	}
}

func TestRejectsBackdatedOpBeforeFinalizedCheckpoint(t *testing.T) {
	ctx := context.Background()
	col := envelope.DeriveCollectionID("directory.ton", "relays")
	mem := acl.NewMemoryACL(acl.ModeWhitelist, 100)
	st := New(col, mem)

	pub, priv, err := ed25519.GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	author, _ := envelope.AuthorFromEd25519(pub)
	epGrant, _ := mem.GrantWriter(author, envelope.SignerTON, 1, 100)
	epRevoke := mem.RevokeWriter(author, 150)
	mem.CommitCheckpoint(acl.Checkpoint{Epoch: epRevoke, BlockSeqno: 160})

	forged, err := envelope.SignEd25519(envelope.Envelope{
		Kind:       envelope.KindOp,
		Signer:     envelope.SignerTON,
		Codec:      envelope.CodecRawJSON,
		Collection: col,
		ACLEpoch:   epGrant,
		BlockSeqno: 120,
		Timestamp:  1700000000000,
		Payload:    []byte("backdated"),
	}, priv)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := st.Ingest(ctx, forged); !errors.Is(err, ErrBeforeCheckpoint) {
		t.Fatalf("expected ErrBeforeCheckpoint, got %v", err)
	}
}
