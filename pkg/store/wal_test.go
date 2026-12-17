package store

import (
	"context"
	"crypto/ed25519"
	crand "crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/Aloeidae/ton-sync/pkg/acl"
	"github.com/Aloeidae/ton-sync/pkg/envelope"
)

func TestWALRestartPreservesDAGAndHandlesTruncatedTail(t *testing.T) {
	ctx := context.Background()
	col := envelope.DeriveCollectionID("directory.ton", "relays")
	walPath := filepath.Join(t.TempDir(), "ops.wal")

	pub, priv, err := ed25519.GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	author, _ := envelope.AuthorFromEd25519(pub)

	mem1 := acl.NewMemoryACL(acl.ModeWhitelist, 100)
	ep, _ := mem1.GrantWriter(author, envelope.SignerTON, 1, 100)
	st1 := New(col, mem1)
	if replayed, err := st1.AttachWAL(ctx, walPath); err != nil || replayed != 0 {
		t.Fatalf("initial AttachWAL: replayed=%d err=%v", replayed, err)
	}

	var prev []envelope.OpHash
	for i := 0; i < 5; i++ {
		op, err := envelope.SignEd25519(envelope.Envelope{
			Kind:       envelope.KindOp,
			Signer:     envelope.SignerTON,
			Codec:      envelope.CodecRawJSON,
			Collection: col,
			Parents:    prev,
			ACLEpoch:   ep,
			BlockSeqno: 100,
			Timestamp:  int64(1734450000000 + i*1000),
			Payload:    []byte{byte(i)},
		}, priv)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st1.Ingest(ctx, op); err != nil {
			t.Fatal(err)
		}
		prev = []envelope.OpHash{op.Hash()}
	}
	wantRoot := st1.StateRoot()
	if err := st1.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate an unclean crash leaving a partial trailing frame.
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte{0x00, 0x00, 0x01, 0x00, 0xDE, 0xAD})
	_ = f.Close()

	mem2 := acl.NewMemoryACL(acl.ModeWhitelist, 100)
	_, _ = mem2.GrantWriter(author, envelope.SignerTON, 1, 100)
	st2 := New(col, mem2)
	defer st2.Close()

	replayed, err := st2.AttachWAL(ctx, walPath)
	if err != nil {
		t.Fatalf("restart AttachWAL: %v", err)
	}
	if replayed != 5 || st2.Count() != 5 {
		t.Fatalf("got replayed=%d count=%d, want 5", replayed, st2.Count())
	}
	if st2.StateRoot() != wantRoot {
		t.Fatalf("state root mismatch after WAL replay")
	}
}
