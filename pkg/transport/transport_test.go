package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/Aloeidae/ton-sync/pkg/acl"
	"github.com/Aloeidae/ton-sync/pkg/envelope"
	"github.com/Aloeidae/ton-sync/pkg/store"
)

func freeUDPAddr(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := conn.LocalAddr().String()
	_ = conn.Close()
	return addr
}

func TestTwoNodeADNLAndRLDPSync(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	col := envelope.DeriveCollectionID("directory.ton", "relays")

	_, privA, _ := ed25519.GenerateKey(rand.Reader)
	_, privB, _ := ed25519.GenerateKey(rand.Reader)
	pubW, privW, _ := ed25519.GenerateKey(rand.Reader)
	authorW, _ := envelope.AuthorFromEd25519(pubW)

	aclA := acl.NewMemoryACL(acl.ModeWhitelist, 100)
	aclB := acl.NewMemoryACL(acl.ModeWhitelist, 100)
	ep, _ := aclA.GrantWriter(authorW, envelope.SignerTON, 1, 100)
	_, _ = aclB.GrantWriter(authorW, envelope.SignerTON, 1, 100)

	storeA := store.New(col, aclA)
	storeB := store.New(col, aclB)

	addrA := freeUDPAddr(t)
	addrB := freeUDPAddr(t)

	nodeA, err := NewNode(privA, addrA)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeA.Close()
	nodeA.RegisterStore(storeA)

	nodeB, err := NewNode(privB, addrB)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeB.Close()
	nodeB.RegisterStore(storeB)

	for i := 0; i < 20; i++ {
		payload := []byte(fmt.Sprintf(`{"id":"relay-%02d","ip":"10.0.0.%d:9000"}`, i, i+1))
		if i >= 10 {
			big := make([]byte, 2048)
			copy(big, payload)
			payload = big
		}
		op, err := envelope.SignEd25519(envelope.Envelope{
			Kind:       envelope.KindOp,
			Signer:     envelope.SignerTON,
			Codec:      envelope.CodecRawJSON,
			Collection: col,
			ACLEpoch:   ep,
			BlockSeqno: 100,
			Timestamp:  int64(1734450000000 + i*1000),
			Payload:    payload,
		}, privW)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := storeB.Ingest(ctx, op); err != nil {
			t.Fatal(err)
		}
	}

	peerB, err := nodeA.ConnectPeer(addrB, nodeB.PubKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nodeB.ConnectPeer(addrA, nodeA.PubKey()); err != nil {
		t.Fatal(err)
	}

	pulled, pushed, err := nodeA.SyncWithPeer(ctx, peerB, col)
	if err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	if pulled != 20 || pushed != 0 {
		t.Fatalf("got pulled=%d pushed=%d, want 20 and 0", pulled, pushed)
	}
	if storeA.StateRoot() != storeB.StateRoot() {
		t.Fatalf("state root mismatch after ADNL+RLDP sync")
	}
}
