package rbsr

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/Aloeidae/ton-sync/pkg/envelope"
)

func makeItems(n int) []Item {
	out := make([]Item, n)
	for i := 0; i < n; i++ {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(i))
		h := sha256.Sum256(buf[:])
		out[i] = Item{Timestamp: int64(1700000000000 + i*1000), Hash: envelope.OpHash(h)}
	}
	return out
}

func runReconcile(t *testing.T, itemsA, itemsB []Item) (aNeeds, bNeeds map[envelope.OpHash]bool, rounds int, wireBytes int) {
	t.Helper()
	sessA := NewSession(itemsA, DefaultFanout, DefaultLeafThreshold)
	sessB := NewSession(itemsB, DefaultFanout, DefaultLeafThreshold)

	aNeeds = make(map[envelope.OpHash]bool)
	bNeeds = make(map[envelope.OpHash]bool)

	msg := sessA.Initiate()
	turnB := true
	for rounds < 20 {
		raw := msg.Encode()
		wireBytes += len(raw)
		decoded, err := DecodeMessage(raw)
		if err != nil {
			t.Fatalf("decode failed: %v", err)
		}

		var res Result
		if turnB {
			res = sessB.Reconcile(decoded)
			for _, h := range res.Need {
				bNeeds[h] = true
			}
			for _, h := range res.Have {
				aNeeds[h] = true
			}
		} else {
			res = sessA.Reconcile(decoded)
			for _, h := range res.Need {
				aNeeds[h] = true
			}
			for _, h := range res.Have {
				bNeeds[h] = true
			}
		}
		rounds++
		if res.Done {
			break
		}
		msg = *res.Reply
		turnB = !turnB
	}
	return aNeeds, bNeeds, rounds, wireBytes
}

func TestReconcileOffMidpointGap(t *testing.T) {
	all := makeItems(2000)
	var itemsA []Item
	itemsA = append(itemsA, all[:300]...)
	itemsA = append(itemsA, all[1300:]...)

	aNeeds, bNeeds, rounds, wireBytes := runReconcile(t, itemsA, all)
	if len(aNeeds) != 1000 || len(bNeeds) != 0 {
		t.Fatalf("got aNeeds=%d bNeeds=%d, want 1000 and 0", len(aNeeds), len(bNeeds))
	}
	for i := 300; i < 1300; i++ {
		if !aNeeds[all[i].Hash] {
			t.Fatalf("missing expected hash at index %d", i)
		}
	}
	if rounds > 6 || wireBytes > 10000 {
		t.Fatalf("expected <=6 messages and <10KB wire with B=16, got rounds=%d wire=%d B", rounds, wireBytes)
	}
}

func TestReconcilePartitionedDivergence(t *testing.T) {
	all := makeItems(2000)
	itemsA := append([]Item(nil), all[:1000]...)
	itemsA = append(itemsA, all[1000:1500]...)

	itemsB := append([]Item(nil), all[:1000]...)
	itemsB = append(itemsB, all[1500:2000]...)

	aNeeds, bNeeds, _, _ := runReconcile(t, itemsA, itemsB)
	if len(aNeeds) != 500 || len(bNeeds) != 500 {
		t.Fatalf("got aNeeds=%d bNeeds=%d, want 500 and 500", len(aNeeds), len(bNeeds))
	}
}
