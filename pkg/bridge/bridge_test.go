package bridge

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Aloeidae/ton-sync/pkg/acl"
	"github.com/Aloeidae/ton-sync/pkg/envelope"
	"github.com/Aloeidae/ton-sync/pkg/store"
	"github.com/gorilla/websocket"
)

func TestBridgeSubscribePublishAndReconcile(t *testing.T) {
	col := envelope.DeriveCollectionID("directory.ton", "relays")
	memACL := acl.NewMemoryACL(acl.ModeWhitelist, 100)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	author, _ := envelope.AuthorFromEd25519(pub)
	ep, _ := memACL.GrantWriter(author, envelope.SignerTON, 1, 100)

	st := store.New(col, memACL)
	srv := NewServer()
	srv.RegisterStore(st)

	ts := httptest.NewServer(srv)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	c1, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()

	c2, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	for _, c := range []*websocket.Conn{c1, c2} {
		if err := c.WriteJSON(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "ton_sync_subscribe",
			"params":  map[string]any{"collection": col.Hex()},
		}); err != nil {
			t.Fatal(err)
		}
		var resp map[string]any
		if err := c.ReadJSON(&resp); err != nil {
			t.Fatal(err)
		}
	}

	op, err := envelope.SignEd25519(envelope.Envelope{
		Kind:       envelope.KindOp,
		Signer:     envelope.SignerTON,
		Codec:      envelope.CodecRawJSON,
		Collection: col,
		ACLEpoch:   ep,
		BlockSeqno: 100,
		Timestamp:  1734450000000,
		Payload:    []byte(`{"relay":"node1.ton"}`),
	}, priv)
	if err != nil {
		t.Fatal(err)
	}

	if err := c1.WriteJSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "ton_sync_publish",
		"params": map[string]any{
			"collection": col.Hex(),
			"opBase64":   base64.StdEncoding.EncodeToString(op.Raw()),
		},
	}); err != nil {
		t.Fatal(err)
	}

	var pubResp map[string]any
	if err := c1.ReadJSON(&pubResp); err != nil {
		t.Fatal(err)
	}
	res := pubResp["result"].(map[string]any)
	if res["accepted"] != true || res["deliveredTo"].(float64) != 1 {
		t.Fatalf("unexpected publish result: %+v", res)
	}

	var notif map[string]any
	if err := c2.ReadJSON(&notif); err != nil {
		t.Fatal(err)
	}
	if notif["method"] != "ton_sync_op" {
		t.Fatalf("expected ton_sync_op push, got %+v", notif)
	}

	c3, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()

	if err := c3.WriteJSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "ton_sync_reconcile",
		"params":  map[string]any{"collection": col.Hex(), "haveHashes": []string{}},
	}); err != nil {
		t.Fatal(err)
	}
	var recResp map[string]any
	if err := c3.ReadJSON(&recResp); err != nil {
		t.Fatal(err)
	}
	missing := recResp["result"].(map[string]any)["missingOps"].([]any)
	if len(missing) != 1 {
		t.Fatalf("expected 1 missing op, got %d", len(missing))
	}
}
