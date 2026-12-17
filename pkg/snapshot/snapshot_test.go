package snapshot

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Aloeidae/ton-sync/pkg/envelope"
)

func TestPinFreeVolunteerAndX402PrepaidSession(t *testing.T) {
	col := envelope.DeriveCollectionID("directory.ton", "relays")
	root := [32]byte{1, 2, 3}
	snapBytes := []byte("gzipped-yjs-v2-checkpoint-bytes")

	svc, err := NewService(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	freeSrv := httptest.NewServer(svc)
	defer freeSrv.Close()

	freeClient := NewPinClient(freeSrv.URL)
	rec, err := freeClient.Pin(context.Background(), col, root, envelope.CodecYjsV2Gzip, snapBytes, nil)
	if err != nil {
		t.Fatalf("volunteer pin failed: %v", err)
	}
	if len(rec.BagID) != 64 || rec.SizeBytes != len(snapBytes) {
		t.Fatalf("unexpected record: %+v", rec)
	}

	paidCalls := 0
	sessionIssued := "sess_tok_402_demo"
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer "+sessionIssued {
			svc.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("X-PAYMENT") == "valid-x402-proof" {
			w.Header().Set("X-Payment-Session", sessionIssued)
			svc.ServeHTTP(w, r)
			return
		}
		ch := X402Challenge{X402Version: 1}
		ch.Accepts = append(ch.Accepts, struct {
			Scheme            string `json:"scheme"`
			Network           string `json:"network"`
			Asset             string `json:"asset"`
			PayTo             string `json:"payTo"`
			MaxAmountRequired string `json:"maxAmountRequired"`
			Memo              string `json:"memo"`
			Resource          string `json:"resource"`
		}{
			Scheme: "exact", Network: "ton-mainnet", Asset: "TON",
			PayTo: "EQD_demo", MaxAmountRequired: "10000000", Memo: "pin-1", Resource: "/v1/pin",
		})
		rawCh, _ := json.Marshal(ch)
		w.Header().Set("PAYMENT-REQUIRED", base64.StdEncoding.EncodeToString(rawCh))
		w.WriteHeader(http.StatusPaymentRequired)
	}))
	defer proxy.Close()

	paidClient := NewPinClient(proxy.URL)
	payFn := func(_ context.Context, ch X402Challenge) (string, error) {
		paidCalls++
		if ch.X402Version != 1 || len(ch.Accepts) != 1 {
			t.Fatalf("unexpected x402 challenge: %+v", ch)
		}
		return "valid-x402-proof", nil
	}

	if _, err := paidClient.Pin(context.Background(), col, root, envelope.CodecYjsV2Gzip, snapBytes, payFn); err != nil {
		t.Fatalf("first x402 pin failed: %v", err)
	}
	if paidCalls != 1 || paidClient.SessionToken() != sessionIssued {
		t.Fatalf("expected 1 payment and cached session token, got calls=%d tok=%q", paidCalls, paidClient.SessionToken())
	}

	if _, err := paidClient.Pin(context.Background(), col, root, envelope.CodecYjsV2Gzip, snapBytes, payFn); err != nil {
		t.Fatalf("second session-backed pin failed: %v", err)
	}
	if paidCalls != 1 {
		t.Fatalf("expected session reuse without second payment, got paidCalls=%d", paidCalls)
	}
}
