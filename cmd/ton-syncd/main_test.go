package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"path/filepath"
	"testing"
)

func TestParsePeers(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)

	specs, err := parsePeers("127.0.0.1:9001@" + pubHex + ", 10.0.0.2:9002@" + pubHex)
	if err != nil {
		t.Fatalf("parsePeers failed: %v", err)
	}
	if len(specs) != 2 || specs[0].Addr != "127.0.0.1:9001" || !bytes.Equal(specs[0].PubKey, pub) {
		t.Fatalf("unexpected specs: %+v", specs)
	}

	if _, err := parsePeers("127.0.0.1:9001@nothex"); err == nil {
		t.Fatal("expected error for invalid pubkey hex")
	}
	if _, err := parsePeers("127.0.0.1:9001"); err == nil {
		t.Fatal("expected error for missing @ separator")
	}
}

func TestLoadOrCreateKeyPersistsAcrossRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.key")
	k1, err := loadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := loadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k1, k2) {
		t.Fatal("reloaded key differs from generated key")
	}
}
