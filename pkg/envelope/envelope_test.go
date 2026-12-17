package envelope

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func TestSignAndVerifyTONAndSolana(t *testing.T) {
	for _, signer := range []SignerType{SignerTON, SignerSolana} {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		parent := OpHash{1, 2, 3}
		env := Envelope{
			Kind:       KindOp,
			Signer:     signer,
			Codec:      CodecYjsV1,
			Collection: DeriveCollectionID("directory.ton", "relays"),
			Parents:    []OpHash{parent},
			ACLEpoch:   3,
			BlockSeqno: 420001,
			BlockHash:  [32]byte{9, 8, 7},
			Timestamp:  1734450000000,
			Payload:    []byte("yjs-delta-bytes"),
		}

		signed, err := SignEd25519(env, priv)
		if err != nil {
			t.Fatalf("signer %d: %v", signer, err)
		}

		parsed, err := ParseAndVerify(signed.Raw())
		if err != nil {
			t.Fatalf("signer %d parse: %v", signer, err)
		}
		if parsed.Hash() != signed.Hash() {
			t.Fatalf("hash mismatch: got %x want %x", parsed.Hash(), signed.Hash())
		}
		if !bytes.Equal(parsed.Envelope().Payload, env.Payload) {
			t.Fatalf("payload mismatch")
		}
		if parsed.Envelope().Signer != signer {
			t.Fatalf("signer mismatch: got %d want %d", parsed.Envelope().Signer, signer)
		}
	}
}

func TestSignAndVerifyEthereumEIP191(t *testing.T) {
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	env := Envelope{
		Kind:       KindOp,
		Signer:     SignerEthereum,
		Codec:      CodecRawJSON,
		Collection: DeriveCollectionID("directory.ton", "relays"),
		ACLEpoch:   1,
		BlockSeqno: 500,
		Timestamp:  1734450001000,
		Payload:    []byte(`{"relay":"1.2.3.4:9000"}`),
	}

	signed, err := SignEthereum(env, priv)
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := ParseAndVerify(signed.Raw())
	if err != nil {
		t.Fatalf("parse ethereum op: %v", err)
	}
	if parsed.Hash() != signed.Hash() {
		t.Fatalf("hash mismatch")
	}
	if parsed.Envelope().Author != EthAuthorFromPubKey(priv.PubKey()) {
		t.Fatalf("author mismatch")
	}

	rawLegacyV := append([]byte(nil), signed.Raw()...)
	rawLegacyV[len(rawLegacyV)-1] -= 27
	if _, err := ParseAndVerify(rawLegacyV); err != nil {
		t.Fatalf("expected 0/1 V byte to verify: %v", err)
	}
}

func TestRejectsTamperedAndOversizedEnvelopes(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	signed, err := SignEd25519(Envelope{
		Kind:       KindOp,
		Signer:     SignerTON,
		Codec:      CodecYjsV1,
		Collection: DeriveCollectionID("test.ton", "c"),
		Payload:    []byte("hello"),
	}, priv)
	if err != nil {
		t.Fatal(err)
	}

	tampered := append([]byte(nil), signed.Raw()...)
	tampered[len(tampered)-70] ^= 0xFF
	if _, err := ParseAndVerify(tampered); !errors.Is(err, ErrInvalidSig) {
		t.Fatalf("expected ErrInvalidSig on tampered payload, got %v", err)
	}

	_, err = SignEd25519(Envelope{
		Kind:    KindOp,
		Signer:  SignerTON,
		Codec:   CodecYjsV1,
		Payload: make([]byte, MaxPayloadSize+1),
	}, priv)
	if !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
	}
}
