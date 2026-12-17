package envelope

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	secp_ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

const (
	VersionV1      uint8 = 1
	MaxParents           = 8
	MaxPayloadSize       = 64 * 1024
)

type CollectionID [32]byte
type OpHash [32]byte
type AuthorID [32]byte
type BagID [32]byte

type Kind uint8

const (
	KindOp            Kind = 1
	KindCheckpointRef Kind = 2
)

type SignerType uint8

const (
	SignerTON      SignerType = 1
	SignerSolana   SignerType = 2
	SignerEthereum SignerType = 3
)

type CodecID uint8

const (
	CodecYjsV1     CodecID = 1
	CodecYjsV2Gzip CodecID = 2
	CodecRawJSON   CodecID = 3
)

var (
	ErrMalformed       = errors.New("malformed envelope")
	ErrUnsupportedVer  = errors.New("unsupported envelope version")
	ErrInvalidKind     = errors.New("invalid envelope kind")
	ErrInvalidSigner   = errors.New("invalid signer type")
	ErrInvalidCodec    = errors.New("invalid codec id")
	ErrTooManyParents  = errors.New("too many parents")
	ErrPayloadTooLarge = errors.New("payload exceeds max size")
	ErrInvalidSig      = errors.New("invalid signature")
)

type Envelope struct {
	Version    uint8
	Kind       Kind
	Signer     SignerType
	Codec      CodecID
	Collection CollectionID
	Parents    []OpHash
	Author     AuthorID
	ACLEpoch   uint32
	BlockSeqno uint32
	BlockHash  [32]byte
	Timestamp  int64
	Payload    []byte
	Signature  []byte
}

// VerifiedOp can only be constructed by ParseAndVerify or Sign.
type VerifiedOp struct {
	env  Envelope
	hash OpHash
	raw  []byte
}

func (v VerifiedOp) Envelope() Envelope { return v.env }
func (v VerifiedOp) Hash() OpHash       { return v.hash }
func (v VerifiedOp) Raw() []byte        { return v.raw }

func (h OpHash) Hex() string       { return hex.EncodeToString(h[:]) }
func (a AuthorID) Hex() string     { return hex.EncodeToString(a[:]) }
func (c CollectionID) Hex() string { return hex.EncodeToString(c[:]) }
func (b BagID) Hex() string        { return hex.EncodeToString(b[:]) }

func DeriveCollectionID(domain, name string) CollectionID {
	h := sha256.New()
	h.Write([]byte("ton-sync:v1:"))
	h.Write([]byte(domain))
	h.Write([]byte(":"))
	h.Write([]byte(name))
	var out CollectionID
	copy(out[:], h.Sum(nil))
	return out
}

func AuthorFromEd25519(pub ed25519.PublicKey) (AuthorID, error) {
	if len(pub) != ed25519.PublicKeySize {
		return AuthorID{}, ErrInvalidSig
	}
	var out AuthorID
	copy(out[:], pub)
	return out, nil
}

func AuthorFromEthAddress(addr20 []byte) (AuthorID, error) {
	if len(addr20) != 20 {
		return AuthorID{}, ErrInvalidSig
	}
	var out AuthorID
	copy(out[12:], addr20)
	return out, nil
}

func (e *Envelope) MarshalUnsigned() ([]byte, error) {
	if e.Version != VersionV1 {
		return nil, ErrUnsupportedVer
	}
	if e.Kind != KindOp && e.Kind != KindCheckpointRef {
		return nil, ErrInvalidKind
	}
	if e.Signer != SignerTON && e.Signer != SignerSolana && e.Signer != SignerEthereum {
		return nil, ErrInvalidSigner
	}
	if e.Codec != CodecYjsV1 && e.Codec != CodecYjsV2Gzip && e.Codec != CodecRawJSON {
		return nil, ErrInvalidCodec
	}
	if len(e.Parents) > MaxParents {
		return nil, ErrTooManyParents
	}
	if len(e.Payload) > MaxPayloadSize {
		return nil, ErrPayloadTooLarge
	}

	size := 4 + 32 + 1 + len(e.Parents)*32 + 32 + 4 + 4 + 32 + 8 + 4 + len(e.Payload)
	buf := make([]byte, 0, size)
	buf = append(buf, e.Version, uint8(e.Kind), uint8(e.Signer), uint8(e.Codec))
	buf = append(buf, e.Collection[:]...)
	buf = append(buf, uint8(len(e.Parents)))
	for i := range e.Parents {
		buf = append(buf, e.Parents[i][:]...)
	}
	buf = append(buf, e.Author[:]...)
	buf = binary.BigEndian.AppendUint32(buf, e.ACLEpoch)
	buf = binary.BigEndian.AppendUint32(buf, e.BlockSeqno)
	buf = append(buf, e.BlockHash[:]...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(e.Timestamp))
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(e.Payload)))
	buf = append(buf, e.Payload...)
	return buf, nil
}

func SignEd25519(env Envelope, priv ed25519.PrivateKey) (VerifiedOp, error) {
	if env.Signer != SignerTON && env.Signer != SignerSolana {
		return VerifiedOp{}, ErrInvalidSigner
	}
	pub := priv.Public().(ed25519.PublicKey)
	author, err := AuthorFromEd25519(pub)
	if err != nil {
		return VerifiedOp{}, err
	}
	env.Version = VersionV1
	env.Author = author

	unsigned, err := env.MarshalUnsigned()
	if err != nil {
		return VerifiedOp{}, err
	}
	hash := sha256.Sum256(unsigned)
	sig := ed25519.Sign(priv, hash[:])
	env.Signature = sig

	raw := make([]byte, 0, len(unsigned)+1+len(sig))
	raw = append(raw, unsigned...)
	raw = append(raw, uint8(len(sig)))
	raw = append(raw, sig...)
	return VerifiedOp{env: env, hash: OpHash(hash), raw: raw}, nil
}

// SignEthereum signs OpHash using EIP-191 personal_sign and emits 65-byte [R||S||V] (V=27/28).
func SignEthereum(env Envelope, priv *secp256k1.PrivateKey) (VerifiedOp, error) {
	env.Version = VersionV1
	env.Signer = SignerEthereum
	env.Author = EthAuthorFromPubKey(priv.PubKey())

	unsigned, err := env.MarshalUnsigned()
	if err != nil {
		return VerifiedOp{}, err
	}
	hash := sha256.Sum256(unsigned)
	digest := eip191Digest(hash[:])

	// RecoverCompact format is [27+recID || R(32) || S(32)] when isCompressed=false.
	compact := secp_ecdsa.SignCompact(priv, digest, false)
	if len(compact) != 65 {
		return VerifiedOp{}, ErrInvalidSig
	}
	sig := make([]byte, 65)
	copy(sig[0:64], compact[1:65])
	sig[64] = compact[0]
	env.Signature = sig

	raw := make([]byte, 0, len(unsigned)+1+len(sig))
	raw = append(raw, unsigned...)
	raw = append(raw, uint8(len(sig)))
	raw = append(raw, sig...)
	return VerifiedOp{env: env, hash: OpHash(hash), raw: raw}, nil
}

func EthAuthorFromPubKey(pub *secp256k1.PublicKey) AuthorID {
	uncompressed := pub.SerializeUncompressed()
	h := sha3.NewLegacyKeccak256()
	h.Write(uncompressed[1:])
	sum := h.Sum(nil)
	var out AuthorID
	copy(out[12:], sum[12:32])
	return out
}

func eip191Digest(msg32 []byte) []byte {
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte("\x19Ethereum Signed Message:\n32"))
	h.Write(msg32)
	return h.Sum(nil)
}

func ParseAndVerify(raw []byte) (VerifiedOp, error) {
	if len(raw) < 4+32+1+32+4+4+32+8+4+1 {
		return VerifiedOp{}, ErrMalformed
	}

	pos := 0
	var env Envelope
	env.Version = raw[pos]
	if env.Version != VersionV1 {
		return VerifiedOp{}, ErrUnsupportedVer
	}
	pos++

	env.Kind = Kind(raw[pos])
	if env.Kind != KindOp && env.Kind != KindCheckpointRef {
		return VerifiedOp{}, ErrInvalidKind
	}
	pos++

	env.Signer = SignerType(raw[pos])
	if env.Signer != SignerTON && env.Signer != SignerSolana && env.Signer != SignerEthereum {
		return VerifiedOp{}, ErrInvalidSigner
	}
	pos++

	env.Codec = CodecID(raw[pos])
	if env.Codec != CodecYjsV1 && env.Codec != CodecYjsV2Gzip && env.Codec != CodecRawJSON {
		return VerifiedOp{}, ErrInvalidCodec
	}
	pos++

	copy(env.Collection[:], raw[pos:pos+32])
	pos += 32

	parentCount := int(raw[pos])
	pos++
	if parentCount > MaxParents {
		return VerifiedOp{}, ErrTooManyParents
	}
	if len(raw)-pos < parentCount*32+32+4+4+32+8+4+1 {
		return VerifiedOp{}, ErrMalformed
	}

	if parentCount > 0 {
		env.Parents = make([]OpHash, parentCount)
		for i := 0; i < parentCount; i++ {
			copy(env.Parents[i][:], raw[pos:pos+32])
			pos += 32
		}
	}

	copy(env.Author[:], raw[pos:pos+32])
	pos += 32

	env.ACLEpoch = binary.BigEndian.Uint32(raw[pos : pos+4])
	pos += 4
	env.BlockSeqno = binary.BigEndian.Uint32(raw[pos : pos+4])
	pos += 4
	copy(env.BlockHash[:], raw[pos:pos+32])
	pos += 32
	env.Timestamp = int64(binary.BigEndian.Uint64(raw[pos : pos+8]))
	pos += 8

	payloadLen := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
	pos += 4
	if payloadLen > MaxPayloadSize {
		return VerifiedOp{}, ErrPayloadTooLarge
	}
	if len(raw)-pos < payloadLen+1 {
		return VerifiedOp{}, ErrMalformed
	}

	env.Payload = append([]byte(nil), raw[pos:pos+payloadLen]...)
	pos += payloadLen

	unsignedEnd := pos
	sigLen := int(raw[pos])
	pos++
	if len(raw)-pos != sigLen {
		return VerifiedOp{}, ErrMalformed
	}
	env.Signature = append([]byte(nil), raw[pos:pos+sigLen]...)

	hash := sha256.Sum256(raw[:unsignedEnd])
	if err := verifySignature(env.Signer, env.Author, hash[:], env.Signature); err != nil {
		return VerifiedOp{}, err
	}

	rawCopy := append([]byte(nil), raw...)
	return VerifiedOp{env: env, hash: OpHash(hash), raw: rawCopy}, nil
}

func verifySignature(signer SignerType, author AuthorID, opHash []byte, sig []byte) error {
	switch signer {
	case SignerTON, SignerSolana:
		if len(sig) != ed25519.SignatureSize {
			return fmt.Errorf("%w: ed25519 length %d", ErrInvalidSig, len(sig))
		}
		if !ed25519.Verify(ed25519.PublicKey(author[:]), opHash, sig) {
			return ErrInvalidSig
		}
		return nil

	case SignerEthereum:
		if len(sig) != 65 {
			return fmt.Errorf("%w: secp256k1 length %d", ErrInvalidSig, len(sig))
		}
		var zeroPrefix [12]byte
		if !bytes.Equal(author[:12], zeroPrefix[:]) {
			return fmt.Errorf("%w: non-zero evm author prefix", ErrInvalidSig)
		}
		v := sig[64]
		if v == 0 || v == 1 {
			v += 27
		}
		if v != 27 && v != 28 {
			return fmt.Errorf("%w: invalid recovery id %d", ErrInvalidSig, sig[64])
		}
		compact := make([]byte, 65)
		compact[0] = v
		copy(compact[1:65], sig[0:64])

		pub, _, err := secp_ecdsa.RecoverCompact(compact, eip191Digest(opHash))
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidSig, err)
		}
		recovered := EthAuthorFromPubKey(pub)
		if recovered != author {
			return ErrInvalidSig
		}
		return nil

	default:
		return ErrInvalidSigner
	}
}
