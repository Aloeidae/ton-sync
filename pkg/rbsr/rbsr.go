package rbsr

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sort"

	"github.com/Aloeidae/ton-sync/pkg/envelope"
)

const (
	DefaultFanout        = 16
	DefaultLeafThreshold = 16
	FingerprintSize      = 16
	MaxDecodedRanges     = 4096
	MaxDecodedIDs        = 65536
)

const (
	ModeSkip        uint8 = 0
	ModeFingerprint uint8 = 1
	ModeIDList      uint8 = 2
)

var (
	ErrMalformedMessage = errors.New("malformed rbsr message")
)

type Item struct {
	Timestamp int64
	Hash      envelope.OpHash
}

type Bound struct {
	Timestamp int64
	Hash      envelope.OpHash
	Infinity  bool
}

type Range struct {
	Upper       Bound
	Mode        uint8
	Fingerprint [FingerprintSize]byte
	IDs         []envelope.OpHash
}

type Message struct {
	Ranges []Range
}

type Result struct {
	Reply   *Message
	Have    []envelope.OpHash // IDs we have that peer lacks
	Need    []envelope.OpHash // IDs peer has that we lack
	Done    bool
}

func CompareItems(a, b Item) int {
	if a.Timestamp < b.Timestamp {
		return -1
	}
	if a.Timestamp > b.Timestamp {
		return 1
	}
	return bytes.Compare(a.Hash[:], b.Hash[:])
}

func CompareItemBound(a Item, b Bound) int {
	if b.Infinity {
		return -1
	}
	return CompareItems(a, Item{Timestamp: b.Timestamp, Hash: b.Hash})
}

// ComputeFingerprint computes a commutative 16-byte range fingerprint (Negentropy-style).
func ComputeFingerprint(items []Item) [FingerprintSize]byte {
	var acc [32]byte
	for _, it := range items {
		addMod256(&acc, it.Hash)
	}
	h := sha256.New()
	h.Write(acc[:])
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(items)))
	h.Write(lenBuf[:])
	sum := h.Sum(nil)
	var fp [FingerprintSize]byte
	copy(fp[:], sum[:FingerprintSize])
	return fp
}

func addMod256(acc *[32]byte, x [32]byte) {
	var carry uint16
	for i := 31; i >= 0; i-- {
		s := uint16(acc[i]) + uint16(x[i]) + carry
		acc[i] = byte(s)
		carry = s >> 8
	}
}

type Session struct {
	items         []Item
	fanout        int
	leafThreshold int
}

func NewSession(items []Item, fanout, leafThreshold int) *Session {
	if fanout < 2 {
		fanout = DefaultFanout
	}
	if leafThreshold < 1 {
		leafThreshold = DefaultLeafThreshold
	}
	cp := append([]Item(nil), items...)
	sort.Slice(cp, func(i, j int) bool { return CompareItems(cp[i], cp[j]) < 0 })
	return &Session{items: cp, fanout: fanout, leafThreshold: leafThreshold}
}

func (s *Session) Initiate() Message {
	return Message{
		Ranges: s.splitRange(0, len(s.items), Bound{Infinity: true}),
	}
}

func (s *Session) Reconcile(incoming Message) Result {
	var outRanges []Range
	var have, need []envelope.OpHash

	lowerIdx := 0
	for _, r := range incoming.Ranges {
		upperIdx := s.findUpperIdx(lowerIdx, r.Upper)
		localSlice := s.items[lowerIdx:upperIdx]

		switch r.Mode {
		case ModeSkip:

		case ModeFingerprint:
			localFP := ComputeFingerprint(localSlice)
			if localFP == r.Fingerprint {
				outRanges = appendSkip(outRanges, r.Upper)
			} else if len(localSlice) <= s.leafThreshold {
				ids := make([]envelope.OpHash, len(localSlice))
				for i, it := range localSlice {
					ids[i] = it.Hash
				}
				outRanges = append(outRanges, Range{
					Upper: r.Upper,
					Mode:  ModeIDList,
					IDs:   ids,
				})
			} else {
				outRanges = append(outRanges, s.splitRange(lowerIdx, upperIdx, r.Upper)...)
			}

		case ModeIDList:
			remoteSet := make(map[envelope.OpHash]struct{}, len(r.IDs))
			for _, id := range r.IDs {
				remoteSet[id] = struct{}{}
			}
			localSet := make(map[envelope.OpHash]struct{}, len(localSlice))
			for _, it := range localSlice {
				localSet[it.Hash] = struct{}{}
				if _, ok := remoteSet[it.Hash]; !ok {
					have = append(have, it.Hash)
				}
			}
			for _, id := range r.IDs {
				if _, ok := localSet[id]; !ok {
					need = append(need, id)
				}
			}
			outRanges = appendSkip(outRanges, r.Upper)
		}

		lowerIdx = upperIdx
	}

	done := true
	for _, r := range outRanges {
		if r.Mode != ModeSkip {
			done = false
			break
		}
	}
	if done {
		return Result{Have: have, Need: need, Done: true}
	}
	return Result{
		Reply: &Message{Ranges: outRanges},
		Have:  have,
		Need:  need,
		Done:  false,
	}
}

func (s *Session) splitRange(lo, hi int, upper Bound) []Range {
	n := hi - lo
	if n <= s.leafThreshold {
		ids := make([]envelope.OpHash, n)
		for i := 0; i < n; i++ {
			ids[i] = s.items[lo+i].Hash
		}
		return []Range{{Upper: upper, Mode: ModeIDList, IDs: ids}}
	}

	buckets := s.fanout
	if buckets > n {
		buckets = n
	}
	ranges := make([]Range, 0, buckets)
	prev := lo
	for b := 1; b <= buckets; b++ {
		next := lo + (n*b)/buckets
		if next <= prev {
			continue
		}
		var bound Bound
		if b == buckets || next >= hi {
			bound = upper
		} else {
			it := s.items[next]
			bound = Bound{Timestamp: it.Timestamp, Hash: it.Hash}
		}
		ranges = append(ranges, Range{
			Upper:       bound,
			Mode:        ModeFingerprint,
			Fingerprint: ComputeFingerprint(s.items[prev:next]),
		})
		prev = next
	}
	return ranges
}

func (s *Session) findUpperIdx(start int, upper Bound) int {
	if upper.Infinity {
		return len(s.items)
	}
	n := len(s.items) - start
	offset := sort.Search(n, func(i int) bool {
		return CompareItemBound(s.items[start+i], upper) >= 0
	})
	return start + offset
}

func appendSkip(ranges []Range, upper Bound) []Range {
	if len(ranges) > 0 && ranges[len(ranges)-1].Mode == ModeSkip {
		ranges[len(ranges)-1].Upper = upper
		return ranges
	}
	return append(ranges, Range{Upper: upper, Mode: ModeSkip})
}

func (m Message) Encode() []byte {
	var buf []byte
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(m.Ranges)))
	for _, r := range m.Ranges {
		if r.Upper.Infinity {
			buf = append(buf, 1)
		} else {
			buf = append(buf, 0)
			buf = binary.BigEndian.AppendUint64(buf, uint64(r.Upper.Timestamp))
			buf = append(buf, r.Upper.Hash[:]...)
		}
		buf = append(buf, r.Mode)
		switch r.Mode {
		case ModeFingerprint:
			buf = append(buf, r.Fingerprint[:]...)
		case ModeIDList:
			buf = binary.BigEndian.AppendUint32(buf, uint32(len(r.IDs)))
			for _, id := range r.IDs {
				buf = append(buf, id[:]...)
			}
		}
	}
	return buf
}

func DecodeMessage(raw []byte) (Message, error) {
	if len(raw) < 4 {
		return Message{}, ErrMalformedMessage
	}
	count := int(binary.BigEndian.Uint32(raw[0:4]))
	pos := 4
	if count < 0 || count > MaxDecodedRanges || count > (len(raw)-pos)/2 {
		return Message{}, ErrMalformedMessage
	}
	ranges := make([]Range, 0, count)
	for i := 0; i < count; i++ {
		if pos >= len(raw) {
			return Message{}, ErrMalformedMessage
		}
		var r Range
		if raw[pos] == 1 {
			r.Upper.Infinity = true
			pos++
		} else {
			pos++
			if len(raw)-pos < 40 {
				return Message{}, ErrMalformedMessage
			}
			r.Upper.Timestamp = int64(binary.BigEndian.Uint64(raw[pos : pos+8]))
			pos += 8
			copy(r.Upper.Hash[:], raw[pos:pos+32])
			pos += 32
		}
		if pos >= len(raw) {
			return Message{}, ErrMalformedMessage
		}
		r.Mode = raw[pos]
		pos++
		switch r.Mode {
		case ModeSkip:
		case ModeFingerprint:
			if len(raw)-pos < FingerprintSize {
				return Message{}, ErrMalformedMessage
			}
			copy(r.Fingerprint[:], raw[pos:pos+FingerprintSize])
			pos += FingerprintSize
		case ModeIDList:
			if len(raw)-pos < 4 {
				return Message{}, ErrMalformedMessage
			}
			n := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
			pos += 4
			if n < 0 || n > MaxDecodedIDs || n > (len(raw)-pos)/32 {
				return Message{}, ErrMalformedMessage
			}
			r.IDs = make([]envelope.OpHash, n)
			for j := 0; j < n; j++ {
				copy(r.IDs[j][:], raw[pos:pos+32])
				pos += 32
			}
		default:
			return Message{}, ErrMalformedMessage
		}
		ranges = append(ranges, r)
	}
	if pos != len(raw) {
		return Message{}, ErrMalformedMessage
	}
	return Message{Ranges: ranges}, nil
}
