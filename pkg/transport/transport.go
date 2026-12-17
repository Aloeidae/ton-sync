package transport

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Aloeidae/ton-sync/pkg/envelope"
	"github.com/Aloeidae/ton-sync/pkg/rbsr"
	"github.com/Aloeidae/ton-sync/pkg/store"
	"github.com/xssnick/tonutils-go/adnl"
	"github.com/xssnick/tonutils-go/adnl/rldp"
	"github.com/xssnick/tonutils-go/tl"
)

const (
	MaxADNLPayloadBytes  = 1100
	MaxRLDPTransferBytes = 4 << 20
	MaxFetchBatchHashes  = 32
	MaxDecodedHashList   = 65536
	DefaultQueryTimeout  = 5 * time.Second
)

const (
	MsgHeadAnnounce uint8 = 1
	MsgRBSRStep     uint8 = 2
	MsgFetchOps     uint8 = 3
	MsgPushOp       uint8 = 4
)

type WireRequest struct {
	Type       uint32 `tl:"int"`
	Collection []byte `tl:"bytes"`
	Data       []byte `tl:"bytes"`
}

type WireResponse struct {
	Status uint32 `tl:"int"`
	Data   []byte `tl:"bytes"`
}

func init() {
	tl.Register(WireRequest{}, "tonsync.wireRequest type:int collection:bytes data:bytes = tonsync.WireRequest")
	tl.Register(WireResponse{}, "tonsync.wireResponse status:int data:bytes = tonsync.WireResponse")
}

type RemotePeer struct {
	Addr   string
	PubKey ed25519.PublicKey
	peer   adnl.Peer
	rc     *rldp.RLDP
}

// Node runs a single tonutils-go ADNL Gateway with two-plane transport:
// ADNL Query for <=1100B control/gossip/RBSR and RLDP V2 for >1100B op batches.
type Node struct {
	priv   ed25519.PrivateKey
	pub    ed25519.PublicKey
	gate   *adnl.Gateway
	listen string

	mu     sync.RWMutex
	stores map[envelope.CollectionID]*store.Store
	peers  map[string]*RemotePeer
	onOp   func(envelope.VerifiedOp)
}

func NewNode(priv ed25519.PrivateKey, listenAddr string) (*Node, error) {
	pub := priv.Public().(ed25519.PublicKey)
	gate := adnl.NewGateway(priv)
	n := &Node{
		priv:   priv,
		pub:    pub,
		gate:   gate,
		listen: listenAddr,
		stores: make(map[envelope.CollectionID]*store.Store),
		peers:  make(map[string]*RemotePeer),
	}

	gate.SetConnectionHandler(func(client adnl.Peer) error {
		n.attachHandlers(client)
		return nil
	})

	if err := gate.StartServer(listenAddr); err != nil {
		return nil, fmt.Errorf("start adnl gateway: %w", err)
	}
	return n, nil
}

func (n *Node) Close() error {
	return n.gate.Close()
}

func (n *Node) PubKey() ed25519.PublicKey { return n.pub }

func (n *Node) Addr() string {
	return n.listen
}

func (n *Node) RegisterStore(st *store.Store) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.stores[st.Collection()] = st
}

func (n *Node) SetOnOp(fn func(envelope.VerifiedOp)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.onOp = fn
}

func (n *Node) ConnectPeer(addr string, pub ed25519.PublicKey) (*RemotePeer, error) {
	peer, err := n.gate.RegisterClient(addr, pub)
	if err != nil {
		return nil, fmt.Errorf("register adnl peer %s: %w", addr, err)
	}
	rc := n.attachHandlers(peer)

	rp := &RemotePeer{Addr: addr, PubKey: pub, peer: peer, rc: rc}
	n.mu.Lock()
	n.peers[string(pub)] = rp
	n.mu.Unlock()
	return rp, nil
}

func (n *Node) attachHandlers(peer adnl.Peer) *rldp.RLDP {
	peer.SetQueryHandler(func(msg *adnl.MessageQuery) error {
		req, ok := msg.Data.(WireRequest)
		if !ok {
			return nil
		}
		resp := n.handleRequest(context.Background(), req)
		return peer.Answer(context.Background(), msg.ID, resp)
	})

	rc := rldp.NewClientV2(peer)
	rc.SetMaxUnexpectedTransferSize(MaxRLDPTransferBytes)
	rc.SetOnQuery(func(transfer []byte, query *rldp.Query) error {
		req, ok := query.Data.(WireRequest)
		if !ok {
			return nil
		}
		resp := n.handleRequest(context.Background(), req)
		return rc.SendAnswer(context.Background(), query.MaxAnswerSize, query.Timeout, query.ID, transfer, resp)
	})
	return rc
}

func (n *Node) handleRequest(ctx context.Context, req WireRequest) WireResponse {
	if len(req.Collection) != 32 {
		return WireResponse{Status: 400}
	}
	var col envelope.CollectionID
	copy(col[:], req.Collection)

	n.mu.RLock()
	st, ok := n.stores[col]
	onOp := n.onOp
	n.mu.RUnlock()
	if !ok {
		return WireResponse{Status: 404}
	}

	switch uint8(req.Type) {
	case MsgPushOp:
		op, err := envelope.ParseAndVerify(req.Data)
		if err != nil {
			return WireResponse{Status: 400}
		}
		status, err := st.Ingest(ctx, op)
		if err != nil {
			return WireResponse{Status: 403}
		}
		if status == store.StatusAccepted && onOp != nil {
			onOp(op)
		}
		return WireResponse{Status: 200}

	case MsgRBSRStep:
		msg, err := rbsr.DecodeMessage(req.Data)
		if err != nil {
			return WireResponse{Status: 400}
		}
		sess := rbsr.NewSession(st.RBSRItems(), rbsr.DefaultFanout, rbsr.DefaultLeafThreshold)
		res := sess.Reconcile(msg)
		return WireResponse{Status: 200, Data: encodeRBSRReply(res)}

	case MsgFetchOps:
		hashes, err := decodeHashList(req.Data)
		if err != nil {
			return WireResponse{Status: 400}
		}
		var out []byte
		for _, h := range hashes {
			if op, found := st.Get(h); found {
				raw := op.Raw()
				out = binary.BigEndian.AppendUint32(out, uint32(len(raw)))
				out = append(out, raw...)
			}
		}
		return WireResponse{Status: 200, Data: out}

	default:
		return WireResponse{Status: 404}
	}
}

func (n *Node) sendRequest(ctx context.Context, rp *RemotePeer, req WireRequest) (WireResponse, error) {
	var resp WireResponse
	if len(req.Data) <= MaxADNLPayloadBytes && req.Type != uint32(MsgFetchOps) && req.Type != uint32(MsgRBSRStep) {
		err := rp.peer.Query(ctx, req, &resp)
		return resp, err
	}
	err := rp.rc.DoQuery(ctx, MaxRLDPTransferBytes, req, &resp)
	return resp, err
}

func (n *Node) PushOp(ctx context.Context, rp *RemotePeer, op envelope.VerifiedOp) error {
	col := op.Envelope().Collection
	resp, err := n.sendRequest(ctx, rp, WireRequest{
		Type:       uint32(MsgPushOp),
		Collection: col[:],
		Data:       op.Raw(),
	})
	if err != nil {
		return err
	}
	if resp.Status != 200 {
		return fmt.Errorf("peer rejected op: status %d", resp.Status)
	}
	return nil
}

func (n *Node) BroadcastOp(ctx context.Context, op envelope.VerifiedOp) int {
	n.mu.RLock()
	peers := make([]*RemotePeer, 0, len(n.peers))
	for _, rp := range n.peers {
		peers = append(peers, rp)
	}
	n.mu.RUnlock()

	delivered := 0
	for _, rp := range peers {
		qCtx, cancel := context.WithTimeout(ctx, DefaultQueryTimeout)
		if err := n.PushOp(qCtx, rp, op); err == nil {
			delivered++
		}
		cancel()
	}
	return delivered
}

// SyncWithPeer runs RBSR catch-up over ADNL Query, then fetches missing ops in one RLDP V2 batch.
func (n *Node) SyncWithPeer(ctx context.Context, rp *RemotePeer, col envelope.CollectionID) (pulled int, pushed int, err error) {
	n.mu.RLock()
	st, ok := n.stores[col]
	onOp := n.onOp
	n.mu.RUnlock()
	if !ok {
		return 0, 0, errors.New("collection not registered")
	}

	sess := rbsr.NewSession(st.RBSRItems(), rbsr.DefaultFanout, rbsr.DefaultLeafThreshold)
	msg := sess.Initiate()

	needSet := make(map[envelope.OpHash]struct{})
	haveSet := make(map[envelope.OpHash]struct{})

	for round := 0; round < 16; round++ {
		resp, err := n.sendRequest(ctx, rp, WireRequest{
			Type:       uint32(MsgRBSRStep),
			Collection: col[:],
			Data:       msg.Encode(),
		})
		if err != nil {
			return 0, 0, fmt.Errorf("rbsr round %d: %w", round, err)
		}
		if resp.Status != 200 {
			return 0, 0, fmt.Errorf("rbsr round %d status %d", round, resp.Status)
		}

		remoteHave, remoteNeed, replyMsg, done, err := decodeRBSRReply(resp.Data)
		if err != nil {
			return 0, 0, err
		}
		for _, h := range remoteHave {
			needSet[h] = struct{}{}
		}
		for _, h := range remoteNeed {
			haveSet[h] = struct{}{}
		}
		if done || replyMsg == nil {
			break
		}

		localRes := sess.Reconcile(*replyMsg)
		for _, h := range localRes.Need {
			needSet[h] = struct{}{}
		}
		for _, h := range localRes.Have {
			haveSet[h] = struct{}{}
		}
		if localRes.Done || localRes.Reply == nil {
			break
		}
		msg = *localRes.Reply
	}

	if len(needSet) > 0 {
		hashes := make([]envelope.OpHash, 0, len(needSet))
		for h := range needSet {
			hashes = append(hashes, h)
		}
		for start := 0; start < len(hashes); start += MaxFetchBatchHashes {
			end := start + MaxFetchBatchHashes
			if end > len(hashes) {
				end = len(hashes)
			}
			resp, err := n.sendRequest(ctx, rp, WireRequest{
				Type:       uint32(MsgFetchOps),
				Collection: col[:],
				Data:       encodeHashList(hashes[start:end]),
			})
			if err != nil {
				return pulled, pushed, fmt.Errorf("fetch ops: %w", err)
			}
			ops, err := decodeRawOpBatch(resp.Data)
			if err != nil {
				return pulled, pushed, err
			}
			for _, raw := range ops {
				op, err := envelope.ParseAndVerify(raw)
				if err != nil {
					continue
				}
				status, err := st.Ingest(ctx, op)
				if err == nil && status == store.StatusAccepted {
					pulled++
					if onOp != nil {
						onOp(op)
					}
				}
			}
		}
	}

	for h := range haveSet {
		if op, found := st.Get(h); found {
			if err := n.PushOp(ctx, rp, op); err == nil {
				pushed++
			}
		}
	}
	return pulled, pushed, nil
}

func encodeHashList(hashes []envelope.OpHash) []byte {
	buf := make([]byte, 0, 4+len(hashes)*32)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(hashes)))
	for _, h := range hashes {
		buf = append(buf, h[:]...)
	}
	return buf
}

func decodeHashList(raw []byte) ([]envelope.OpHash, error) {
	if len(raw) < 4 {
		return nil, errors.New("truncated hash list")
	}
	n := int(binary.BigEndian.Uint32(raw[0:4]))
	if n < 0 || n > MaxDecodedHashList || n > (len(raw)-4)/32 {
		return nil, errors.New("invalid hash list length")
	}
	pos := 4
	out := make([]envelope.OpHash, 0, n)
	for i := 0; i < n; i++ {
		var h envelope.OpHash
		copy(h[:], raw[pos:pos+32])
		out = append(out, h)
		pos += 32
	}
	if pos != len(raw) {
		return nil, errors.New("trailing bytes in hash list")
	}
	return out, nil
}

func decodeRawOpBatch(raw []byte) ([][]byte, error) {
	var out [][]byte
	pos := 0
	for pos < len(raw) {
		if pos+4 > len(raw) {
			return nil, errors.New("truncated op batch")
		}
		n := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
		pos += 4
		if pos+n > len(raw) {
			return nil, errors.New("truncated op entry")
		}
		out = append(out, raw[pos:pos+n])
		pos += n
	}
	return out, nil
}

func encodeRBSRReply(res rbsr.Result) []byte {
	var buf []byte
	if res.Done {
		buf = append(buf, 1)
	} else {
		buf = append(buf, 0)
	}
	haveBytes := encodeHashList(res.Have)
	needBytes := encodeHashList(res.Need)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(haveBytes)))
	buf = append(buf, haveBytes...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(needBytes)))
	buf = append(buf, needBytes...)
	if res.Reply != nil {
		rb := res.Reply.Encode()
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(rb)))
		buf = append(buf, rb...)
	} else {
		buf = binary.BigEndian.AppendUint32(buf, 0)
	}
	return buf
}

func decodeRBSRReply(raw []byte) (have, need []envelope.OpHash, reply *rbsr.Message, done bool, err error) {
	if len(raw) < 1+4 {
		return nil, nil, nil, false, errors.New("truncated rbsr reply")
	}
	done = raw[0] == 1
	pos := 1

	haveLen := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
	pos += 4
	if pos+haveLen+4 > len(raw) {
		return nil, nil, nil, false, errors.New("truncated rbsr have")
	}
	have, err = decodeHashList(raw[pos : pos+haveLen])
	if err != nil {
		return nil, nil, nil, false, err
	}
	pos += haveLen

	needLen := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
	pos += 4
	if pos+needLen+4 > len(raw) {
		return nil, nil, nil, false, errors.New("truncated rbsr need")
	}
	need, err = decodeHashList(raw[pos : pos+needLen])
	if err != nil {
		return nil, nil, nil, false, err
	}
	pos += needLen

	repLen := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
	pos += 4
	if pos+repLen > len(raw) {
		return nil, nil, nil, false, errors.New("truncated rbsr msg")
	}
	if repLen > 0 {
		m, err := rbsr.DecodeMessage(raw[pos : pos+repLen])
		if err != nil {
			return nil, nil, nil, false, err
		}
		reply = &m
	}
	return have, need, reply, done, nil
}
