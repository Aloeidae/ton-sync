package bridge

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sync"

	"github.com/Aloeidae/ton-sync/pkg/envelope"
	"github.com/Aloeidae/ton-sync/pkg/store"
	"github.com/gorilla/websocket"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcNotification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type subscribeParams struct {
	Collection string `json:"collection"`
	ClientID   string `json:"clientId,omitempty"`
}

type publishParams struct {
	Collection string `json:"collection"`
	OpBase64   string `json:"opBase64"`
	MsgID      string `json:"msgId,omitempty"`
}

type reconcileParams struct {
	Collection string   `json:"collection"`
	HaveHashes []string `json:"haveHashes,omitempty"`
}

type clientConn struct {
	ws   *websocket.Conn
	mu   sync.Mutex
	subs map[envelope.CollectionID]bool
}

func (c *clientConn) writeJSON(v any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ws.WriteJSON(v)
}

// Server exposes tonutils-bridge-compatible JSON-RPC 2.0 WebSocket methods for .ton sites.
type Server struct {
	upgrader  websocket.Upgrader
	mu        sync.RWMutex
	stores    map[envelope.CollectionID]*store.Store
	clients   map[*clientConn]struct{}
	onPublish func(envelope.VerifiedOp)
}

func NewServer() *Server {
	return &Server{
		upgrader: websocket.Upgrader{
			CheckOrigin: func(*http.Request) bool { return true },
		},
		stores:  make(map[envelope.CollectionID]*store.Store),
		clients: make(map[*clientConn]struct{}),
	}
}

func (s *Server) RegisterStore(st *store.Store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stores[st.Collection()] = st
}

func (s *Server) SetOnPublish(fn func(envelope.VerifiedOp)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onPublish = fn
}

func (s *Server) BroadcastRemoteOp(op envelope.VerifiedOp) {
	s.broadcast(op, nil, "")
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ws, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	cc := &clientConn{
		ws:   ws,
		subs: make(map[envelope.CollectionID]bool),
	}
	s.mu.Lock()
	s.clients[cc] = struct{}{}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.clients, cc)
		s.mu.Unlock()
		_ = ws.Close()
	}()

	for {
		var req rpcRequest
		if err := ws.ReadJSON(&req); err != nil {
			return
		}
		resp := s.dispatch(r.Context(), cc, req)
		if err := cc.writeJSON(resp); err != nil {
			return
		}
	}
}

func (s *Server) dispatch(ctx context.Context, cc *clientConn, req rpcRequest) rpcResponse {
	switch req.Method {
	case "ton_sync_subscribe":
		var p subscribeParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp(req.ID, -32602, "invalid params")
		}
		col, err := parseCollectionHex(p.Collection)
		if err != nil {
			return errResp(req.ID, -32602, err.Error())
		}
		st, ok := s.getStore(col)
		if !ok {
			return errResp(req.ID, -32004, "collection not found")
		}
		s.mu.Lock()
		cc.subs[col] = true
		peers := s.subscriberCountLocked(col)
		s.mu.Unlock()

		root := st.StateRoot()
		return okResp(req.ID, map[string]any{
			"subscribed": true,
			"collection": col.Hex(),
			"opCount":    st.Count(),
			"stateRoot":  hex.EncodeToString(root[:]),
			"peerCount":  peers,
		})

	case "ton_sync_publish":
		var p publishParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp(req.ID, -32602, "invalid params")
		}
		col, err := parseCollectionHex(p.Collection)
		if err != nil {
			return errResp(req.ID, -32602, err.Error())
		}
		st, ok := s.getStore(col)
		if !ok {
			return errResp(req.ID, -32004, "collection not found")
		}
		raw, err := base64.StdEncoding.DecodeString(p.OpBase64)
		if err != nil {
			return errResp(req.ID, -32602, "invalid base64 op")
		}
		op, err := envelope.ParseAndVerify(raw)
		if err != nil {
			return errResp(req.ID, -32001, err.Error())
		}
		status, err := st.Ingest(ctx, op)
		if err != nil {
			return errResp(req.ID, -32003, err.Error())
		}

		delivered := 0
		if status == store.StatusAccepted {
			delivered = s.broadcast(op, cc, p.MsgID)
			s.mu.RLock()
			hook := s.onPublish
			s.mu.RUnlock()
			if hook != nil {
				hook(op)
			}
		}
		return okResp(req.ID, map[string]any{
			"accepted":    status == store.StatusAccepted,
			"duplicate":   status == store.StatusDuplicate,
			"quarantined": status == store.StatusQuarantined,
			"opHash":      op.Hash().Hex(),
			"deliveredTo": delivered,
		})

	case "ton_sync_reconcile":
		var p reconcileParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp(req.ID, -32602, "invalid params")
		}
		col, err := parseCollectionHex(p.Collection)
		if err != nil {
			return errResp(req.ID, -32602, err.Error())
		}
		st, ok := s.getStore(col)
		if !ok {
			return errResp(req.ID, -32004, "collection not found")
		}
		have := make(map[string]struct{}, len(p.HaveHashes))
		for _, h := range p.HaveHashes {
			have[h] = struct{}{}
		}
		all := st.AllOpsSorted()
		missing := make([]string, 0)
		for _, op := range all {
			if _, ok := have[op.Hash().Hex()]; !ok {
				missing = append(missing, base64.StdEncoding.EncodeToString(op.Raw()))
			}
		}
		root := st.StateRoot()
		return okResp(req.ID, map[string]any{
			"collection": col.Hex(),
			"missingOps": missing,
			"stateRoot":  hex.EncodeToString(root[:]),
			"opCount":    len(all),
		})

	default:
		return errResp(req.ID, -32601, "method not found")
	}
}

func (s *Server) broadcast(op envelope.VerifiedOp, skip *clientConn, msgID string) int {
	col := op.Envelope().Collection
	notif := rpcNotification{
		JSONRPC: "2.0",
		Method:  "ton_sync_op",
		Params: map[string]any{
			"collection": col.Hex(),
			"opHash":     op.Hash().Hex(),
			"opBase64":   base64.StdEncoding.EncodeToString(op.Raw()),
			"msgId":      msgID,
		},
	}

	s.mu.RLock()
	targets := make([]*clientConn, 0, len(s.clients))
	for cc := range s.clients {
		if cc == skip {
			continue
		}
		if cc.subs[col] {
			targets = append(targets, cc)
		}
	}
	s.mu.RUnlock()

	delivered := 0
	for _, cc := range targets {
		if err := cc.writeJSON(notif); err == nil {
			delivered++
		}
	}
	return delivered
}

func (s *Server) getStore(col envelope.CollectionID) (*store.Store, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.stores[col]
	return st, ok
}

func (s *Server) subscriberCountLocked(col envelope.CollectionID) int {
	n := 0
	for cc := range s.clients {
		if cc.subs[col] {
			n++
		}
	}
	return n
}

func parseCollectionHex(s string) (envelope.CollectionID, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return envelope.CollectionID{}, errors.New("collection must be 32-byte hex")
	}
	var out envelope.CollectionID
	copy(out[:], b)
	return out, nil
}

func okResp(id json.RawMessage, result any) rpcResponse {
	return rpcResponse{JSONRPC: "2.0", ID: id, Result: result}
}

func errResp(id json.RawMessage, code int, msg string) rpcResponse {
	return rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}}
}
