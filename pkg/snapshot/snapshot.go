package snapshot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Aloeidae/ton-sync/pkg/envelope"
)

const MaxSnapshotBytes = 16 << 20

type Record struct {
	Collection string `json:"collection"`
	BagID      string `json:"bagId"`
	StateRoot  string `json:"stateRoot"`
	Codec      uint8  `json:"codec"`
	SizeBytes  int    `json:"sizeBytes"`
	PinnedAt   int64  `json:"pinnedAt"`
	ExpiresAt  int64  `json:"expiresAt"`
}

// Service stores compacted Yjs V2+gzip snapshots on disk as immutable Bags for volunteer
// tonutils-storage seeding and exposes an HTTP API designed to run behind ton-http402-proxy.
type Service struct {
	dir     string
	mu      sync.RWMutex
	latest  map[string]Record
	mux     *http.ServeMux
}

func NewService(dataDir string) (*Service, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}
	s := &Service{
		dir:    dataDir,
		latest: make(map[string]Record),
		mux:    http.NewServeMux(),
	}
	s.mux.HandleFunc("/_health", s.handleHealth)
	s.mux.HandleFunc("/v1/pin", s.handlePin)
	s.mux.HandleFunc("/v1/snapshots/", s.handleSnapshot)
	if err := s.loadIndex(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Service) indexPath() string {
	return filepath.Join(s.dir, "index.json")
}

func (s *Service) loadIndex() error {
	raw, err := os.ReadFile(s.indexPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, &s.latest)
}

func (s *Service) saveIndexLocked() error {
	raw, err := json.Marshal(s.latest)
	if err != nil {
		return err
	}
	tmp := s.indexPath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.indexPath())
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-PAYMENT, X-Payment-Session")
	w.Header().Set("Access-Control-Expose-Headers", "PAYMENT-REQUIRED, X-Payment-Session, X-Ton-Bag-Id")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Service) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": "ton-sync-pin"})
}

type pinRequest struct {
	Collection     string `json:"collection"`
	StateRoot      string `json:"stateRoot"`
	Codec          uint8  `json:"codec"`
	SnapshotBase64 string `json:"snapshotBase64"`
	TTLHours       int    `json:"ttlHours,omitempty"`
}

func (s *Service) handlePin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	maxBody := int64(base64.StdEncoding.EncodedLen(MaxSnapshotBytes)) + 8192
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	if err != nil {
		http.Error(w, "read failed", http.StatusBadRequest)
		return
	}
	var req pinRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if len(req.Collection) != 64 {
		http.Error(w, "collection must be 32-byte hex", http.StatusBadRequest)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(req.SnapshotBase64)
	if err != nil || len(raw) == 0 || len(raw) > MaxSnapshotBytes {
		http.Error(w, "invalid snapshotBase64", http.StatusBadRequest)
		return
	}

	bagHash := sha256.Sum256(raw)
	bagID := envelope.BagID(bagHash).Hex()
	bagPath := filepath.Join(s.dir, bagID+".bag")
	if err := os.WriteFile(bagPath, raw, 0o644); err != nil {
		http.Error(w, "failed to persist bag", http.StatusInternalServerError)
		return
	}

	ttl := req.TTLHours
	if ttl <= 0 {
		ttl = 24
	}
	now := time.Now().Unix()
	rec := Record{
		Collection: strings.ToLower(req.Collection),
		BagID:      bagID,
		StateRoot:  req.StateRoot,
		Codec:      req.Codec,
		SizeBytes:  len(raw),
		PinnedAt:   now,
		ExpiresAt:  now + int64(ttl)*3600,
	}

	s.mu.Lock()
	s.latest[rec.Collection] = rec
	saveErr := s.saveIndexLocked()
	s.mu.Unlock()
	if saveErr != nil {
		http.Error(w, "failed to persist index", http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, rec)
}

func (s *Service) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	col := strings.ToLower(strings.TrimPrefix(r.URL.Path, "/v1/snapshots/"))
	s.mu.RLock()
	rec, ok := s.latest[col]
	s.mu.RUnlock()
	if !ok {
		http.Error(w, "snapshot not found", http.StatusNotFound)
		return
	}
	if r.URL.Query().Get("raw") == "1" {
		raw, err := os.ReadFile(filepath.Join(s.dir, rec.BagID+".bag"))
		if err != nil {
			http.Error(w, "bag missing", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Ton-Bag-Id", rec.BagID)
		_, _ = w.Write(raw)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// X402Challenge models the PAYMENT-REQUIRED header emitted by ton-http402-proxy.
type X402Challenge struct {
	X402Version int `json:"x402Version"`
	Accepts     []struct {
		Scheme            string `json:"scheme"`
		Network           string `json:"network"`
		Asset             string `json:"asset"`
		PayTo             string `json:"payTo"`
		MaxAmountRequired string `json:"maxAmountRequired"`
		Memo              string `json:"memo"`
		Resource          string `json:"resource"`
	} `json:"accepts"`
}

// PaymentCallback pays a ton-http402-proxy challenge and returns the base64 X-PAYMENT proof.
type PaymentCallback func(ctx context.Context, ch X402Challenge) (xPaymentHeader string, err error)

// PinClient posts snapshots to a free volunteer seeder or a ton-http402-proxy-gated seeder,
// automatically caching and reusing X-Payment-Session prepaid credit tokens.
type PinClient struct {
	baseURL      string
	httpClient   *http.Client
	mu           sync.Mutex
	sessionToken string
}

func NewPinClient(baseURL string) *PinClient {
	return &PinClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{Timeout: 15 * time.Second},
	}
}

func (c *PinClient) SessionToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessionToken
}

func (c *PinClient) Pin(ctx context.Context, col envelope.CollectionID, stateRoot [32]byte, codec envelope.CodecID, data []byte, pay PaymentCallback) (Record, error) {
	payload, err := json.Marshal(pinRequest{
		Collection:     col.Hex(),
		StateRoot:      hex.EncodeToString(stateRoot[:]),
		Codec:          uint8(codec),
		SnapshotBase64: base64.StdEncoding.EncodeToString(data),
		TTLHours:       24,
	})
	if err != nil {
		return Record{}, err
	}

	rec, challenge, err := c.doPin(ctx, payload, "")
	if err == nil {
		return rec, nil
	}
	if challenge == nil {
		return Record{}, err
	}
	if pay == nil {
		return Record{}, errors.New("402 payment required but no payment callback configured")
	}

	xPayment, err := pay(ctx, *challenge)
	if err != nil {
		return Record{}, fmt.Errorf("pay x402 challenge: %w", err)
	}
	rec, _, err = c.doPin(ctx, payload, xPayment)
	return rec, err
}

func (c *PinClient) doPin(ctx context.Context, payload []byte, xPayment string) (Record, *X402Challenge, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/pin", bytes.NewReader(payload))
	if err != nil {
		return Record{}, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := c.SessionToken(); tok != "" && xPayment == "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if xPayment != "" {
		req.Header.Set("X-PAYMENT", xPayment)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return Record{}, nil, err
	}
	defer resp.Body.Close()

	if tok := resp.Header.Get("X-Payment-Session"); tok != "" {
		c.mu.Lock()
		c.sessionToken = tok
		c.mu.Unlock()
	}

	if resp.StatusCode == http.StatusPaymentRequired {
		hdr := resp.Header.Get("PAYMENT-REQUIRED")
		raw, decErr := base64.StdEncoding.DecodeString(hdr)
		if decErr != nil {
			return Record{}, nil, fmt.Errorf("402 missing valid PAYMENT-REQUIRED header")
		}
		var ch X402Challenge
		if unErr := json.Unmarshal(raw, &ch); unErr != nil {
			return Record{}, nil, unErr
		}
		return Record{}, &ch, errors.New("payment required")
	}

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return Record{}, nil, fmt.Errorf("pin failed status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var rec Record
	if err := json.NewDecoder(resp.Body).Decode(&rec); err != nil {
		return Record{}, nil, err
	}
	return rec, nil, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
