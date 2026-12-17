package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Aloeidae/ton-sync/pkg/acl"
	"github.com/Aloeidae/ton-sync/pkg/bridge"
	"github.com/Aloeidae/ton-sync/pkg/envelope"
	"github.com/Aloeidae/ton-sync/pkg/snapshot"
	"github.com/Aloeidae/ton-sync/pkg/store"
	"github.com/Aloeidae/ton-sync/pkg/transport"
	"github.com/xssnick/tonutils-go/address"
	"github.com/xssnick/tonutils-go/liteclient"
	"github.com/xssnick/tonutils-go/ton"
)

const (
	mainnetGlobalConfigURL = "https://ton.org/global.config.json"
	testnetGlobalConfigURL = "https://ton.org/testnet-global.config.json"
)

type peerSpec struct {
	Addr   string
	PubKey ed25519.PublicKey
}

func parsePeers(raw string) ([]peerSpec, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]peerSpec, 0, len(parts))
	for _, item := range parts {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		at := strings.LastIndex(item, "@")
		if at <= 0 || at == len(item)-1 {
			return nil, fmt.Errorf("invalid peer %q: expected host:port@64hexPubKey", item)
		}
		addr := item[:at]
		pubHex := item[at+1:]
		pubBytes, err := hex.DecodeString(pubHex)
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid pubkey in peer %q: must be 32-byte hex", item)
		}
		out = append(out, peerSpec{Addr: addr, PubKey: ed25519.PublicKey(pubBytes)})
	}
	return out, nil
}

func loadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	if raw, err := os.ReadFile(path); err == nil {
		seed, decErr := hex.DecodeString(strings.TrimSpace(string(raw)))
		if decErr != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("invalid key file %s: expected 32-byte hex seed", path)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		return nil, err
	}
	return priv, nil
}

func connectTONACL(ctx context.Context, contractAddr, network, globalConfig string) (acl.Provider, func(), error) {
	addr, err := address.ParseAddr(contractAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("parse -acl-contract: %w", err)
	}

	cfgURL := globalConfig
	if cfgURL == "" {
		switch strings.ToLower(network) {
		case "mainnet":
			cfgURL = mainnetGlobalConfigURL
		case "testnet", "":
			cfgURL = testnetGlobalConfigURL
		default:
			return nil, nil, fmt.Errorf("unsupported -network %q (use testnet or mainnet)", network)
		}
	}

	var cfg *liteclient.GlobalConfig
	if strings.HasPrefix(cfgURL, "http://") || strings.HasPrefix(cfgURL, "https://") {
		cfg, err = liteclient.GetConfigFromUrl(ctx, cfgURL)
	} else {
		cfg, err = liteclient.GetConfigFromFile(cfgURL)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("load TON global config %s: %w", cfgURL, err)
	}

	pool := liteclient.NewConnectionPool()
	if err := pool.AddConnectionsFromConfig(ctx, cfg); err != nil {
		return nil, nil, fmt.Errorf("connect liteserver pool: %w", err)
	}
	api := ton.NewAPIClient(pool, ton.ProofCheckPolicyFast).WithRetry()
	return acl.NewTONContractACL(api, addr), pool.Stop, nil
}

func main() {
	adnlAddr := flag.String("adnl", "127.0.0.1:0", "ADNL UDP listen address")
	wsAddr := flag.String("ws", "127.0.0.1:8765", "JSON-RPC 2.0 WebSocket bridge address")
	httpAddr := flag.String("http", "127.0.0.1:8402", "Pinning HTTP API address (put ton-http402-proxy in front for paid seeding)")
	dataDir := flag.String("data", ".ton-sync-data", "Directory for WAL, node key, and TON Storage Bag snapshots")
	keyFile := flag.String("key", "", "Path to persistent Ed25519 node key (defaults to <data>/node.key)")
	domain := flag.String("domain", "directory.ton", "Collection .ton domain")
	name := flag.String("collection", "relays", "Collection name")
	openMode := flag.Bool("open", true, "Allow open writers (with revocation) when using local MemoryACL")
	aclContract := flag.String("acl-contract", "", "On-chain SyncACL contract address (enables live TON liteserver verification)")
	network := flag.String("network", "testnet", "TON network for -acl-contract (testnet or mainnet)")
	globalConfig := flag.String("global-config", "", "Custom TON global.config.json URL or local file path")
	peersFlag := flag.String("peers", "", "Comma-separated static peers as host:port@64hexPubKey")
	syncInterval := flag.Duration("sync-interval", 5*time.Second, "Anti-entropy RBSR sync interval with connected peers")
	drainInterval := flag.Duration("drain-interval", 5*time.Second, "Quarantine DrainPending interval")
	flag.Parse()

	keyPath := *keyFile
	if keyPath == "" {
		keyPath = filepath.Join(*dataDir, "node.key")
	}
	priv, err := loadOrCreateKey(keyPath)
	if err != nil {
		log.Fatalf("load node key: %v", err)
	}

	peers, err := parsePeers(*peersFlag)
	if err != nil {
		log.Fatalf("parse -peers: %v", err)
	}

	runCtx, stopRun := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopRun()

	var aclProvider acl.Provider
	aclLabel := "memory"
	if *aclContract != "" {
		var stopPool func()
		aclProvider, stopPool, err = connectTONACL(runCtx, *aclContract, *network, *globalConfig)
		if err != nil {
			log.Fatalf("init TON ACL: %v", err)
		}
		defer stopPool()
		aclLabel = fmt.Sprintf("onchain:%s(%s)", *aclContract, *network)
	} else {
		mode := acl.ModeWhitelist
		if *openMode {
			mode = acl.ModeOpenWithRevocation
		}
		aclProvider = acl.NewMemoryACL(mode, 1)
	}

	col := envelope.DeriveCollectionID(*domain, *name)
	st := store.New(col, aclProvider)
	walPath := filepath.Join(*dataDir, "ops.wal")
	replayed, err := st.AttachWAL(runCtx, walPath)
	if err != nil {
		log.Fatalf("attach WAL %s: %v", walPath, err)
	}
	defer st.Close()

	node, err := transport.NewNode(priv, *adnlAddr)
	if err != nil {
		log.Fatalf("start adnl node: %v", err)
	}
	defer node.Close()
	node.RegisterStore(st)

	connectedPeers := make([]*transport.RemotePeer, 0, len(peers))
	for _, p := range peers {
		rp, err := node.ConnectPeer(p.Addr, p.PubKey)
		if err != nil {
			log.Printf("connect peer %s failed: %v", p.Addr, err)
			continue
		}
		connectedPeers = append(connectedPeers, rp)
	}

	wsBridge := bridge.NewServer()
	wsBridge.RegisterStore(st)
	wsBridge.SetOnPublish(func(op envelope.VerifiedOp) {
		node.BroadcastOp(context.Background(), op)
	})
	node.SetOnOp(func(op envelope.VerifiedOp) {
		wsBridge.BroadcastRemoteOp(op)
	})

	pinSvc, err := snapshot.NewService(filepath.Join(*dataDir, "bags"))
	if err != nil {
		log.Fatalf("init snapshot service: %v", err)
	}

	if *syncInterval > 0 && len(connectedPeers) > 0 {
		go func() {
			ticker := time.NewTicker(*syncInterval)
			defer ticker.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-ticker.C:
					for _, rp := range connectedPeers {
						sCtx, cancel := context.WithTimeout(runCtx, 10*time.Second)
						pulled, pushed, err := node.SyncWithPeer(sCtx, rp, col)
						cancel()
						if err == nil && (pulled > 0 || pushed > 0) {
							log.Printf("synced peer %s: pulled=%d pushed=%d", rp.Addr, pulled, pushed)
						}
					}
				}
			}
		}()
	}

	if *drainInterval > 0 {
		go func() {
			ticker := time.NewTicker(*drainInterval)
			defer ticker.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-ticker.C:
					if st.PendingCount() > 0 {
						accepted, dropped := st.DrainPending(runCtx)
						if accepted > 0 || dropped > 0 {
							log.Printf("drained quarantine: accepted=%d dropped=%d", accepted, dropped)
						}
					}
				}
			}
		}()
	}

	wsSrv := &http.Server{Addr: *wsAddr, Handler: wsBridge}
	httpSrv := &http.Server{Addr: *httpAddr, Handler: pinSvc}

	go func() {
		if err := wsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("ws bridge: %v", err)
		}
	}()
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("pin http: %v", err)
		}
	}()

	log.Printf("ton-syncd started | collection=%s (%s/%s) | acl=%s | wal_replayed=%d", col.Hex(), *domain, *name, aclLabel, replayed)
	log.Printf("  ADNL: %s | PubKey: %s | Peers: %d", node.Addr(), hex.EncodeToString(node.PubKey()), len(connectedPeers))
	log.Printf("  WS Bridge: ws://%s | Pin HTTP (402 upstream): http://%s", *wsAddr, *httpAddr)

	<-runCtx.Done()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = wsSrv.Shutdown(ctx)
	_ = httpSrv.Shutdown(ctx)
}
