package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Aloeidae/ton-sync/pkg/acl"
	"github.com/Aloeidae/ton-sync/pkg/bridge"
	"github.com/Aloeidae/ton-sync/pkg/envelope"
	"github.com/Aloeidae/ton-sync/pkg/snapshot"
	"github.com/Aloeidae/ton-sync/pkg/store"
	"github.com/Aloeidae/ton-sync/pkg/transport"
)

func main() {
	adnlAddr := flag.String("adnl", "127.0.0.1:0", "ADNL UDP listen address")
	wsAddr := flag.String("ws", "127.0.0.1:8765", "JSON-RPC 2.0 WebSocket bridge address")
	httpAddr := flag.String("http", "127.0.0.1:8402", "Pinning HTTP API address (put ton-http402-proxy in front for paid seeding)")
	dataDir := flag.String("data", ".ton-sync-data", "Directory for TON Storage Bag snapshots")
	domain := flag.String("domain", "directory.ton", "Collection .ton domain")
	name := flag.String("collection", "relays", "Collection name")
	openMode := flag.Bool("open", true, "Allow open writers (with revocation) in local ACL")
	flag.Parse()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatalf("generate key: %v", err)
	}

	col := envelope.DeriveCollectionID(*domain, *name)
	mode := acl.ModeWhitelist
	if *openMode {
		mode = acl.ModeOpenWithRevocation
	}
	memACL := acl.NewMemoryACL(mode, 1)
	st := store.New(col, memACL)

	node, err := transport.NewNode(priv, *adnlAddr)
	if err != nil {
		log.Fatalf("start adnl node: %v", err)
	}
	defer node.Close()
	node.RegisterStore(st)

	wsBridge := bridge.NewServer()
	wsBridge.RegisterStore(st)
	wsBridge.SetOnPublish(func(op envelope.VerifiedOp) {
		node.BroadcastOp(context.Background(), op)
	})
	node.SetOnOp(func(op envelope.VerifiedOp) {
		wsBridge.BroadcastRemoteOp(op)
	})

	pinSvc, err := snapshot.NewService(*dataDir)
	if err != nil {
		log.Fatalf("init snapshot service: %v", err)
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

	log.Printf("ton-syncd started | collection=%s (%s/%s)", col.Hex(), *domain, *name)
	log.Printf("  ADNL: %s | PubKey: %s", node.Addr(), hex.EncodeToString(node.PubKey()))
	log.Printf("  WS Bridge: ws://%s | Pin HTTP (402 upstream): http://%s", *wsAddr, *httpAddr)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = wsSrv.Shutdown(ctx)
	_ = httpSrv.Shutdown(ctx)
}
