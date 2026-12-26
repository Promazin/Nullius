package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"go.uber.org/zap"

	"github.com/promazin/nullius/oracle/internal/ingester"
	"github.com/promazin/nullius/oracle/internal/issuer"
	"github.com/promazin/nullius/oracle/internal/prover"
	"github.com/promazin/nullius/oracle/internal/publisher"
	"github.com/promazin/nullius/oracle/internal/smt"
	"github.com/promazin/nullius/oracle/internal/stellar"
)

func main() {
	mode := flag.String("mode", envOr("NULLIUS_MODE", "coordinator"), "service mode: coordinator | signer")
	flag.Parse()

	log, _ := zap.NewProduction()
	defer log.Sync()

	port := envOr("PORT", "8090")
	refreshInterval := parseDuration(envOr("LIST_REFRESH_INTERVAL", "24h"))
	publishThreshold := 3

	tree := smt.New()
	ing := ingester.New(log)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go ing.Run(ctx, refreshInterval)

	r := chi.NewRouter()
	r.Use(chimiddleware.RequestID)
	r.Use(chimiddleware.RealIP)
	r.Use(chimiddleware.Logger)
	r.Use(chimiddleware.Recoverer)
	r.Use(chimiddleware.Timeout(30 * time.Second))
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins: []string{"*"},
		AllowedMethods: []string{"GET", "POST", "OPTIONS"},
		AllowedHeaders: []string{"Content-Type"},
	}))

	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok","service":"nullius-oracle","mode":"` + *mode + `"}`))
	})

	if *mode == "signer" {
		seedHex := envOr("SIGNER_SEED_SECRET", "")
		seed, err := stellar.DecodeStrKey(stellar.VersionByteSeed, seedHex)
		if err != nil {
			log.Fatal("SIGNER_SEED_SECRET (S...) required in signer mode", zap.Error(err))
		}
		signerSrv := publisher.NewSignerServer(log, tree, seed)
		log.Info("running in signer mode", zap.String("address", signerSrv.Address()))

		go func() {
			for entries := range ing.UpdateCh {
				newTree := smt.New()
				for _, e := range entries {
					_ = newTree.Insert(e.CanonicalHash)
				}
				signerSrv.UpdateTree(newTree)
			}
		}()

		r.Post("/sign", signerSrv.HandleSign)
	} else {
		signerConfigs := []publisher.SignerConfig{
			{URL: envOr("SIGNER_1_URL", ""), StellarAddress: envOr("SIGNER_1_ADDRESS", "")},
			{URL: envOr("SIGNER_2_URL", ""), StellarAddress: envOr("SIGNER_2_ADDRESS", "")},
			{URL: envOr("SIGNER_3_URL", ""), StellarAddress: envOr("SIGNER_3_ADDRESS", "")},
			{URL: envOr("SIGNER_4_URL", ""), StellarAddress: envOr("SIGNER_4_ADDRESS", "")},
			{URL: envOr("SIGNER_5_URL", ""), StellarAddress: envOr("SIGNER_5_ADDRESS", "")},
		}
		pub := publisher.New(log, signerConfigs, publishThreshold)

		var stellarClient *stellar.Client
		if os.Getenv("SANCTIONS_ORACLE_CONTRACT_ID") != "" {
			var err error
			stellarClient, err = stellar.New(log)
			if err != nil {
				log.Warn("stellar client disabled", zap.Error(err))
			}
		}

		var currentListVersion uint64 = 0
		proverServer := prover.NewServer(log, tree, currentListVersion)

		go func() {
			for entries := range ing.UpdateCh {
				newTree := smt.New()
				for _, e := range entries {
					if err := newTree.Insert(e.CanonicalHash); err != nil {
						log.Error("SMT insert failed", zap.Error(err), zap.String("hash", e.CanonicalHash))
					}
				}
				newRoot := newTree.Root()
				currentListVersion++

				agreedSigners, err := pub.ProposeRoot(ctx, newRoot, currentListVersion)
				if err != nil {
					log.Error("failed to reach signer threshold", zap.Error(err))
				} else if stellarClient != nil {
					if _, err := stellarClient.UpdateRoot(ctx, newRoot, currentListVersion, agreedSigners); err != nil {
						log.Error("on-chain root update failed", zap.Error(err))
					}
				}

				proverServer.UpdateTree(newTree, currentListVersion)
			}
		}()

		r.Get("/root", proverServer.HandleRoot)
		r.Post("/prove", proverServer.HandleProve)

		// Mount SEP-12 issuer reference adapter (uses ISSUER_SK_HEX or dev key 7)
		skHex := envOr("ISSUER_SK_HEX", "07")
		skBytes, _ := hex.DecodeString(skHex)
		sk := new(big.Int).SetBytes(skBytes)
		if sk.Sign() <= 0 {
			sk = big.NewInt(7)
		}
		issuerSrv, err := issuer.NewServer(log, sk, 1, 0)
		if err != nil {
			log.Fatal("failed to start SEP-12 issuer adapter", zap.Error(err))
		}
		r.Get("/issuer/root", issuerSrv.HandleIssuerRoot)
		r.Post("/sep12/issue", issuerSrv.HandleIssue)
	}

	srv := &http.Server{
		Addr:         fmt.Sprintf(":%s", port),
		Handler:      r,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		log.Info("Nullius oracle starting", zap.String("port", port), zap.String("mode", *mode))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal("server error", zap.Error(err))
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutCancel()
	_ = srv.Shutdown(shutCtx)
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func parseDuration(s string) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil {
		return 24 * time.Hour
	}
	return d
}
