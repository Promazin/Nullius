package main

import (
	"context"
	"fmt"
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
	"github.com/promazin/nullius/oracle/internal/prover"
	"github.com/promazin/nullius/oracle/internal/publisher"
	"github.com/promazin/nullius/oracle/internal/smt"
)

func main() {
	log, _ := zap.NewProduction()
	defer log.Sync()

	port := envOr("PORT", "8090")
	refreshInterval := parseDuration(envOr("LIST_REFRESH_INTERVAL", "24h"))
	publishThreshold := 3

	// ── Oracle committee signers ──────────────────────────────────────────────
	// In production, load from a configuration file or environment.
	// Each signer runs their own instance of this service with --mode=signer.
	signerConfigs := []publisher.SignerConfig{
		{URL: envOr("SIGNER_1_URL", ""), StellarAddress: envOr("SIGNER_1_ADDRESS", "")},
		{URL: envOr("SIGNER_2_URL", ""), StellarAddress: envOr("SIGNER_2_ADDRESS", "")},
		{URL: envOr("SIGNER_3_URL", ""), StellarAddress: envOr("SIGNER_3_ADDRESS", "")},
		{URL: envOr("SIGNER_4_URL", ""), StellarAddress: envOr("SIGNER_4_ADDRESS", "")},
		{URL: envOr("SIGNER_5_URL", ""), StellarAddress: envOr("SIGNER_5_ADDRESS", "")},
	}

	// ── Components ────────────────────────────────────────────────────────────
	tree := smt.New()
	ing := ingester.New(log)
	pub := publisher.New(log, signerConfigs, publishThreshold)

	var currentListVersion uint64 = 0
	proverServer := prover.NewServer(log, tree, currentListVersion)

	// ── Background: ingest + rebuild SMT + publish root ──────────────────────
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go ing.Run(ctx, refreshInterval)

	go func() {
		for entries := range ing.UpdateCh {
			log.Info("rebuilding SMT from new list", zap.Int("entries", len(entries)))

			newTree := smt.New()
			for _, e := range entries {
				if err := newTree.Insert(e.CanonicalHash); err != nil {
					log.Error("SMT insert failed", zap.Error(err), zap.String("hash", e.CanonicalHash))
				}
			}

			newRoot := newTree.Root()
			currentListVersion++

			log.Info("new SMT root computed",
				zap.String("root", newRoot[:16]+"..."),
				zap.Uint64("version", currentListVersion),
			)

			// Coordinate multi-sig and publish to Soroban
			agreedSigners, err := pub.ProposeRoot(ctx, newRoot, currentListVersion)
			if err != nil {
				log.Error("failed to reach signer threshold", zap.Error(err))
				continue
			}

			log.Info("3-of-5 threshold reached, submitting root on-chain",
				zap.Strings("agreedSigners", agreedSigners),
			)

			// TODO: submit via StellarClient.UpdateRoot(newRoot, currentListVersion, agreedSigners)
			// See oracle/internal/stellar/client.go (to be implemented)

			// Hot-swap tree for proof serving
			*tree = *newTree
			proverServer.UpdateTree(tree, currentListVersion)
		}
	}()

	// ── HTTP router ───────────────────────────────────────────────────────────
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

	// Public endpoints
	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok","service":"nullius-oracle"}`))
	})
	r.Get("/root", proverServer.HandleRoot)

	// Proof endpoint — rate-limited in production
	r.Post("/prove", proverServer.HandleProve)

	// ── Server ────────────────────────────────────────────────────────────────
	srv := &http.Server{
		Addr:         fmt.Sprintf(":%s", port),
		Handler:      r,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		log.Info("Nullius oracle starting", zap.String("port", port))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal("server error", zap.Error(err))
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Info("shutting down gracefully...")
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutCancel()
	srv.Shutdown(shutCtx)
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
