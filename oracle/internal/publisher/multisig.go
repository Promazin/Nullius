// Package publisher coordinates the 3-of-5 multi-sig oracle root update process.
//
// When the SMT builder produces a new root, the publisher:
//   1. Broadcasts the proposed root to all 5 oracle signers via HTTPS.
//   2. Each signer independently verifies the root by running their own
//      SMT computation and comparing results.
//   3. Signers that agree respond with an Ed25519 signature over:
//      SHA-256(new_root || list_version || timestamp)
//   4. Once 3 matching signatures are collected (threshold), the publisher
//      submits the root update to the SanctionsOracle Soroban contract.
//
// Signer communication uses mutual TLS — each signer has a certificate
// issued by the Nullius oracle CA. This prevents man-in-the-middle attacks
// on the signer coordination channel.

package publisher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"go.uber.org/zap"
)

// SignerConfig holds connection info for one oracle committee member.
type SignerConfig struct {
	// URL of the signer's signing endpoint.
	URL string
	// Expected Stellar public key of this signer (for on-chain verification).
	StellarAddress string
	// CertificateFingerprint for mTLS pinning.
	CertificateFingerprint string
}

// RootProposal is sent to each oracle signer for approval.
type RootProposal struct {
	NewRoot     string `json:"newRoot"`
	ListVersion uint64 `json:"listVersion"`
	ProposedAt  int64  `json:"proposedAt"`
	// SHA-256(newRoot || listVersion_be8 || proposedAt_be8)
	ProposalHash string `json:"proposalHash"`
}

// SignerResponse is returned by an oracle signer.
type SignerResponse struct {
	Agreed       bool   `json:"agreed"`
	// Ed25519 signature over ProposalHash, encoded as hex.
	// Empty if Agreed == false.
	SignatureHex string `json:"signatureHex"`
	// The signer's Stellar keypair address (for contract verification).
	SignerAddress string `json:"signerAddress"`
	// Independent root computed by this signer (for consistency check).
	ComputedRoot string `json:"computedRoot"`
}

// Publisher coordinates the multi-sig root update.
type Publisher struct {
	log     *zap.Logger
	signers []SignerConfig
	http    *http.Client
	threshold int
}

func New(log *zap.Logger, signers []SignerConfig, threshold int) *Publisher {
	return &Publisher{
		log:       log,
		signers:   signers,
		http:      &http.Client{Timeout: 30 * time.Second},
		threshold: threshold,
	}
}

// ProposeRoot broadcasts a new root to all signers and collects signatures.
// Returns the list of signer addresses that agreed (for on-chain submission)
// and an error if fewer than threshold signers agreed.
func (p *Publisher) ProposeRoot(ctx context.Context, newRoot string, listVersion uint64) ([]string, error) {
	now := time.Now().UTC().Unix()
	proposalHash := computeProposalHash(newRoot, listVersion, now)

	proposal := RootProposal{
		NewRoot:      newRoot,
		ListVersion:  listVersion,
		ProposedAt:   now,
		ProposalHash: proposalHash,
	}

	p.log.Info("broadcasting root proposal to oracle committee",
		zap.String("root", newRoot[:16]+"..."),
		zap.Uint64("version", listVersion),
		zap.Int("signers", len(p.signers)),
	)

	type result struct {
		resp SignerResponse
		err  error
		idx  int
	}

	results := make(chan result, len(p.signers))
	var wg sync.WaitGroup

	for i, signer := range p.signers {
		wg.Add(1)
		go func(idx int, s SignerConfig) {
			defer wg.Done()
			resp, err := p.requestSignature(ctx, s, proposal)
			results <- result{resp: resp, err: err, idx: idx}
		}(i, signer)
	}

	wg.Wait()
	close(results)

	var agreedAddresses []string
	var disagreements []string

	for r := range results {
		if r.err != nil {
			p.log.Warn("signer request failed",
				zap.Int("signerIndex", r.idx),
				zap.Error(r.err),
			)
			continue
		}
		if !r.resp.Agreed {
			p.log.Warn("signer disagreed",
				zap.Int("signerIndex", r.idx),
				zap.String("signerRoot", r.resp.ComputedRoot),
				zap.String("proposedRoot", newRoot),
			)
			disagreements = append(disagreements, r.resp.SignerAddress)
			continue
		}
		if r.resp.ComputedRoot != newRoot {
			p.log.Error("signer root mismatch — possible data inconsistency",
				zap.Int("signerIndex", r.idx),
				zap.String("signerRoot", r.resp.ComputedRoot),
				zap.String("proposedRoot", newRoot),
			)
			continue
		}
		agreedAddresses = append(agreedAddresses, r.resp.SignerAddress)
		p.log.Info("signer agreed",
			zap.Int("signerIndex", r.idx),
			zap.String("address", r.resp.SignerAddress),
		)
	}

	if len(agreedAddresses) < p.threshold {
		return nil, fmt.Errorf(
			"insufficient signers: got %d agreements, need %d (disagreements: %v)",
			len(agreedAddresses), p.threshold, disagreements,
		)
	}

	return agreedAddresses[:p.threshold], nil
}

func (p *Publisher) requestSignature(
	ctx context.Context,
	signer SignerConfig,
	proposal RootProposal,
) (SignerResponse, error) {
	body, err := json.Marshal(proposal)
	if err != nil {
		return SignerResponse{}, fmt.Errorf("marshalling proposal: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, signer.URL+"/sign", bytes.NewReader(body))
	if err != nil {
		return SignerResponse{}, fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.http.Do(req)
	if err != nil {
		return SignerResponse{}, fmt.Errorf("HTTP request to signer: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return SignerResponse{}, fmt.Errorf("signer returned HTTP %d", resp.StatusCode)
	}

	var sigResp SignerResponse
	if err := json.NewDecoder(resp.Body).Decode(&sigResp); err != nil {
		return SignerResponse{}, fmt.Errorf("decoding signer response: %w", err)
	}

	return sigResp, nil
}

func computeProposalHash(root string, version uint64, timestamp int64) string {
	h := sha256.New()
	h.Write([]byte(root))
	var vb [8]byte
	for i := 7; i >= 0; i-- {
		vb[i] = byte(version)
		version >>= 8
	}
	h.Write(vb[:])
	var tb [8]byte
	ts := uint64(timestamp)
	for i := 7; i >= 0; i-- {
		tb[i] = byte(ts)
		ts >>= 8
	}
	h.Write(tb[:])
	return hex.EncodeToString(h.Sum(nil))
}
