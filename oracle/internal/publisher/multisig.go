// Package publisher coordinates the 3-of-5 multi-sig oracle root update process
// and implements the committee signer endpoint (POST /sign).
package publisher

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/promazin/nullius/oracle/internal/smt"
	"github.com/promazin/nullius/oracle/internal/stellar"
)

type SignerConfig struct {
	URL                    string
	StellarAddress         string
	CertificateFingerprint string
}

type RootProposal struct {
	NewRoot      string `json:"newRoot"`
	ListVersion  uint64 `json:"listVersion"`
	ProposedAt   int64  `json:"proposedAt"`
	ProposalHash string `json:"proposalHash"`
}

type SignerResponse struct {
	Agreed        bool   `json:"agreed"`
	SignatureHex  string `json:"signatureHex"`
	SignerAddress string `json:"signerAddress"`
	ComputedRoot  string `json:"computedRoot"`
}

type Publisher struct {
	log       *zap.Logger
	signers   []SignerConfig
	http      *http.Client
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

func (p *Publisher) ProposeRoot(ctx context.Context, newRoot string, listVersion uint64) ([]string, error) {
	now := time.Now().UTC().Unix()
	proposalHash := computeProposalHash(newRoot, listVersion, now)
	proposalHashBytes, _ := hex.DecodeString(proposalHash)

	proposal := RootProposal{
		NewRoot:      newRoot,
		ListVersion:  listVersion,
		ProposedAt:   now,
		ProposalHash: proposalHash,
	}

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
	seen := make(map[string]struct{})

	for r := range results {
		if r.err != nil {
			p.log.Warn("signer request failed", zap.Int("signerIndex", r.idx), zap.Error(r.err))
			continue
		}
		if !r.resp.Agreed {
			disagreements = append(disagreements, r.resp.SignerAddress)
			continue
		}
		if r.resp.ComputedRoot != newRoot {
			p.log.Error("signer root mismatch", zap.Int("signerIndex", r.idx))
			continue
		}
		expectedAddr := p.signers[r.idx].StellarAddress
		if expectedAddr != "" && r.resp.SignerAddress != expectedAddr {
			p.log.Error("signer address mismatch", zap.Int("signerIndex", r.idx))
			continue
		}
		if !verifySignerEd25519(r.resp.SignerAddress, proposalHashBytes, r.resp.SignatureHex) {
			p.log.Error("invalid Ed25519 signature from signer", zap.Int("signerIndex", r.idx))
			continue
		}
		if _, dup := seen[r.resp.SignerAddress]; dup {
			continue
		}
		seen[r.resp.SignerAddress] = struct{}{}
		agreedAddresses = append(agreedAddresses, r.resp.SignerAddress)
	}

	if len(agreedAddresses) < p.threshold {
		return nil, fmt.Errorf(
			"insufficient signers: got %d agreements, need %d (disagreements: %v)",
			len(agreedAddresses), p.threshold, disagreements,
		)
	}

	return agreedAddresses[:p.threshold], nil
}

func verifySignerEd25519(stellarAddr string, msg []byte, sigHex string) bool {
	pubBytes, err := stellar.DecodeStrKey(stellar.VersionByteAccountID, stellarAddr)
	if err != nil {
		return false
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pubBytes[:]), msg, sig)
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

// ── SignerServer (--mode=signer) ─────────────────────────────────────────────

type SignerServer struct {
	mu            sync.RWMutex
	log           *zap.Logger
	tree          *smt.SparseMerkleTree
	privKey       ed25519.PrivateKey
	signerAddress string
}

func NewSignerServer(log *zap.Logger, tree *smt.SparseMerkleTree, seed [32]byte) *SignerServer {
	priv := ed25519.NewKeyFromSeed(seed[:])
	var pub [32]byte
	copy(pub[:], priv.Public().(ed25519.PublicKey))
	return &SignerServer{
		log:           log,
		tree:          tree,
		privKey:       priv,
		signerAddress: stellar.EncodeStrKey(stellar.VersionByteAccountID, pub),
	}
}

func (s *SignerServer) Address() string {
	return s.signerAddress
}

func (s *SignerServer) UpdateTree(tree *smt.SparseMerkleTree) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tree = tree
}

func (s *SignerServer) HandleSign(w http.ResponseWriter, r *http.Request) {
	var proposal RootProposal
	if err := json.NewDecoder(r.Body).Decode(&proposal); err != nil {
		http.Error(w, `{"error":"invalid proposal"}`, http.StatusBadRequest)
		return
	}
	expectedHash := computeProposalHash(proposal.NewRoot, proposal.ListVersion, proposal.ProposedAt)
	if proposal.ProposalHash != expectedHash {
		http.Error(w, `{"error":"proposalHash mismatch"}`, http.StatusBadRequest)
		return
	}

	s.mu.RLock()
	computedRoot := s.tree.Root()
	s.mu.RUnlock()

	resp := SignerResponse{
		Agreed:        computedRoot == proposal.NewRoot,
		SignerAddress: s.signerAddress,
		ComputedRoot:  computedRoot,
	}
	if resp.Agreed {
		hashBytes, _ := hex.DecodeString(proposal.ProposalHash)
		sig := ed25519.Sign(s.privKey, hashBytes)
		resp.SignatureHex = hex.EncodeToString(sig)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
