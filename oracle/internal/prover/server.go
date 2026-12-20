// Package prover serves non-membership proof requests to users.
//
// When a user wants to interact with a consumer contract (DEX, stablecoin,
// RWA pool) they call POST /prove with their identity hash and receive:
//   - A Merkle non-membership path (256 sibling hashes + direction bits)
//   - The current SMT root (matches SanctionsOracle on-chain)
//   - The current list version
//
// The user then generates the ZK proof locally using the Nullius SDK
// (sdk/src/proof/generate.ts) which runs the Noir circuit in the browser.
//
// The oracle NEVER sees the user's nullifier_secret — that is generated
// entirely on the client side. The oracle only knows the identity_hash
// (derived from the identity the user presents during the proof request).
//
// ## Privacy model
//
// The oracle knows: identity_hash → canonical_hash → "is on list: yes/no"
// The oracle does NOT know: which contract the user is interacting with,
// the nullifier_secret, or the user's on-chain address.
//
// This is a trust boundary — users must trust the oracle not to log
// identity requests and correlate them with on-chain activity. In
// production, this is mitigated by:
//   1. The oracle running over Tor (hidden service endpoint).
//   2. The oracle using a blind signature scheme so it signs the proof
//      request without learning which identity was queried (future upgrade).
//   3. Rate limiting to prevent oracle-side correlation attacks.

package prover

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/promazin/nullius/oracle/internal/smt"
)

// ProofRequest is the payload sent by the client to request a Merkle proof.
type ProofRequest struct {
	// SHA-256(normalised_name || primary_identifier) in hex.
	// Computed by the client using the same canonicalisation as the oracle.
	IdentityHash string `json:"identityHash"`
}

// ProofResponse contains the Merkle proof data needed to generate the ZK proof.
type ProofResponse struct {
	// Whether the identity is in the sanctions list.
	// If true, proof generation is impossible and the user is sanctioned.
	IsOnList bool `json:"isOnList"`

	// The following fields are only populated when IsOnList == false.

	// 256 sibling hashes (hex strings), from leaf to root.
	MerklePath []string `json:"merklePath,omitempty"`
	// 256 direction bits: false = current is left child, true = right child.
	MerkleIndices []bool `json:"merkleIndices,omitempty"`
	// Current SMT root (must match SanctionsOracle.get_root() on-chain).
	SMTRoot string `json:"smtRoot,omitempty"`
	// Current list version (matches SanctionsOracle list_version).
	ListVersion uint64 `json:"listVersion,omitempty"`
	// Recommended proof expiry: current_time + 7_days (Unix timestamp).
	RecommendedExpiry int64 `json:"recommendedExpiry,omitempty"`
}

// Server handles proof requests.
type Server struct {
	mu          sync.RWMutex
	log         *zap.Logger
	tree        *smt.SparseMerkleTree
	listVersion uint64
}

func NewServer(log *zap.Logger, tree *smt.SparseMerkleTree, listVersion uint64) *Server {
	return &Server{log: log, tree: tree, listVersion: listVersion}
}

// HandleProve handles POST /prove
func (s *Server) HandleProve(w http.ResponseWriter, r *http.Request) {
	var req ProofRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	req.IdentityHash = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(req.IdentityHash)), "0x")
	decoded, err := hex.DecodeString(req.IdentityHash)
	if err != nil || len(decoded) != 32 {
		http.Error(w, `{"error":"identityHash must be 64-character hex string"}`, http.StatusBadRequest)
		return
	}

	s.mu.RLock()
	tree := s.tree
	listVersion := s.listVersion
	s.mu.RUnlock()

	// Check if identity is on the list
	// (The SMT only contains entries that ARE on the list)
	isOnList := tree.Contains(req.IdentityHash)

	if isOnList {
		s.log.Info("proof request for sanctioned identity rejected",
			zap.String("identityHash", req.IdentityHash[:8]+"..."),
		)
		writeJSON(w, http.StatusOK, ProofResponse{IsOnList: true})
		return
	}

	// Generate non-membership proof
	path, indices, err := tree.NonMembershipProof(req.IdentityHash)
	if err != nil {
		s.log.Error("proof generation failed", zap.Error(err))
		http.Error(w, fmt.Sprintf(`{"error":"%s"}`, err.Error()), http.StatusInternalServerError)
		return
	}

	root := tree.Root()
	expiry := proofExpiry()

	s.log.Info("non-membership proof generated",
		zap.String("identityHash", req.IdentityHash[:8]+"..."),
		zap.String("root", root[:16]+"..."),
		zap.Uint64("version", listVersion),
	)

	writeJSON(w, http.StatusOK, ProofResponse{
		IsOnList:          false,
		MerklePath:        path,
		MerkleIndices:     indices,
		SMTRoot:           root,
		ListVersion:       listVersion,
		RecommendedExpiry: expiry,
	})
}

// UpdateTree hot-swaps the tree and version after a new root is published.
func (s *Server) UpdateTree(tree *smt.SparseMerkleTree, version uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tree = tree
	s.listVersion = version
}

// HandleRoot handles GET /root — returns the current SMT root and version.
// This is a public endpoint used by consumer contracts to verify freshness.
func (s *Server) HandleRoot(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	tree := s.tree
	listVersion := s.listVersion
	s.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"root":        tree.Root(),
		"listVersion": listVersion,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func proofExpiry() int64 {
	// Proofs expire after 7 days (one week_number window)
	return timeNowFn() + 7*24*3600
}

// timeNowFn is a variable for testability.
var timeNowFn = func() int64 {
	return time.Now().UTC().Unix()
}
