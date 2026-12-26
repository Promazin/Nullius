package issuer

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/promazin/nullius/oracle/internal/ingester"
)

type IssueRequest struct {
	FullName     string `json:"fullName"`
	PrimaryID    string `json:"primaryId"`
	IdentityHash string `json:"identityHash,omitempty"` // optional hex override for testing
	IssuedAt     uint64 `json:"issuedAt,omitempty"`
	ExpiresAt    uint64 `json:"expiresAt,omitempty"`
	Nonce        string `json:"nonce,omitempty"`
}

type IssueResponse struct {
	IdentityHash        string   `json:"identityHash"`
	IssuerID            uint64   `json:"issuerId"`
	IssuerPkX           string   `json:"issuerPkX"`
	IssuerPkY           string   `json:"issuerPkY"`
	CredIssuedAt        uint64   `json:"credIssuedAt"`
	CredExpiresAt       uint64   `json:"credExpiresAt"`
	CredNonce           string   `json:"credNonce"`
	SigRX               string   `json:"sigRX"`
	SigRY               string   `json:"sigRY"`
	SigSLo              string   `json:"sigSLo"`
	SigSHi              string   `json:"sigSHi"`
	IssuerMerklePath    []string `json:"issuerMerklePath"`
	IssuerMerkleIndices []bool   `json:"issuerMerkleIndices"`
	IssuerRoot          string   `json:"issuerRoot"`
}

type Server struct {
	log      *zap.Logger
	sk       *big.Int
	issuerID uint64
	leafIdx  uint32
	pk       *Point
	tree     *IssuerTree
}

func NewServer(log *zap.Logger, sk *big.Int, issuerID uint64, leafIdx uint32) (*Server, error) {
	pk := ScalarMul(Generator(), sk)
	tree := NewIssuerTree()
	if err := tree.Set(leafIdx, issuerID, pk.X, pk.Y); err != nil {
		return nil, err
	}
	return &Server{
		log:      log,
		sk:       sk,
		issuerID: issuerID,
		leafIdx:  leafIdx,
		pk:       pk,
		tree:     tree,
	}, nil
}

func (s *Server) HandleIssuerRoot(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuerRoot": s.tree.Root(),
		"issuerId":   s.issuerID,
		"issuerPkX":  bigToHex32(s.pk.X),
		"issuerPkY":  bigToHex32(s.pk.Y),
	})
}

func (s *Server) HandleIssue(w http.ResponseWriter, r *http.Request) {
	var req IssueRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	var idInt *big.Int
	if req.IdentityHash != "" {
		clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(req.IdentityHash)), "0x")
		b, err := hex.DecodeString(clean)
		if err != nil || len(b) != 32 {
			http.Error(w, `{"error":"identityHash must be 32-byte hex"}`, http.StatusBadRequest)
			return
		}
		idInt = new(big.Int).SetBytes(b)
		idInt.Mod(idInt, grumpkinP)
	} else {
		if strings.TrimSpace(req.FullName) == "" {
			http.Error(w, `{"error":"fullName or identityHash required"}`, http.StatusBadRequest)
			return
		}
		canonHex := ingester.ComputeCanonicalHash(req.FullName, req.PrimaryID)
		b, _ := hex.DecodeString(canonHex)
		idInt = new(big.Int).SetBytes(b)
		idInt.Mod(idInt, grumpkinP)
	}

	now := uint64(time.Now().UTC().Unix())
	issuedAt := req.IssuedAt
	if issuedAt == 0 {
		issuedAt = now
	}
	expiresAt := req.ExpiresAt
	if expiresAt == 0 {
		expiresAt = issuedAt + 30*24*3600
	}

	var nonce *big.Int
	if req.Nonce != "" {
		clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(req.Nonce)), "0x")
		b, err := hex.DecodeString(clean)
		if err != nil || len(b) > 32 {
			http.Error(w, `{"error":"invalid nonce hex"}`, http.StatusBadRequest)
			return
		}
		nonce = new(big.Int).SetBytes(b)
		nonce.Mod(nonce, grumpkinP)
	} else {
		var err error
		nonce, err = rand.Int(rand.Reader, grumpkinP)
		if err != nil {
			http.Error(w, `{"error":"nonce generation failed"}`, http.StatusInternalServerError)
			return
		}
	}

	signed, err := SignCredential(s.sk, nil, s.issuerID, idInt, issuedAt, expiresAt, nonce)
	if err != nil {
		http.Error(w, `{"error":"signing failed"}`, http.StatusInternalServerError)
		return
	}

	path, indices, err := s.tree.Proof(s.leafIdx)
	if err != nil {
		http.Error(w, `{"error":"issuer proof failed"}`, http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, IssueResponse{
		IdentityHash:        signed.IdentityHash,
		IssuerID:            signed.IssuerID,
		IssuerPkX:           signed.IssuerPkX,
		IssuerPkY:           signed.IssuerPkY,
		CredIssuedAt:        signed.CredIssuedAt,
		CredExpiresAt:       signed.CredExpiresAt,
		CredNonce:           signed.CredNonce,
		SigRX:               signed.SigRX,
		SigRY:               signed.SigRY,
		SigSLo:              signed.SigSLo,
		SigSHi:              signed.SigSHi,
		IssuerMerklePath:    path,
		IssuerMerkleIndices: indices,
		IssuerRoot:          s.tree.Root(),
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
