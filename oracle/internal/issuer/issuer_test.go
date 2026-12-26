package issuer

import (
	"bytes"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.uber.org/zap"
)

func TestGoldenCredentialMatchesPhase1Noir(t *testing.T) {
	sk := big.NewInt(7)
	k := big.NewInt(11)
	signed, err := SignCredential(
		sk, k,
		1,
		big.NewInt(0x42),
		1700000000,
		1800000000,
		big.NewInt(1),
	)
	if err != nil {
		t.Fatal(err)
	}

	wantSLo := "000000000000000000000000000000002d49c066d116bfc8ec1580cd813cde94"
	wantSHi := "000000000000000000000000000000002fd255b63d8883f0089badeba8467d45"
	if signed.SigSLo != wantSLo {
		t.Fatalf("sig_s_lo mismatch: got %s, want %s", signed.SigSLo, wantSLo)
	}
	if signed.SigSHi != wantSHi {
		t.Fatalf("sig_s_hi mismatch: got %s, want %s", signed.SigSHi, wantSHi)
	}
	if !VerifyCredentialSignature(signed) {
		t.Fatal("expected VerifyCredentialSignature to succeed")
	}

	// Tampered nonce must fail verification
	tampered := *signed
	tampered.CredNonce = "0000000000000000000000000000000000000000000000000000000000000002"
	if VerifyCredentialSignature(&tampered) {
		t.Fatal("expected tampered credential to fail verification")
	}

	// Depth-16 IssuerTree root must match Phase 1 Noir golden issuer_root
	pk := ScalarMul(Generator(), sk)
	tree := NewIssuerTree()
	if err := tree.Set(0, 1, pk.X, pk.Y); err != nil {
		t.Fatal(err)
	}
	wantRoot := "1eb78a74ab90259d20e7926cf113623a39e1acc384df915aa1ac200d6d1cbded"
	if gotRoot := tree.Root(); gotRoot != wantRoot {
		t.Fatalf("issuer_root mismatch: got %s, want %s", gotRoot, wantRoot)
	}
}

func TestSEP12IssueAndRootEndpoints(t *testing.T) {
	srv, err := NewServer(zap.NewNop(), big.NewInt(7), 1, 0)
	if err != nil {
		t.Fatal(err)
	}

	reqBody := []byte(`{"fullName":"Alice Example","primaryId":"P987654","issuedAt":1700000000,"expiresAt":1800000000,"nonce":"0x01"}`)
	req := httptest.NewRequest(http.MethodPost, "/sep12/issue", bytes.NewReader(reqBody))
	rec := httptest.NewRecorder()
	srv.HandleIssue(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp IssueResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.IssuerMerklePath) != IssuerTreeDepth || len(resp.IssuerMerkleIndices) != IssuerTreeDepth {
		t.Fatalf("unexpected issuer proof length: %d", len(resp.IssuerMerklePath))
	}

	ok := VerifyCredentialSignature(&SignedCredential{
		IdentityHash:  resp.IdentityHash,
		IssuerID:      resp.IssuerID,
		IssuerPkX:     resp.IssuerPkX,
		IssuerPkY:     resp.IssuerPkY,
		CredIssuedAt:  resp.CredIssuedAt,
		CredExpiresAt: resp.CredExpiresAt,
		CredNonce:     resp.CredNonce,
		SigRX:         resp.SigRX,
		SigRY:         resp.SigRY,
		SigSLo:        resp.SigSLo,
		SigSHi:        resp.SigSHi,
	})
	if !ok {
		t.Fatal("issued credential signature failed verification")
	}

	rootReq := httptest.NewRequest(http.MethodGet, "/issuer/root", nil)
	rootRec := httptest.NewRecorder()
	srv.HandleIssuerRoot(rootRec, rootReq)
	if rootRec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /issuer/root, got %d", rootRec.Code)
	}
}
