package publisher

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.uber.org/zap"

	"github.com/promazin/nullius/oracle/internal/smt"
)

func TestProposeRootQuorumAndSignatureVerification(t *testing.T) {
	tree := smt.New()
	root := tree.Root()

	otherTree := smt.New()
	_ = otherTree.Insert("0000000000000000000000000000000000000000000000000000000000000001")

	var servers []*httptest.Server
	var configs []SignerConfig

	for i := 0; i < 5; i++ {
		var seed [32]byte
		_, _ = rand.Read(seed[:])
		var ss *SignerServer
		if i == 4 {
			// Signer 4 has a different root (disagrees)
			ss = NewSignerServer(zap.NewNop(), otherTree, seed)
		} else {
			ss = NewSignerServer(zap.NewNop(), tree, seed)
		}
		ts := httptest.NewServer(http.HandlerFunc(ss.HandleSign))
		defer ts.Close()
		servers = append(servers, ts)
		configs = append(configs, SignerConfig{
			URL:            ts.URL,
			StellarAddress: ss.Address(),
		})
	}
	_ = servers

	pub := New(zap.NewNop(), configs, 3)
	agreed, err := pub.ProposeRoot(context.Background(), root, 1)
	if err != nil {
		t.Fatalf("expected 3-of-5 quorum to succeed, got: %v", err)
	}
	if len(agreed) != 3 {
		t.Fatalf("expected 3 agreed signers, got %d", len(agreed))
	}

	// Requiring 5-of-5 must fail because signer 4 disagrees
	pubStrict := New(zap.NewNop(), configs, 5)
	if _, err := pubStrict.ProposeRoot(context.Background(), root, 1); err == nil {
		t.Fatal("expected quorum failure when threshold=5 and one signer disagrees")
	}
}
