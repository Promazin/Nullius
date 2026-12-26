package stellar

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.uber.org/zap"
)

func TestStrKeyRoundTripAndKnownContract(t *testing.T) {
	// Known contract StrKey (0x00...01) from Stellar SDK tests
	knownContract := "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
	decoded, err := DecodeStrKey(VersionByteContract, knownContract)
	if err != nil {
		t.Fatalf("DecodeStrKey failed: %v", err)
	}
	for i := 0; i < 31; i++ {
		if decoded[i] != 0 {
			t.Fatalf("expected zero byte at %d, got %d", i, decoded[i])
		}
	}
	if decoded[31] != 1 {
		t.Fatalf("expected 1 at byte 31, got %d", decoded[31])
	}
	if got := EncodeStrKey(VersionByteContract, decoded); got != knownContract {
		t.Fatalf("EncodeStrKey mismatch: got %s, want %s", got, knownContract)
	}

	// Account ID round-trip
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var pk [32]byte
	copy(pk[:], pub)
	addr := EncodeStrKey(VersionByteAccountID, pk)
	if addr[0] != 'G' {
		t.Fatalf("expected G address, got %s", addr)
	}
	roundTrip, err := DecodeStrKey(VersionByteAccountID, addr)
	if err != nil {
		t.Fatalf("DecodeStrKey(G...) failed: %v", err)
	}
	if roundTrip != pk {
		t.Fatal("account ID payload mismatch")
	}

	// Corrupt checksum must fail
	corrupt := addr[:len(addr)-1] + "A"
	if corrupt == addr {
		corrupt = addr[:len(addr)-1] + "B"
	}
	if _, err := DecodeStrKey(VersionByteAccountID, corrupt); err == nil {
		t.Fatal("expected checksum error for corrupted StrKey")
	}
}

func TestSorobanRPCGetHealth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		if req.Method != "getHealth" {
			t.Fatalf("unexpected method: %s", req.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"status":"healthy"}}`))
	}))
	defer srv.Close()

	c := &Client{
		log:    zap.NewNop(),
		rpcURL: srv.URL,
		http:   srv.Client(),
	}
	status, err := c.GetHealth(context.Background())
	if err != nil {
		t.Fatalf("GetHealth failed: %v", err)
	}
	if status != "healthy" {
		t.Fatalf("expected healthy, got %s", status)
	}
}
