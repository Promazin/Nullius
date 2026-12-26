// Package stellar provides Stellar StrKey encoding/decoding, a Soroban
// JSON-RPC 2.0 client, and on-chain SanctionsOracle root submission.
package stellar

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"go.uber.org/zap"
)

const (
	VersionByteAccountID byte = 6 << 3  // 'G'
	VersionByteSeed      byte = 18 << 3 // 'S'
	VersionByteContract  byte = 2 << 3  // 'C'
)

var strKeyEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// crc16XModem computes Stellar's CRC16-XModem checksum.
func crc16XModem(data []byte) uint16 {
	var crc uint16 = 0x0000
	for _, b := range data {
		code := (crc >> 8) ^ uint16(b)
		code ^= code >> 4
		crc = (crc << 8) ^ code ^ (code << 5) ^ (code << 12)
	}
	return crc
}

// DecodeStrKey decodes a Stellar StrKey (G..., C..., S...) and verifies its checksum.
func DecodeStrKey(expectedVersion byte, encoded string) ([32]byte, error) {
	var out [32]byte
	raw, err := strKeyEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return out, fmt.Errorf("invalid base32 StrKey: %w", err)
	}
	if len(raw) != 35 {
		return out, fmt.Errorf("unexpected StrKey byte length %d (want 35)", len(raw))
	}
	if raw[0] != expectedVersion {
		return out, fmt.Errorf("unexpected StrKey version byte 0x%02x (want 0x%02x)", raw[0], expectedVersion)
	}
	wantCRC := binary.LittleEndian.Uint16(raw[33:35])
	gotCRC := crc16XModem(raw[:33])
	if wantCRC != gotCRC {
		return out, fmt.Errorf("StrKey checksum mismatch")
	}
	copy(out[:], raw[1:33])
	return out, nil
}

// EncodeStrKey encodes a 32-byte payload into a Stellar StrKey.
func EncodeStrKey(version byte, payload [32]byte) string {
	var buf [35]byte
	buf[0] = version
	copy(buf[1:33], payload[:])
	crc := crc16XModem(buf[:33])
	binary.LittleEndian.PutUint16(buf[33:35], crc)
	return strKeyEncoding.EncodeToString(buf[:])
}

// Client submits SanctionsOracle.update_root() transactions and queries Soroban RPC.
type Client struct {
	log        *zap.Logger
	rpcURL     string
	network    string
	passphrase string
	secret     string
	contractID string
	http       *http.Client
}

func New(log *zap.Logger) (*Client, error) {
	contractID := os.Getenv("SANCTIONS_ORACLE_CONTRACT_ID")
	if contractID == "" {
		return nil, fmt.Errorf("SANCTIONS_ORACLE_CONTRACT_ID is required")
	}
	if _, err := DecodeStrKey(VersionByteContract, contractID); err != nil {
		return nil, fmt.Errorf("invalid SANCTIONS_ORACLE_CONTRACT_ID: %w", err)
	}

	secret := os.Getenv("ORACLE_SUBMITTER_SECRET")
	if secret == "" {
		return nil, fmt.Errorf("ORACLE_SUBMITTER_SECRET is required")
	}
	if _, err := DecodeStrKey(VersionByteSeed, secret); err != nil {
		return nil, fmt.Errorf("invalid ORACLE_SUBMITTER_SECRET: %w", err)
	}

	rpcURL := envOr("SOROBAN_RPC_URL", "https://soroban-testnet.stellar.org")
	network := envOr("STELLAR_NETWORK", "testnet")
	passphrase := envOr("STELLAR_NETWORK_PASSPHRASE", "Test SDF Network ; September 2015")

	return &Client{
		log:        log,
		rpcURL:     rpcURL,
		network:    network,
		passphrase: passphrase,
		secret:     secret,
		contractID: contractID,
		http:       &http.Client{Timeout: 30 * time.Second},
	}, nil
}

// RPCRequest / RPCResponse implement Soroban JSON-RPC 2.0.
type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

func (c *Client) callRPC(ctx context.Context, method string, params any) (json.RawMessage, error) {
	body, err := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.rpcURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("soroban rpc %s: %w", method, err)
	}
	defer resp.Body.Close()

	var rpcResp rpcResponse
	if err := json.NewDecoder(resp.Body).Decode(&rpcResp); err != nil {
		return nil, fmt.Errorf("decoding rpc %s response: %w", method, err)
	}
	if rpcResp.Error != nil {
		return nil, fmt.Errorf("soroban rpc %s error %d: %s", method, rpcResp.Error.Code, rpcResp.Error.Message)
	}
	return rpcResp.Result, nil
}

// GetHealth queries Soroban RPC `getHealth`.
func (c *Client) GetHealth(ctx context.Context) (string, error) {
	res, err := c.callRPC(ctx, "getHealth", nil)
	if err != nil {
		return "", err
	}
	var out struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(res, &out); err != nil {
		return "", err
	}
	return out.Status, nil
}

// UpdateRoot submits a multi-sig root update to SanctionsOracle via `stellar contract invoke`
// (which handles Soroban RPC simulation, footprint assembly, and fee bumping).
func (c *Client) UpdateRoot(
	ctx context.Context,
	newRootHex string,
	listVersion uint64,
	signers []string,
) (string, error) {
	cleanRoot := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(newRootHex)), "0x")
	rootBytes, err := hex.DecodeString(cleanRoot)
	if err != nil || len(rootBytes) != 32 {
		return "", fmt.Errorf("invalid root hex: %s", newRootHex)
	}
	for _, s := range signers {
		if _, err := DecodeStrKey(VersionByteAccountID, s); err != nil {
			return "", fmt.Errorf("invalid signer address %s: %w", s, err)
		}
	}

	signersJSON, _ := json.Marshal(signers)
	cmd := exec.CommandContext(ctx, "stellar", "contract", "invoke",
		"--id", c.contractID,
		"--source-account", c.secret,
		"--rpc-url", c.rpcURL,
		"--network-passphrase", c.passphrase,
		"--",
		"update_root",
		"--new_root", cleanRoot,
		"--list_version", fmt.Sprintf("%d", listVersion),
		"--signing_addresses", string(signersJSON),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("stellar invoke update_root failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	c.log.Info("root update submitted on-chain",
		zap.String("contract", c.contractID),
		zap.Uint64("version", listVersion),
	)
	return strings.TrimSpace(string(out)), nil
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
