// Package stellar contains the oracle's Soroban client for submitting
// multi-sig root updates to the on-chain SanctionsOracle contract.

package stellar

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"time"

	"github.com/stellar/go/clients/horizonclient"
	"github.com/stellar/go/keypair"
	"github.com/stellar/go/network"
	"github.com/stellar/go/txnbuild"
	"github.com/stellar/go/xdr"
	"go.uber.org/zap"
)

// Client submits SanctionsOracle.update_root() transactions.
type Client struct {
	log         *zap.Logger
	horizon     *horizonclient.Client
	passphrase  string
	adminKP     *keypair.Full
	contractID  string
}

func New(log *zap.Logger) (*Client, error) {
	passphrase := os.Getenv("STELLAR_NETWORK_PASSPHRASE")
	if passphrase == "" {
		passphrase = network.TestNetworkPassphrase
	}

	secret := os.Getenv("ORACLE_SUBMITTER_SECRET")
	if secret == "" {
		return nil, fmt.Errorf("ORACLE_SUBMITTER_SECRET is required")
	}
	kp, err := keypair.ParseFull(secret)
	if err != nil {
		return nil, fmt.Errorf("parsing submitter keypair: %w", err)
	}

	contractID := os.Getenv("SANCTIONS_ORACLE_CONTRACT_ID")
	if contractID == "" {
		return nil, fmt.Errorf("SANCTIONS_ORACLE_CONTRACT_ID is required")
	}

	horizonURL := envOr("STELLAR_HORIZON_URL", "https://horizon-testnet.stellar.org")
	var hc *horizonclient.Client
	if horizonURL == "https://horizon-testnet.stellar.org" {
		hc = horizonclient.DefaultTestNetClient
	} else {
		hc = &horizonclient.Client{HorizonURL: horizonURL}
	}

	return &Client{log: log, horizon: hc, passphrase: passphrase, adminKP: kp, contractID: contractID}, nil
}

// UpdateRoot submits a multi-sig root update to the SanctionsOracle contract.
// signers are the Stellar addresses that agreed; each must have authenticated
// (their require_auth is satisfied by the signing ceremony recorded in the
// transaction's signed payload — see publisher.ProposeRoot).
func (c *Client) UpdateRoot(
	ctx context.Context,
	newRootHex string,
	listVersion uint64,
	signers []string,
) (string, error) {
	rootBytes, err := hex.DecodeString(newRootHex)
	if err != nil || len(rootBytes) != 32 {
		return "", fmt.Errorf("invalid root hex: %s", newRootHex)
	}

	var addrVec xdr.ScVec
	for _, s := range signers {
		var aid xdr.AccountId
		if err := aid.SetAddress(s); err != nil {
			return "", fmt.Errorf("invalid signer address %s: %w", s, err)
		}
		scAddr := xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeAccount, AccountId: &aid}
		addrVec = append(addrVec, xdr.ScVal{Type: xdr.ScValTypeScvAddress, Address: &scAddr})
	}

	rootVal := xdr.ScBytes(rootBytes)
	op := txnbuild.InvokeHostFunction{
		HostFunction: xdr.HostFunction{
			Type: xdr.HostFunctionTypeHostFunctionTypeInvokeContract,
			InvokeContract: &xdr.InvokeContractArgs{
				ContractAddress: contractAddr(c.contractID),
				FunctionName:    "update_root",
				Args: xdr.ScVec{
					{Type: xdr.ScValTypeScvBytes, Bytes: &rootVal},
					scUint64(listVersion),
					{Type: xdr.ScValTypeScvVec, Vec: &addrVec},
				},
			},
		},
	}

	return c.submit(ctx, op)
}

func (c *Client) submit(ctx context.Context, op txnbuild.Operation) (string, error) {
	account, err := c.horizon.AccountDetail(horizonclient.AccountRequest{
		AccountID: c.adminKP.Address(),
	})
	if err != nil {
		return "", fmt.Errorf("fetching submitter account: %w", err)
	}

	tx, err := txnbuild.NewTransaction(txnbuild.TransactionParams{
		SourceAccount:        &account,
		IncrementSequenceNum: true,
		Operations:           []txnbuild.Operation{op},
		BaseFee:              txnbuild.MinBaseFee * 100,
		Preconditions:        txnbuild.Preconditions{TimeBounds: txnbuild.NewTimeout(60)},
	})
	if err != nil {
		return "", fmt.Errorf("building transaction: %w", err)
	}

	tx, err = tx.Sign(c.passphrase, c.adminKP)
	if err != nil {
		return "", fmt.Errorf("signing transaction: %w", err)
	}

	resp, err := c.horizon.SubmitTransactionWithOptions(
		tx, horizonclient.SubmitTxOpts{SkipMemoRequiredCheck: true},
	)
	if err != nil {
		return "", fmt.Errorf("submitting transaction: %w", err)
	}

	c.log.Info("root update submitted on-chain",
		zap.String("txHash", resp.Hash),
		zap.String("contract", c.contractID),
	)
	return resp.Hash, nil
}

func contractAddr(addr string) xdr.ScAddress {
	var h xdr.Hash
	b, _ := hex.DecodeString(addr)
	copy(h[:], b)
	return xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &h}
}

func scUint64(v uint64) xdr.ScVal {
	return xdr.ScVal{Type: xdr.ScValTypeScvU64, U64: &v}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

var _ = time.Second // keep time import for future retries
