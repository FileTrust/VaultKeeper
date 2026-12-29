package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
)

// ─── Renewal: serving a longer term for a piece already stored ────────────────
//
// A renewal has two halves and they must move together. The escrow's serviceEnd
// decides what the VK is paid for; the FileRegistrationSC record's serviceEnd
// decides how long the VK can be disputed. assessSectorRisk stops holding a VK
// liable once the registered term lapses, so extending only the escrow would pay
// for a window nobody could challenge.
//
// The VK therefore takes on the obligation FIRST (extendServiceEnd), and only
// then proves consent to the escrow (confirmExtension). VKEscrow.claimEscrow
// independently re-checks that the registration covers the escrow term, so a VK
// that confirms but never extends simply cannot collect.
//
// Privacy: the DO's extendEscrow call names only paymentCommitment. The VK
// authenticates by opening extensionCommitment — a fresh keccak256 preimage it
// generated for the signed quote. The opening carries the payment commitment,
// so its public transaction sender must also be separate from the registered VK.

const renewalQuoteDomain = "FileTrust VK Renewal Quote v1"

// extensionConfirmWindow is how long the VK promises to stand behind a renewal
// quote. It bounds how long DO funds may sit parked awaiting confirmation.
const extensionConfirmWindow = 30 * time.Minute

var (
	// extendServiceEnd(bytes32,uint64)
	extendServiceEndSelector = ethcrypto.Keccak256(
		[]byte("extendServiceEnd(bytes32,uint64)"),
	)[:4]

	// confirmExtension(bytes32,bytes32,bytes32)
	confirmExtensionSelector = ethcrypto.Keccak256(
		[]byte("confirmExtension(bytes32,bytes32,bytes32)"),
	)[:4]

	// extensionStatus(bytes32) → (uint256,uint64,uint64,bytes32,uint64,bool)
	extensionStatusSelector = ethcrypto.Keccak256(
		[]byte("extensionStatus(bytes32)"),
	)[:4]
)

// GenerateExtensionCommitment creates the VK's renewal consent secret:
//
//	extensionCommitment = keccak256(abi.encodePacked(extNullifier, extSecret))
//
// Only the VK can open it, which is what makes it a consent proof.
func GenerateExtensionCommitment() (extNullifier, extSecret, extensionCommitment string, err error) {
	nullifierBytes, genErr := randomBytes32()
	if genErr != nil {
		return "", "", "", fmt.Errorf("renewal: generate extNullifier: %w", genErr)
	}
	secretBytes, genErr := randomBytes32()
	if genErr != nil {
		return "", "", "", fmt.Errorf("renewal: generate extSecret: %w", genErr)
	}
	hash := ethcrypto.Keccak256Hash(append(nullifierBytes, secretBytes...))
	return "0x" + hex.EncodeToString(nullifierBytes),
		"0x" + hex.EncodeToString(secretBytes),
		"0x" + hex.EncodeToString(hash[:]), nil
}

// signRenewalQuote binds the VK to the extension terms it offered. The DO checks
// this off-chain before parking any money; the chain never sees it.
func signRenewalQuote(
	privKey *ecdsa.PrivateKey,
	chainID int64,
	vkAddress, escrowAddress, paymentCommitment, extensionCommitment, addedPriceWei string,
	currentServiceEnd, newServiceEnd, confirmBy, quoteValidUntil int64,
) (string, error) {
	if privKey == nil || chainID <= 0 || newServiceEnd <= currentServiceEnd ||
		confirmBy <= 0 || quoteValidUntil <= 0 {
		return "", fmt.Errorf("invalid renewal quote signing parameters")
	}
	price, ok := new(big.Int).SetString(strings.TrimSpace(addedPriceWei), 10)
	if !ok || price.Sign() <= 0 || price.BitLen() > 256 {
		return "", fmt.Errorf("invalid renewal quote price")
	}
	buf := make([]byte, 0, len(renewalQuoteDomain)+32+20+20+32+32+32+8*4)
	buf = append(buf, []byte(renewalQuoteDomain)...)
	buf = append(buf, common.LeftPadBytes(big.NewInt(chainID).Bytes(), 32)...)
	buf = append(buf, common.HexToAddress(vkAddress).Bytes()...)
	buf = append(buf, common.HexToAddress(escrowAddress).Bytes()...)
	buf = append(buf, hexToBytes32(paymentCommitment)...)
	buf = append(buf, hexToBytes32(extensionCommitment)...)
	buf = append(buf, common.LeftPadBytes(price.Bytes(), 32)...)
	u64 := make([]byte, 8)
	for _, value := range []int64{currentServiceEnd, newServiceEnd, confirmBy, quoteValidUntil} {
		binary.BigEndian.PutUint64(u64, uint64(value))
		buf = append(buf, u64...)
	}
	digest := ethcrypto.Keccak256Hash(buf)
	sig, err := ethcrypto.Sign(accounts.TextHash(digest[:]), privKey)
	if err != nil {
		return "", err
	}
	sig[64] += 27
	return "0x" + hex.EncodeToString(sig), nil
}

// ─── Credential lookup by paymentCommitment ───────────────────────────────────

// findCredentialsByPaymentCommitment locates a stored piece's credentials from
// the paymentCommitment the DO knows. Quote-only records (no commitmentHash yet)
// are ignored: nothing is stored for them, so nothing can be renewed.
func findCredentialsByPaymentCommitment(storage, paymentCommitment string) (PaymentCredentials, bool, error) {
	var empty PaymentCredentials
	target := strings.ToLower(strings.TrimSpace(paymentCommitment))
	if target == "" {
		return empty, false, nil
	}
	entries, err := os.ReadDir(paymentDir(storage))
	if os.IsNotExist(err) {
		return empty, false, nil
	}
	if err != nil {
		return empty, false, err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		payload, readErr := os.ReadFile(filepath.Join(paymentDir(storage), entry.Name()))
		if readErr != nil {
			continue
		}
		var creds PaymentCredentials
		if json.Unmarshal(payload, &creds) != nil {
			continue
		}
		if strings.TrimSpace(creds.CommitmentHash) == "" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(creds.PaymentCommitment), target) {
			return creds, true, nil
		}
	}
	return empty, false, nil
}

// ─── Chain writes ─────────────────────────────────────────────────────────────

// Both signers use the registration mutex and their own account locks.
func sendVKTransaction(
	cfg ServerConfig, label, contractName, functionName, contractAddr string,
	calldata []byte, details map[string]any,
) (string, error) {
	noteLockConfinedWork(label)
	if cfg.RPCURL == "" {
		return "", fmt.Errorf("%s: RPCURL not configured", label)
	}
	if cfg.VKPrivKeyHex == "" {
		return "", fmt.Errorf("%s: VKPrivKeyHex not configured", label)
	}
	privKey, err := ParseVKPrivKey(cfg.VKPrivKeyHex)
	if err != nil {
		return "", fmt.Errorf("%s: parse privkey: %w", label, err)
	}
	fromAddr := common.HexToAddress(cfg.VKAddress)
	if fromAddr != ethcrypto.PubkeyToAddress(privKey.PublicKey) || cfg.ChainID <= 0 {
		return "", fmt.Errorf("%s: wrong signing account or chain", label)
	}
	toAddr := common.HexToAddress(contractAddr)
	logAddress := fromAddr.Hex()
	if functionName == "confirmExtension" {
		logAddress = "" // Do not join the fee account and the VK in diagnostics.
	}

	fileRegMu.Lock()
	defer fileRegMu.Unlock()
	accountLock, lockErr := acquireAccountTxLock(fromAddr.Hex())
	if lockErr != nil {
		return "", fmt.Errorf("%s: %w", label, lockErr)
	}
	defer accountLock.Release()

	// estimateGas is also the precondition check: a call that would revert never
	// reaches the mempool.
	gasLimit, gasErr := rpcEstimateGas(cfg.RPCURL, fromAddr.Hex(), toAddr.Hex(), calldata, nil)
	logEthCall("vk:eth.estimateGas", cfg.RPCURL, cfg.ChainID, "eth", "estimateGas", toAddr.Hex(), logAddress, statusFromErr(gasErr), map[string]any{
		"gas_estimate":    gasLimit,
		"target_function": functionName,
	})
	if gasErr != nil {
		return "", fmt.Errorf("%s: estimateGas: %w", label, gasErr)
	}
	gasLimit = gasLimit * 12 / 10

	nonce, nonceErr := rpcAccountTransactionCount(cfg, fromAddr.Hex())
	logEthCall("vk:eth.getTransactionCount", cfg.RPCURL, cfg.ChainID, "eth", "getTransactionCount", "", logAddress, statusFromErr(nonceErr), map[string]any{
		"nonce":           nonce,
		"target_function": functionName,
	})
	if nonceErr != nil {
		return "", fmt.Errorf("%s: get nonce: %w", label, nonceErr)
	}
	confirmed, err := rpcGetConfirmedTransactionCountCtx(context.Background(), cfg.RPCURL, fromAddr.Hex())
	if err != nil || confirmed != nonce {
		return "", fmt.Errorf("%s: unresolved sender nonce", label)
	}

	gasPrice := big.NewInt(cfg.FixedGasPriceWei)
	if gasPrice.Sign() <= 0 {
		gasPrice = big.NewInt(1_000_000)
	}
	tx := types.NewTransaction(nonce, toAddr, big.NewInt(0), gasLimit, gasPrice, calldata)
	signedTx, signErr := types.SignTx(tx, types.NewEIP155Signer(big.NewInt(cfg.ChainID)), privKey)
	if signErr != nil {
		return "", fmt.Errorf("%s: sign tx: %w", label, signErr)
	}
	rawBytes, marshalErr := signedTx.MarshalBinary()
	if marshalErr != nil {
		return "", fmt.Errorf("%s: marshal tx: %w", label, marshalErr)
	}
	txHash, sendErr := rpcSendRawTransaction(cfg.RPCURL, rawBytes)
	if sendErr != nil {
		return "", fmt.Errorf("%s: broadcast unconfirmed", label)
	}
	if !strings.EqualFold(txHash, signedTx.Hash().Hex()) {
		return "", fmt.Errorf("%s: unexpected broadcast hash", label)
	}
	receipt, err := rpcWaitTransactionReceipt(cfg.RPCURL, txHash, 30*time.Second)
	if err != nil || receipt == nil || !strings.EqualFold(receipt.TransactionHash, txHash) {
		return "", fmt.Errorf("%s: receipt unconfirmed", label)
	}
	block, ok := new(big.Int).SetString(strings.TrimPrefix(receipt.BlockNumber, "0x"), 16)
	if !ok || block.Sign() <= 0 {
		return "", fmt.Errorf("%s: invalid receipt height", label)
	}
	record := *receipt
	if functionName == "confirmExtension" {
		record.TransactionHash = ""
	}
	logMinedTx("vk:"+contractName+"."+functionName, cfg.RPCURL, cfg.ChainID, logAddress, contractName, functionName, toAddr.Hex(), signedTx, &record, details)
	if decimalFromHex(receipt.Status) != "1" {
		return "", fmt.Errorf("%s: transaction did not succeed", label)
	}
	return txHash, nil
}

// extendServiceEndOnChain accepts the longer storage obligation. This is the
// liability half and must land before the escrow is confirmed.
func extendServiceEndOnChain(cfg ServerConfig, commitmentHash string, newServiceEnd int64) (string, error) {
	if cfg.FileRegistrationContract == "" {
		return "", fmt.Errorf("renewal: FileRegistrationContract not configured")
	}
	calldata := make([]byte, 0, 4+64)
	calldata = append(calldata, extendServiceEndSelector...)
	calldata = append(calldata, hexToBytes32(commitmentHash)...)
	sePad := make([]byte, 32)
	big.NewInt(newServiceEnd).FillBytes(sePad)
	calldata = append(calldata, sePad...)

	return sendVKTransaction(
		cfg, "renewal-extend-service-end", "FileRegistrationSC", "extendServiceEnd",
		cfg.FileRegistrationContract, calldata,
		nil,
	)
}

// The contract authenticates confirmation by the preimage. Its caller pays gas
// only. A transaction from the registered storage wallet would publicly join
// that wallet to the DO's payment commitment, even with no VK in the calldata.
// Never create or fund this independent account from the VK wallet.
func renewalConfirmationSender(cfg ServerConfig) (ServerConfig, error) {
	path := os.Getenv("FILETRUST_VK_RENEWAL_CONFIRM_KEY_FILE")
	if !filepath.IsAbs(path) {
		return ServerConfig{}, fmt.Errorf("renewal: independent confirmation key file required")
	}
	key, err := loadSigningKeyFile(path, "")
	if err != nil {
		return ServerConfig{}, fmt.Errorf("renewal: independent confirmation key unavailable")
	}
	private, err := ParseVKPrivKey(key)
	if err != nil || !common.IsHexAddress(cfg.VKAddress) {
		return ServerConfig{}, fmt.Errorf("renewal: invalid confirmation context")
	}
	sender := VKAddressFromKey(private)
	if strings.EqualFold(sender, cfg.VKAddress) {
		return ServerConfig{}, fmt.Errorf("renewal: storage wallet cannot open a payment commitment")
	}
	// This account has no VK heartbeat journal. The shared per-account
	// transaction lock still serializes its nonces across all workers.
	fee := ServerConfig{RPCURL: cfg.RPCURL, ChainID: cfg.ChainID, FixedGasPriceWei: cfg.FixedGasPriceWei,
		VKRegistryContract: cfg.VKRegistryContract, VKEscrowContract: cfg.VKEscrowContract,
		VKAddress: sender, VKPrivKeyHex: key}
	if registered, err := registryDecision(fee, "isRegisteredVaultKeeper(address)"); err != nil || registered {
		return ServerConfig{}, fmt.Errorf("renewal: cannot verify independent confirmation sender")
	}
	raw, err := rpcCall(cfg.RPCURL, "eth_getBalance", []any{sender, "latest"})
	balance, ok := new(big.Int).SetString(strings.TrimPrefix(raw, "0x"), 16)
	if err != nil || !ok || balance.Sign() <= 0 {
		return ServerConfig{}, fmt.Errorf("renewal: confirmation gas funds unavailable")
	}
	return fee, nil
}

// Only this zero-value call can use the independent confirmation account.
func confirmExtensionOnChain(cfg ServerConfig, paymentCommitment, extNullifier, extSecret string) (string, error) {
	if cfg.VKEscrowContract == "" {
		return "", fmt.Errorf("renewal: VKEscrowContract not configured")
	}
	fee, err := renewalConfirmationSender(cfg)
	if err != nil {
		return "", err
	}
	calldata := make([]byte, 0, 4+96)
	calldata = append(calldata, confirmExtensionSelector...)
	calldata = append(calldata, hexToBytes32(paymentCommitment)...)
	calldata = append(calldata, hexToBytes32(extNullifier)...)
	calldata = append(calldata, hexToBytes32(extSecret)...)

	return sendVKTransaction(
		fee, "renewal-confirm-extension", "VKEscrow", "confirmExtension",
		cfg.VKEscrowContract, calldata, nil,
	)
}

// ─── Chain reads ──────────────────────────────────────────────────────────────

type onChainExtension struct {
	PendingAmount       *big.Int
	PendingServiceEnd   int64
	ConfirmBy           int64
	ExtensionCommitment string
	ServiceEnd          int64
	ConfirmWindowOpen   bool
}

// A second handler or a reconciliation sweep may have advanced the
// agreement while the RPC was in flight. Serialize just the local commit,
// never remote calls, so a stale response cannot replace a funded secret.
var renewalWriteMu sync.Mutex

func saveRenewalTransition(storage string, before, after PaymentCredentials) error {
	renewalWriteMu.Lock()
	defer renewalWriteMu.Unlock()
	current, err := LoadPaymentCredentials(storage, before.CommitmentHash)
	if err != nil {
		return err
	}
	if current != before || before.CommitmentHash != after.CommitmentHash {
		return fmt.Errorf("renewal state changed, retry")
	}
	// Advance the local receipt term before clearing the pending consent.
	// On an interrupted write the next sweep can replay this idempotently.
	if after.ServiceEnd > before.ServiceEnd && after.PieceRoot != "" {
		meta, err := readMeta(storage, after.PieceRoot)
		if err != nil {
			return err
		}
		if meta.ServiceEnd < after.ServiceEnd {
			meta.ServiceEnd = after.ServiceEnd
			if err := writeMeta(storage, meta); err != nil {
				return err
			}
		}
	}
	return SavePaymentCredentials(storage, after)
}

// Opening a secret consents only to the term for which the VK signed it.
// A different term or price must not consume the stored consent after restart.
func matchesRenewalTerms(creds PaymentCredentials, status onChainExtension) bool {
	price, ok := new(big.Int).SetString(creds.ExtensionPriceWei, 10)
	return ok && price.Sign() > 0 && status.PendingAmount != nil && price.Cmp(status.PendingAmount) == 0 &&
		creds.ExtensionCommitment != "" && strings.EqualFold(status.ExtensionCommitment, creds.ExtensionCommitment) &&
		status.ServiceEnd == creds.ServiceEnd && status.PendingServiceEnd == creds.PendingServiceEnd &&
		status.ConfirmBy == creds.ExtensionConfirmBy
}

func readExtensionStatus(cfg ServerConfig, paymentCommitment string) (onChainExtension, error) {
	var status onChainExtension
	if cfg.VKEscrowContract == "" {
		return status, fmt.Errorf("renewal: VKEscrowContract not configured")
	}
	calldata := append(append([]byte{}, extensionStatusSelector...), hexToBytes32(paymentCommitment)...)
	raw, err := ethCallWords(cfg.RPCURL, cfg.VKEscrowContract, calldata, 6, "extensionStatus")
	if err != nil {
		return status, err
	}
	word := func(i int) *big.Int { return new(big.Int).SetBytes(raw[i*32 : (i+1)*32]) }
	// A malformed reply must never be treated as an expired or empty escrow.
	pending, deadline, current, open := word(1), word(2), word(4), word(5)
	if len(raw) != 192 || !pending.IsInt64() || !deadline.IsInt64() || !current.IsInt64() || open.BitLen() > 1 {
		return status, fmt.Errorf("renewal: invalid extensionStatus")
	}
	status.PendingAmount = word(0)
	status.PendingServiceEnd = pending.Int64()
	status.ConfirmBy = deadline.Int64()
	status.ExtensionCommitment = common.BytesToHash(raw[96:128]).Hex()
	status.ServiceEnd = current.Int64()
	status.ConfirmWindowOpen = open.Sign() != 0
	return status, nil
}

// ─── Sector keep-alive ────────────────────────────────────────────────────────

// extendSectorForRenewal pushes the piece's sector expiration out to cover the
// new term, so the expired-sector GC does not collect a piece that is now paid
// for further. In escrow-backed mode a sector holds exactly one piece, so this
// cannot affect another DO's data.
func extendSectorForRenewal(cfg ServerConfig, sectorID string, newServiceEnd int64) error {
	if strings.TrimSpace(sectorID) == "" {
		return fmt.Errorf("renewal: piece has no sector")
	}
	sector, err := readSector(cfg.Storage, sectorID)
	if err != nil {
		return fmt.Errorf("renewal: read sector: %w", err)
	}
	proofUntil := terminalProofExpiration(cfg, newServiceEnd)
	if sector.Expiration >= proofUntil {
		return nil // already covers the new term and terminal proof
	}
	sector.Expiration = proofUntil
	if sector.MaxServiceEnd < newServiceEnd {
		sector.MaxServiceEnd = newServiceEnd
	}
	if err := writeSector(cfg.Storage, sector); err != nil {
		return fmt.Errorf("renewal: persist sector expiration: %w", err)
	}
	log.Print("[renewal] sector retained for extended service and terminal proof")
	return nil
}

// ─── Reconciler: complete funded renewals ─────────────────────────────────────

// maxRenewalsPerSweep bounds one reconciler tick.
const maxRenewalsPerSweep = 16

// reconcileEscrowExtensions finishes every renewal the DO has funded: keep the
// sector alive, accept the longer obligation on-chain, then confirm the escrow.
//
// Order matters and is not an optimisation. If the process dies between the two
// chain calls, the VK is left holding a longer obligation than it is paid for —
// safe for the DO — and the next sweep confirms. The reverse order could pay a
// VK for an undisputable window.
func reconcileEscrowExtensions(cfg ServerConfig) {
	if cfg.VKEscrowContract == "" || cfg.FileRegistrationContract == "" {
		return
	}
	entries, err := os.ReadDir(paymentDir(cfg.Storage))
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		log.Print("[renewal] unable to list credentials")
		return
	}

	handled := 0
	for _, entry := range entries {
		if handled >= maxRenewalsPerSweep {
			return
		}
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		payload, readErr := os.ReadFile(filepath.Join(paymentDir(cfg.Storage), entry.Name()))
		if readErr != nil {
			continue
		}
		var creds PaymentCredentials
		if json.Unmarshal(payload, &creds) != nil {
			continue
		}
		// Only pieces this VK quoted a renewal for can be confirmed: the secret
		// is the consent proof and lives nowhere else.
		if creds.ExtensionCommitment == "" || creds.CommitmentHash == "" ||
			creds.PendingServiceEnd <= 0 {
			continue
		}

		prior := creds
		status, statusErr := readExtensionStatus(cfg, creds.PaymentCommitment)
		if statusErr != nil {
			log.Print("[renewal] extension status unavailable")
			continue
		}
		if status.PendingServiceEnd == 0 {
			// Nothing parked: either the DO has not funded it yet, or it is
			// already confirmed. Clear a quote the chain has moved past.
			if status.ServiceEnd == creds.PendingServiceEnd {
				creds.ServiceEnd = status.ServiceEnd
				if !renewalRegistrationActive(cfg, creds) {
					log.Print("[renewal] waiting for matching registered liability")
					continue
				}
				clearRenewalQuote(&creds)
				if saveErr := saveRenewalTransition(cfg.Storage, prior, creds); saveErr != nil {
					log.Print("[renewal] unable to persist recovered confirmation")
				}
			}
			continue
		}
		if !matchesRenewalTerms(creds, status) {
			log.Print("[renewal] pending funding differs from the accepted quote")
			continue
		}
		if !status.ConfirmWindowOpen {
			log.Print("[renewal] confirm window closed, DO may reclaim")
			clearRenewalQuote(&creds)
			if err := saveRenewalTransition(cfg.Storage, prior, creds); err != nil {
				log.Print("[renewal] unable to clear expired consent")
			}
			continue
		}

		handled++
		newServiceEnd := status.PendingServiceEnd
		if _, err := renewalConfirmationSender(cfg); err != nil {
			log.Print("[renewal] retaining original consent: ", err)
			continue
		}

		pieceMeta, metaErr := readMeta(cfg.Storage, creds.PieceRoot)
		if metaErr != nil {
			log.Print("[renewal] piece metadata unavailable")
			continue
		}
		if keepErr := extendSectorForRenewal(cfg, pieceMeta.SectorID, newServiceEnd); keepErr != nil {
			log.Print("[renewal] cannot extend sector retention")
			continue
		}

		// Liability first.
		if _, extendErr := extendServiceEndOnChain(cfg, creds.CommitmentHash, newServiceEnd); extendErr != nil {
			// A lost receipt or a previous sweep may already have committed
			// this exact obligation. Check live ownership and liability
			// instead of treating a revert message as proof.
			expected := creds
			expected.ServiceEnd = newServiceEnd
			if !renewalRegistrationActive(cfg, expected) {
				log.Print("[renewal] registered liability unconfirmed, retaining consent")
				continue
			}
			// Already accepted on a previous sweep — fall through and confirm.
		}

		// Payment second.
		_, confirmErr := confirmExtensionOnChain(
			cfg, creds.PaymentCommitment, creds.ExtNullifier, creds.ExtSecret,
		)
		if confirmErr != nil {
			log.Print("[renewal] escrow confirmation unverified, retaining consent")
			continue
		}

		creds.ServiceEnd = newServiceEnd
		clearRenewalQuote(&creds)
		if saveErr := saveRenewalTransition(cfg.Storage, prior, creds); saveErr != nil {
			log.Print("[renewal] unable to persist confirmed renewal")
			continue
		}
		log.Print("[renewal] confirmed, DO can re-fetch the receipt")
	}
}

func clearRenewalQuote(creds *PaymentCredentials) {
	creds.ExtNullifier = ""
	creds.ExtSecret = ""
	creds.ExtensionCommitment = ""
	creds.PendingServiceEnd = 0
	creds.ExtensionConfirmBy = 0
	creds.ExtensionPriceWei = ""
	creds.ExtensionQuotedAt = ""
}
