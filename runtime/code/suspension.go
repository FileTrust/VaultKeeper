package main

import (
	"fmt"
	"strings"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
)

// Use the registry's effective decision, never the discovery profile's active
// bit. A missed enforcement callback leaves that bit unchanged.
func registryVKRead(cfg ServerConfig, signature string, words int) ([]byte, error) {
	if cfg.RPCURL == "" || !common.IsHexAddress(cfg.VKAddress) || !common.IsHexAddress(cfg.VKRegistryContract) {
		return nil, fmt.Errorf("%w: registry binding unavailable", ErrRPCUnavailable)
	}
	data := append(ethcrypto.Keccak256([]byte(signature))[:4],
		common.LeftPadBytes(common.HexToAddress(cfg.VKAddress).Bytes(), 32)...)
	return ethCallWords(cfg.RPCURL, cfg.VKRegistryContract, data, words, "VaultKeeperRegistry")
}

func registryDecision(cfg ServerConfig, signature string) (bool, error) {
	result, err := registryVKRead(cfg, signature, 1)
	if err != nil {
		return false, err
	}
	if len(result) != 32 || !isZeroWord(result[:31]) || result[31] > 1 {
		return false, fmt.Errorf("%w: invalid registry decision", ErrRPCUnavailable)
	}
	return result[31] == 1, nil
}

func vaultKeeperEligibleOnChain(cfg ServerConfig) (bool, error) {
	return registryDecision(cfg, "isEligibleVaultKeeper(address)")
}

// The exact authenticated local transfer may have already registered before
// suspension (e.g. a lost receipt). Only an existing matching record may resume.
// A quote, a reservation or stored bytes alone do not authorize a new file.
func allowStoreDuringRecovery(cfg ServerConfig, req StoreReq, stored *PieceMeta) (bool, error) {
	if cfg.VKRegistryContract == "" && cfg.FileRegistrationContract == "" &&
		cfg.VKEscrowContract == "" && cfg.CapacityProofContract == "" {
		return true, nil // Unbound local storage has no on-chain agreements.
	}
	eligible, err := vaultKeeperEligibleOnChain(cfg)
	if eligible || stored == nil || !common.IsHexAddress(cfg.FileRegistrationContract) ||
		stored.TransferID == "" || stored.TransferID != req.TransferID || req.CommitmentNonce == "" {
		return eligible, err
	}
	commitment, hashErr := computeCommitmentHash(stored.PieceRoot, req.CommitmentNonce)
	if hashErr != nil {
		return false, hashErr
	}
	record, readErr := rpcGetFileStorageRecord(cfg.RPCURL, cfg.FileRegistrationContract, commitment)
	if readErr != nil {
		return false, readErr
	}
	if record.Exists && strings.EqualFold(record.VKAddress, cfg.VKAddress) &&
		strings.EqualFold(record.SectorRoot, stored.SectorRoot) &&
		strings.EqualFold(record.DeletionAuthHash, req.DeletionAuthHash) {
		return true, nil
	}
	return false, err
}

// Recovery replaces a scheduled heartbeat, using the same account lock,
// chain binding and durable signed-transaction journal. The registry checks
// eligibility again at execution. It also updates the heartbeat on success.
// A failed or unsupported read can never request activation.
func dueForRegistryRecovery(cfg ServerConfig) bool {
	if cfg.VKRegistryABIPath == "" {
		return false
	}
	raw, err := registryVKRead(cfg, "getSuspensionStatus(address)", 8)
	if err != nil || len(raw) != 8*32 {
		return false
	}
	for i := 0; i < 8; i++ {
		word := raw[i*32 : (i+1)*32]
		if i == 1 || i == 2 {
			if !isZeroWord(word[:24]) {
				return false
			}
		} else if !isZeroWord(word[:31]) || word[31] > 1 {
			return false
		}
	}
	yes := func(i int) bool { return raw[(i+1)*32-1] == 1 }
	// known, pending, not voluntarily inactive, sufficiently staked,
	// permissionlessly recoverable, not yet eligible.
	return yes(0) && !isZeroWord(raw[32:64]) && yes(3) && !yes(4) && yes(5) && yes(6) && !yes(7)
}

// A restricted VK may still announce its existing identity. Never report
// startup success for a different peer or use the update path to reactivate.
func registeredPeerID(cfg ServerConfig, parsed abi.ABI) (string, error) {
	raw, err := registryVKRead(cfg, "vaultKeeperPeerId(address)", 2)
	if err != nil {
		return "", err
	}
	values, err := parsed.Unpack("vaultKeeperPeerId", raw)
	if err != nil || len(values) != 1 {
		return "", fmt.Errorf("invalid registered peer ID")
	}
	peer, ok := values[0].(string)
	if !ok {
		return "", fmt.Errorf("unexpected peer ID type")
	}
	return peer, nil
}
