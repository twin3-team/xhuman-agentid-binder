#!/usr/bin/env bash
# Verify XHumanAgentBinder on BscScan (needs ETHERSCAN_API_KEY; Etherscan v2 key works for BSC).
# Usage: ETHERSCAN_API_KEY=... ./scripts/verify.sh <chain: 56|97> <binder> <registry> <sbt> <signer> <owner>
set -euo pipefail
CHAIN=$1; ADDR=$2; REG=$3; SBT=$4; SIGNER=$5; OWNER=$6
ARGS=$(cast abi-encode "constructor(address,address,address,address)" "$REG" "$SBT" "$SIGNER" "$OWNER")
forge verify-contract "$ADDR" src/XHumanAgentBinder.sol:XHumanAgentBinder \
  --chain "$CHAIN" --verifier etherscan --etherscan-api-key "$ETHERSCAN_API_KEY" \
  --constructor-args "$ARGS" --watch
