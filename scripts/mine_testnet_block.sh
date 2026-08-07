#!/bin/sh
set -eu

# The stock enforcer's signet-only GenerateBlocks endpoint creates a correctly
# signed block from its own block template. This avoids dependence on mutable
# miner files installed inside a disposable enforcer container.
sh scripts/grpc_call.sh WalletService/GenerateBlocks '{}'
