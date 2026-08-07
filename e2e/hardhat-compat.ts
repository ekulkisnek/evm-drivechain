import { network } from "hardhat";
import { readFileSync } from "node:fs";

const transactionHash = process.env.EVMDC_TRANSACTION_HASH;
const portalAddress = process.env.EVMDC_PORTAL_ADDRESS;
if (transactionHash === undefined || portalAddress === undefined) {
  throw new Error("missing EVMDC transaction or portal compatibility input");
}

const { ethers } = await network.create("evmdc");
const provider = ethers.provider;
const resolvedNetwork = await provider.getNetwork();
if (resolvedNetwork.chainId !== 1337n) {
  throw new Error(`wrong chain ID ${resolvedNetwork.chainId}`);
}

const receipt = await provider.getTransactionReceipt(transactionHash);
if (receipt === null || receipt.status !== 1 || receipt.blockNumber !== 1) {
  throw new Error("Hardhat canonical receipt mismatch");
}
if (receipt.to?.toLowerCase() !== portalAddress.toLowerCase()) {
  throw new Error("Hardhat portal destination mismatch");
}

const transaction = await provider.getTransaction(transactionHash);
if (transaction === null) throw new Error("Hardhat canonical transaction unavailable");
const [genesis, imported, portalCode, nonceAtGenesis, nonceAtImport] = await Promise.all([
  provider.getBlock(0),
  provider.getBlock(1),
  provider.getCode(portalAddress, 0),
  provider.getTransactionCount(transaction.from, 0),
  provider.getTransactionCount(transaction.from, 1),
]);
if (genesis?.number !== 0 || imported?.number !== 1 || portalCode === "0x") {
  throw new Error("Hardhat historical block or portal state unavailable");
}
if (nonceAtGenesis !== 0 || nonceAtImport !== 1) {
  throw new Error(`Hardhat historical nonce mismatch ${nonceAtGenesis}/${nonceAtImport}`);
}

const trace = await provider.send("debug_traceTransaction", [
  transactionHash,
  { tracer: "callTracer" },
]);
if (trace?.type !== "CALL") throw new Error("Hardhat call trace mismatch");

const safeArtifact = JSON.parse(
  readFileSync(
    new URL(
      "./node_modules/@safe-global/safe-smart-account/build/artifacts/contracts/Safe.sol/Safe.json",
      import.meta.url,
    ),
    "utf8",
  ),
);
const factoryArtifact = JSON.parse(
  readFileSync(
    new URL(
      "./node_modules/@safe-global/safe-smart-account/build/artifacts/contracts/proxies/SafeProxyFactory.sol/SafeProxyFactory.json",
      import.meta.url,
    ),
    "utf8",
  ),
);
const [safeDeploymentGas, factoryDeploymentGas] = await Promise.all([
  provider.estimateGas({ from: transaction.from, data: safeArtifact.bytecode }),
  provider.estimateGas({ from: transaction.from, data: factoryArtifact.bytecode }),
]);
if (safeDeploymentGas === 0n || factoryDeploymentGas === 0n) {
  throw new Error("upstream Safe deployment did not execute through node estimation");
}

console.log(
  JSON.stringify({
    status: "PASS",
    client: "hardhat-ethers",
    hardhatVersion: "3.12.0",
    pluginVersion: "4.0.15",
    ethersVersion: "6.17.0",
    chainId: resolvedNetwork.chainId.toString(),
    blockNumber: imported.number,
    transactionHash,
    archiveGenesisHash: genesis.hash,
    safeVersion: "1.5.0",
    safeDeploymentGas: safeDeploymentGas.toString(),
    safeFactoryDeploymentGas: factoryDeploymentGas.toString(),
  }),
);
