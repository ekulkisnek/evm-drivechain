import { JsonRpcProvider, getAddress } from "ethers";

const [rpcUrl, expectedChainId, transactionHash, portalAddress] = process.argv.slice(2);
if (!rpcUrl || !expectedChainId || !transactionHash || !portalAddress) {
  throw new Error(
    "usage: node ethers-readonly-compat.mjs <rpc-url> <chain-id> <tx-hash> <portal-address>",
  );
}

const provider = new JsonRpcProvider(rpcUrl, Number(expectedChainId), {
  staticNetwork: true,
});
const network = await provider.getNetwork();
if (network.chainId !== BigInt(expectedChainId)) {
  throw new Error(`wrong chain id ${network.chainId}`);
}

const blockNumber = await provider.getBlockNumber();
if (blockNumber !== 1) throw new Error(`wrong block number ${blockNumber}`);

const block = await provider.getBlock(blockNumber);
if (!block || block.number !== blockNumber || block.hash === null) {
  throw new Error("canonical block unavailable");
}

const receipt = await provider.getTransactionReceipt(transactionHash);
if (!receipt || receipt.status !== 1 || receipt.blockNumber !== blockNumber) {
  throw new Error("canonical receipt mismatch");
}
if (receipt.to !== getAddress(portalAddress)) {
  throw new Error(`receipt destination mismatch ${receipt.to}`);
}

const transaction = await provider.getTransaction(transactionHash);
if (!transaction || transaction.blockNumber !== blockNumber) {
  throw new Error("canonical transaction unavailable");
}

// Exercise historical state against the packaged persistent provider. These
// reads must continue to resolve after restart; serving only mutable `latest`
// state is insufficient for standard archive/indexer consumers.
const genesis = await provider.getBlock(0);
if (!genesis || genesis.number !== 0 || genesis.hash === null) {
  throw new Error("genesis block unavailable through archive RPC");
}
const portalCodeAtGenesis = await provider.getCode(portalAddress, 0);
if (portalCodeAtGenesis === "0x") {
  throw new Error("portal genesis code unavailable through archive RPC");
}
const senderNonceAtGenesis = await provider.getTransactionCount(transaction.from, 0);
const senderNonceAtImport = await provider.getTransactionCount(transaction.from, blockNumber);
if (senderNonceAtGenesis !== 0 || senderNonceAtImport !== 1) {
  throw new Error(
    `historical nonce mismatch genesis=${senderNonceAtGenesis} import=${senderNonceAtImport}`,
  );
}

const logs = await provider.getLogs({
  address: portalAddress,
  fromBlock: blockNumber,
  toBlock: "latest",
});
if (logs.length !== 1 || logs[0].transactionHash !== transactionHash) {
  throw new Error("portal log mismatch");
}

const feeData = await provider.getFeeData();
if (feeData.gasPrice === null || feeData.maxFeePerGas === null) {
  throw new Error("fee data unavailable");
}

const code = await provider.getCode(portalAddress, "latest");
if (code === "0x") throw new Error("portal code unavailable");

console.log(
  JSON.stringify({
    status: "PASS",
    client: "ethers",
    version: "6.17.0",
    chainId: network.chainId.toString(),
    blockNumber,
    blockHash: block.hash,
    transactionHash,
    logCount: logs.length,
    archiveGenesisHash: genesis.hash,
    senderNonceAtGenesis,
    senderNonceAtImport,
  }),
);
