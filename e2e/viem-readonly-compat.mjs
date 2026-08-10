import { createPublicClient, http } from "viem";

const [rpcUrl, expectedChainId, transactionHash, portalAddress] = process.argv.slice(2);
if (!rpcUrl || !expectedChainId || !transactionHash || !portalAddress) {
  throw new Error("usage: viem-readonly-compat.mjs RPC CHAIN_ID TX_HASH PORTAL");
}

const client = createPublicClient({ transport: http(rpcUrl) });
const chainId = await client.getChainId();
if (chainId !== Number(expectedChainId)) throw new Error(`wrong chain ID ${chainId}`);
const blockNumber = await client.getBlockNumber();
if (blockNumber !== 1n) throw new Error(`wrong canonical block ${blockNumber}`);
const receipt = await client.getTransactionReceipt({ hash: transactionHash });
if (receipt.status !== "success" || receipt.blockNumber !== 1n) throw new Error("receipt mismatch");
const logs = await client.getLogs({ address: portalAddress, fromBlock: 1n, toBlock: "latest" });
if (logs.length !== 1 || logs[0].transactionHash.toLowerCase() !== transactionHash.toLowerCase()) {
  throw new Error("portal log mismatch");
}
const feeHistory = await client.request({ method: "eth_feeHistory", params: ["0x1", "latest", [50]] });
if (feeHistory.baseFeePerGas.length !== 2) throw new Error("fee history mismatch");
const proof = await client.request({ method: "eth_getProof", params: [portalAddress, [], "latest"] });
if (proof.address.toLowerCase() !== portalAddress.toLowerCase()) throw new Error("proof mismatch");
const trace = await client.request({ method: "debug_traceTransaction", params: [transactionHash, { tracer: "callTracer" }] });
if (trace.type !== "CALL") throw new Error("trace mismatch");
console.log(JSON.stringify({ status: "PASS", client: "viem", version: "2.55.11", chainId, blockNumber: Number(blockNumber), transactionHash }));
