import hardhatEthers from "@nomicfoundation/hardhat-ethers";
import { defineConfig } from "hardhat/config";

export default defineConfig({
  plugins: [hardhatEthers],
  networks: {
    evmdc: {
      type: "http",
      chainType: "l1",
      chainId: 1337,
      url: process.env.EVMDC_RPC_URL ?? "http://127.0.0.1:1",
      accounts: "remote",
    },
  },
});
