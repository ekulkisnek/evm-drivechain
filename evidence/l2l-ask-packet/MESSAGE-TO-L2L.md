# Message to L2L (copy-paste)

Hi — we run **EVM Drivechain**, a Reth-based BIP300/301 sidechain (slot **6**, chain ID **1337**), intended as a modern EVM path (not a production mainnet launch).

We peer **public SIGNET** successfully and completed a **private regtest E2E** (deposit → real node BMM → EVM head advances → restart conserves head/supply). `production_authorized` is **false**; no mainnet value.

**Blocker:** without SIGNET challenge / miner keys we cannot get proposal ACKs mined, so slot 6 cannot activate on public SIGNET.

**Ask:** can L2L (or a signet miner) **mine/ACK our CreateSidechainProposal for slot 6**, or tell us **how to get testnet miner access**? We can peer, submit the exact declaration JSON, and be ready for a coordinated mine window.

We are **not** asking for parent consensus changes, production authorization, or custody of any value.

**Attachments:** `sidechain-proposal-slot6-v1.json`, `ONE-PAGE-STATUS.md`.
