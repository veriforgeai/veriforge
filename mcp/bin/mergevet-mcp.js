#!/usr/bin/env node

import { access } from "node:fs/promises";

const serverUrl = new URL("../dist/index.js", import.meta.url);

try {
  await access(serverUrl);
} catch {
  console.error("mergevet-mcp is not built yet. Run `npm run build` from the repository root.");
  process.exit(1);
}

const { runMergeVetMcpServer } = await import(serverUrl);
await runMergeVetMcpServer();
