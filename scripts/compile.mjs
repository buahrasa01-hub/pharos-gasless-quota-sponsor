#!/usr/bin/env node
// Compile contracts/*.sol with solc-js into artifacts/<Name>.json
// ({ contractName, abi, bytecode, deployedBytecode, compiler }).
// Usage: npm install   (installs the solc devDependency)
//        npm run compile
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

let solc;
try {
  solc = (await import("solc")).default;
} catch {
  console.error("solc not installed. Run: npm install");
  process.exit(2);
}

const sources = {};
for (const name of ["QuotaSponsor.sol", "IdentityProbe.sol"]) {
  sources[name] = { content: readFileSync(join(root, "contracts", name), "utf8") };
}

const input = {
  language: "Solidity",
  sources,
  settings: {
    optimizer: { enabled: true, runs: 200 },
    outputSelection: {
      "*": { "*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"] },
    },
  },
};

const output = JSON.parse(solc.compile(JSON.stringify(input)));
const errors = (output.errors ?? []).filter((e) => e.severity === "error");
for (const e of output.errors ?? []) {
  console.error(e.formattedMessage ?? e.message);
}
if (errors.length > 0) process.exit(1);

mkdirSync(join(root, "artifacts"), { recursive: true });
for (const [file, contracts] of Object.entries(output.contracts ?? {})) {
  for (const [name, artifact] of Object.entries(contracts)) {
    if (!artifact.evm.deployedBytecode.object) continue; // interfaces
    const path = join(root, "artifacts", `${name}.json`);
    writeFileSync(
      path,
      JSON.stringify(
        {
          contractName: name,
          sourceFile: `contracts/${file}`,
          compiler: solc.version(),
          abi: artifact.abi,
          bytecode: "0x" + artifact.evm.bytecode.object,
          deployedBytecode: "0x" + artifact.evm.deployedBytecode.object,
        },
        null,
        2,
      ) + "\n",
    );
    console.log(`wrote artifacts/${name}.json (${artifact.evm.deployedBytecode.object.length / 2} bytes deployed)`);
  }
}
