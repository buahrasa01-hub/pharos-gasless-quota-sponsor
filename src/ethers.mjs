// Resolve ethers v6 without forcing an install in this repo:
//   1. a normal `ethers` dependency if the user installed one, else
//   2. the shared local ethers-env checkout used by this workspace.
// No keys are read here; signing functions take a signer object from the
// caller and this module never touches the filesystem for secrets.
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { join } from "node:path";

const require = createRequire(import.meta.url);

function loadEthers() {
  try {
    return require("ethers");
  } catch {
    const fallback = join(
      homedir(),
      "workspace",
      "tools",
      "ethers-env",
      "node_modules",
      "ethers",
    );
    return require(fallback);
  }
}

export const ethers = loadEthers();
