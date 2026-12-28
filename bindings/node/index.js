import { createRequire } from "node:module";
import { parseReport } from "./report.js";

const require = createRequire(import.meta.url);

function loadNativeBinding() {
  const candidates = [
    `./prebuilds/${process.platform}-${process.arch}.node`,
    "./native/index.node",
    "./index.node",
  ];

  const errors = [];
  for (const candidate of candidates) {
    try {
      return require(candidate);
    } catch (err) {
      errors.push(String(err));
    }
  }

  throw new Error(
    `Cannot load the Southpaw addon for ${process.platform}-${process.arch}.\n` +
      "Prebuilds target Linux x64 and arm64 with glibc. From a source checkout run:\n" +
      "  npm run build:native --prefix bindings/node\n\n" +
      "Expected one of: " + candidates.join(", ") + "\n" +
      "See bindings/node/README.md for details.\n\n" +
      "Errors: " + errors.join(" | ")
  );
}

export async function checkPosture(options = {}) {
  const native = loadNativeBinding();
  const policyFile = options.policyFile ?? null;
  const json = native.checkPostureJson(policyFile);
  return parseReport(json);
}

