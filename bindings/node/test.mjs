import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { checkPosture } from "./index.js";
import { parseReport } from "./report.js";

const policyFile = fileURLToPath(new URL("../../examples/languages/node-bun/southpaw.yaml", import.meta.url));
const report = await checkPosture({ policyFile });
assert.ok(["pass", "fail", "unknown"].includes(report.checks["identity.non_root"]));
assert.equal(report.fail_threshold, 10);
assert.equal(report.network.metadata_probe_attempted, false);
await assert.rejects(checkPosture({ policyFile: policyFile + ".missing" }), /southpaw check failed/);

for (const invalid of [
  {}, null, { ...report, status: "unexpected" }, { ...report, checks: {} },
  { ...report, status: "pass", checks: { test: "unknown" } },
  { ...report, risk_total: -1 }, { ...report, findings: [{}] },
]) {
  assert.throws(() => parseReport(JSON.stringify(invalid)), /Invalid Southpaw/);
}
console.log("Southpaw native checks passed");
