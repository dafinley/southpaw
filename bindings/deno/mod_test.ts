import { checkPosture } from "./mod.ts";
import { loadWasmBindings } from "./loader.ts";
import { collectLinux } from "./collector.ts";
import { parseReport } from "../node/report.js";

function assert(ok: unknown, message: string) {
  if (!ok) throw new Error(message);
}

Deno.test("WASM evaluates Linux evidence and probe results with one policy", async () => {
  const wasm = await loadWasmBindings();
  const policy = new wasm.PreparedPolicy(`version: "1.0"
sandbox: {require_seccomp: true}
network:
  blocked_egress_probe: {ip: "192.0.2.1", port: 443, timeout_ms: 250}`);
  try {
    const plan = JSON.parse(policy.probes());
    assert(plan.metadata === null, "metadata should be off");
    assert(plan.blocked_egress.port === 443, "missing egress target");
    const mounts = new TextEncoder().encode("1 0 8:1 / / ro - overlay overlay rw");
    const proc_status = "Uid: 1001 1001\nGid: 1001 1001\nCapEff: 0\nSeccomp: 2";
    for (const [egress_probe, expected] of [
      ["connected", "fail"], ["denied", "pass"], ["timeout", "unknown"],
    ]) {
      const facts = JSON.stringify({ proc_status, egress_probe });
      const report = parseReport(policy.evaluate_linux(facts, mounts));
      assert(report.identity.effective_uid === 1001, "expected parsed effective UID");
      assert(report.checks["network.blocked_egress"] === expected, egress_probe);
      assert(report.status === (expected === "pass" ? "pass" : "fail"), "incorrect startup decision");
    }
  } finally {
    policy.free();
  }
});

Deno.test({
  name: "unavailable permissions never count as a successful check",
  permissions: { read: [new URL("./pkg/", import.meta.url)], net: false },
  async fn() {
    const report = await checkPosture({
      policyText: JSON.stringify({
        version: "1.0",
        network: {
          block_metadata: true,
          blocked_egress_probe: { ip: "192.0.2.1", port: 443, timeout_ms: 200 },
        },
      }),
    });
    assert(report.status === "fail", "expected fail-closed decision");
    assert(report.checks["identity.non_root"] === "unknown", "should not read proc");
    assert(report.checks["filesystem.root_writable"] === "unknown", "should not read mounts");
    assert(report.checks["network.metadata_reachable"] === "unknown", "missing metadata grant");
    assert(report.network.metadata_probe_attempted === false, "unexpected metadata probe");
    assert(report.checks["network.blocked_egress"] === "unknown", "no network permission");
    assert(("runtime.platform_unsupported" in report.checks) === (Deno.build.os !== "linux"),
      "unsupported platform is distinct from missing files");
  },
});

Deno.test("WASM handles a missing route identically for both probes", async () => {
  const wasm = await loadWasmBindings();
  const policy = new wasm.PreparedPolicy(JSON.stringify({
    version: "1.0",
    network: {
      block_metadata: true,
      blocked_egress_probe: { ip: "192.0.2.1", port: 443, timeout_ms: 200 },
    },
  }));
  try {
    const facts = JSON.stringify({
      proc_status: "Uid: 1001 1001\nGid: 1001 1001\nCapEff: 0",
      metadata_probe: "network_unreachable",
      egress_probe: "network_unreachable",
    });
    const mounts = new TextEncoder().encode("1 0 8:1 / / ro - overlay overlay rw");
    const report = parseReport(policy.evaluate_linux(facts, mounts));
    assert(report.status === "pass", "no route should permit startup");
    assert(report.network.metadata_reachable === false, "metadata reachability was inconclusive");
    assert(report.checks["network.blocked_egress"] === "pass", "expected blocked egress");
  } finally {
    policy.free();
  }
});

Deno.test("invalid network policy is rejected before a probe", async () => {
  try {
    await checkPosture({
      policyText: 'version: "1.0"\nnetwork: {blocked_egress_probe: {ip: "192.0.2.1", port: 0, timeout_ms: 200}}',
    });
  } catch (error) {
    assert(String(error).includes("positive port"), String(error));
    return;
  }
  throw new Error("invalid policy was accepted");
});

Deno.test("TCP check connects only to the configured local listener", async () => {
  const listener = Deno.listen({ hostname: "127.0.0.1", port: 0 });
  try {
    const { facts } = await collectLinux({
      metadata: null,
      blocked_egress: { ip: "127.0.0.1", port: listener.addr.port, timeout_ms: 500 },
    });
    assert(facts.egress_probe === "connected", "loopback check did not connect");
    assert(facts.metadata_probe === undefined, "unexpected metadata probe");
  } finally {
    listener.close();
  }
});
