import { loadWasmBindings } from "./loader.ts";
import { collectLinux } from "./collector.ts";
import { parseReport } from "../node/report.js";

export type PostureStatus = "pass" | "warn" | "fail" | "degraded";

export interface Finding {
  id: string;
  section: string;
  message: string;
  severity: "info" | "warn" | "fail";
  score: number;
  details?: Record<string, string>;
}

export interface PostureReport {
  status: PostureStatus;
  checks: Record<string, "pass" | "fail" | "unknown">;
  risk_total: number;
  warn_threshold: number;
  fail_threshold: number;
  findings: Finding[];
  identity: Record<string, unknown>;
  filesystem: Record<string, unknown>;
  sandbox: Record<string, unknown>;
  network: Record<string, unknown>;
}

export interface CheckPostureOptions {
  policyFile?: string;
  policyText?: string;
  formatHint?: "yaml" | "yml" | "json";
}

export async function checkPosture(
  options: CheckPostureOptions = {},
): Promise<PostureReport> {
  const policyText = options.policyText ??
    (options.policyFile ? await Deno.readTextFile(options.policyFile) : undefined);

  if (!policyText) {
    throw new Error("Provide policyText or policyFile");
  }

  const wasm = await loadWasmBindings();
  const hint = options.formatHint ?? inferFormatHint(options.policyFile);
  if (Deno.build.os !== "linux") {
    return parseReport(wasm.check_posture_json_from_policy_text(policyText, hint));
  }
  const policy = new wasm.PreparedPolicy(policyText, hint);
  try {
    const { facts, mountinfo } = await collectLinux(JSON.parse(policy.probes()));
    return parseReport(policy.evaluate_linux(JSON.stringify(facts), mountinfo));
  } finally {
    policy.free();
  }
}

function inferFormatHint(policyFile?: string): "yaml" | "json" | undefined {
  if (!policyFile) return undefined;
  if (policyFile.endsWith(".json")) return "json";
  if (policyFile.endsWith(".yaml") || policyFile.endsWith(".yml")) return "yaml";
  return undefined;
}

if (import.meta.main) {
  try {
    const report = await checkPosture({ policyFile: "./southpaw.yaml" });
    console.log(JSON.stringify(report, null, 2));
    Deno.exitCode = report.status === "fail" ? 2 : report.status === "pass" ? 0 : 1;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`error: ${message}`);
    Deno.exitCode = 2;
  }
}

