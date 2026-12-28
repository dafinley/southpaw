const object = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const uint32 = (v) => Number.isInteger(v) && v >= 0 && v <= 0xffffffff;
const text = (v) => typeof v === "string" && v.length > 0;

export function parseReport(json) {
  const report = JSON.parse(json);
  if (
    !object(report) ||
    !["pass", "warn", "degraded", "fail"].includes(report.status) ||
    !["identity", "filesystem", "sandbox", "network", "checks"].every((key) => object(report[key])) ||
    ![report.risk_total, report.warn_threshold, report.fail_threshold].every(uint32) ||
    report.warn_threshold === 0 || report.warn_threshold > report.fail_threshold ||
    (report.status === "pass" && report.risk_total >= report.warn_threshold) ||
    !Array.isArray(report.findings)
  ) {
    throw new Error("Invalid Southpaw report");
  }

  const checks = Object.entries(report.checks);
  if (!checks.length || checks.some(([id, outcome]) =>
    !id || !["pass", "fail", "unknown"].includes(outcome) ||
    (report.status === "pass" && outcome !== "pass")
  )) {
    throw new Error("Invalid Southpaw check outcome");
  }
  for (const finding of report.findings) {
    if (
      !object(finding) || ![finding.id, finding.section, finding.message].every(text) ||
      !["info", "warn", "fail"].includes(finding.severity) || !uint32(finding.score) ||
      (report.status === "pass" && finding.severity !== "info") ||
      (finding.details !== undefined && (!object(finding.details) ||
        !Object.values(finding.details).every((value) => typeof value === "string")))
    ) {
      throw new Error("Invalid Southpaw finding");
    }
  }
  return report;
}
