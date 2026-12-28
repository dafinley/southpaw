interface Target {
  ip: string;
  port: number;
  timeout_ms: number;
}

interface ProbePlan {
  metadata: Target | null;
  blocked_egress: Target | null;
}

async function read(path: string): Promise<Uint8Array | undefined> {
  try {
    const permission = await Deno.permissions.query({ name: "read", path });
    if (permission.state === "granted") return await Deno.readFile(path);
  } catch {
    // Kernel files may be missing or require additional runtime permissions.
  }
}

async function text(path: string): Promise<string | undefined> {
  const bytes = await read(path);
  if (!bytes) return undefined;
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return undefined;
  }
}

async function probe(target: Target | null): Promise<string | undefined> {
  if (!target) return undefined;
  const { ip, port, timeout_ms } = target;
  const host = ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
  try {
    const permission = await Deno.permissions.query({ name: "net", host });
    if (permission.state !== "granted") return undefined;
    const connection = await Deno.connect({
      hostname: ip,
      port,
      signal: AbortSignal.timeout(timeout_ms),
    });
    connection.close();
    return "connected";
  } catch (err) {
    // A denied Deno permission is missing evidence, not an OS firewall decision.
    if (err instanceof Deno.errors.NotCapable) return undefined;
    if (err instanceof Deno.errors.PermissionDenied) return "denied";
    if (err instanceof Deno.errors.NetworkUnreachable) return "network_unreachable";
    if (err instanceof Deno.errors.ConnectionRefused) return "refused";
    if (err instanceof Deno.errors.TimedOut ||
      (err instanceof DOMException && ["AbortError", "TimeoutError"].includes(err.name))) {
      return "timeout";
    }
    return "error";
  }
}

export async function collectLinux(plan: ProbePlan) {
  const facts = {
    proc_status: await text("/proc/self/status"),
    apparmor_enabled: await text("/sys/module/apparmor/parameters/enabled"),
    apparmor_profile: await text("/proc/self/attr/apparmor/current"),
    selinux_enforce: await text("/sys/fs/selinux/enforce"),
    attr_current: await text("/proc/self/attr/current"),
    metadata_probe: await probe(plan.metadata),
    egress_probe: await probe(plan.blocked_egress),
  };
  const mountinfo = await read("/proc/self/mountinfo") ?? new Uint8Array();
  return { facts, mountinfo };
}
