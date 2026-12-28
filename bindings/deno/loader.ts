export type SouthpawWasmModule = {
  PreparedPolicy: new (text: string, hint?: string) => {
    probes(): string;
    evaluate_linux(facts: string, mountinfo: Uint8Array): string;
    free(): void;
  };
  check_posture_json_from_policy_text: (
    policyText: string,
    formatHint?: string | null,
  ) => string;
};

export async function loadWasmBindings(): Promise<SouthpawWasmModule> {
  try {
    // The generated module is optional until the first call.
    const modulePath = "./pkg/southpaw_deno_wasm.js";
    const mod = await import(modulePath);
    if (typeof mod.default === "function") {
      await mod.default();
    }
    if (typeof mod.check_posture_json_from_policy_text !== "function" ||
        typeof mod.PreparedPolicy !== "function") {
      throw new Error("Incompatible generated WASM module");
    }
    return mod as SouthpawWasmModule;
  } catch (err) {
    throw new Error(
      "Could not load Southpaw WASM. Run make build-deno and allow reading bindings/deno/pkg. " +
        String(err),
    );
  }
}
