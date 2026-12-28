use southpaw_core::{evaluate_linux_snapshot, LinuxSnapshot, Policy};
use wasm_bindgen::prelude::*;

fn js_error(error: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&format!("southpaw check failed: {error}"))
}

#[wasm_bindgen]
pub struct PreparedPolicy(Policy);

#[wasm_bindgen]
impl PreparedPolicy {
    #[wasm_bindgen(constructor)]
    pub fn new(text: &str, hint: Option<String>) -> Result<PreparedPolicy, JsValue> {
        Policy::from_str(text, hint.as_deref())
            .map(Self)
            .map_err(js_error)
    }

    pub fn probes(&self) -> Result<String, JsValue> {
        serde_json::to_string(&self.0.network.probes()).map_err(js_error)
    }

    pub fn evaluate_linux(&self, facts: &str, mountinfo: Vec<u8>) -> Result<String, JsValue> {
        // Send mountinfo as raw bytes so a non-UTF-8 row never masks other mounts.
        let mut snapshot: LinuxSnapshot = serde_json::from_str(facts).map_err(js_error)?;
        snapshot.mountinfo = mountinfo;
        let report = evaluate_linux_snapshot(&self.0, snapshot).map_err(js_error)?;
        serde_json::to_string(&report).map_err(js_error)
    }
}

// Without host evidence, preserve the original unsupported-platform behavior.
#[wasm_bindgen]
pub fn check_posture_json_from_policy_text(
    policy_text: String,
    format_hint: Option<String>,
) -> Result<String, JsValue> {
    southpaw_core::check_posture_json_from_policy_str(&policy_text, format_hint.as_deref())
        .map_err(js_error)
}
