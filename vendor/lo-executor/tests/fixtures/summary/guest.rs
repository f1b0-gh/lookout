//! Maintained pure summary fixture; no external effects or host imports.
#![deny(unsafe_code)]
use serde::Deserialize;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    alerts: Vec<Alert>,
    inventory: Inventory,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Alert {
    asset: String,
    severity: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    devices: Vec<Device>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Device {
    asset_id: String,
    business_critical: bool,
}
fn summarize(input: &str) -> Result<String, String> {
    if input.len() > 8192 {
        return Err("input_bound".into());
    }
    let input: Input = serde_json::from_str(input).map_err(|_| "input_contract")?;
    let mut matched_assets = 0;
    let mut high_priority = 0;
    for alert in &input.alerts {
        if let Some(device) = input
            .inventory
            .devices
            .iter()
            .find(|d| d.asset_id == alert.asset)
        {
            matched_assets += 1;
            if alert.severity == "high" && device.business_critical {
                high_priority += 1;
            }
        }
    }
    Ok(
        serde_json::json!({"high_priority":high_priority,"matched_assets":matched_assets})
            .to_string(),
    )
}
// Canonical ABI glue requires unsafe code; the summary itself uses safe Rust.
#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod component {
    wit_bindgen::generate!({ inline: "
        package lo:executor-summary;
        world summary { export summarize: async func(input: string) -> result<string, string>; }
    " });
    struct Summary;
    impl Guest for Summary {
        async fn summarize(input: String) -> Result<String, String> {
            super::summarize(&input)
        }
    }
    export!(Summary);
}
