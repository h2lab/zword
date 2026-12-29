//! Interpret the memory transfers of one selected Thumb function using caller-supplied SVD data.
mod catalog;
mod thumb;

use anyhow::Result;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

struct Transfer {
    site: u64,
    address: Option<u64>,
    width_bits: u32,
    direction: &'static str,
    method: String,
    value: Option<u64>,
    slice: Option<(u32, u32)>,
}

/// Parse and count the same register views used for interpreting machine transfers.
pub fn catalog_summary(bytes: &[u8]) -> Result<Value> {
    Ok(catalog::Catalog::parse(bytes)?.summary())
}

/// Produce schema-1 evidence. Addresses refer to the transfer, not a pseudocode line anchor.
pub fn explain(elf: &[u8], entry: u64, svd: &[u8]) -> Result<Value> {
    let catalog = catalog::Catalog::parse(svd)?;
    let digest = format!("{:x}", Sha256::digest(svd));
    let (function, transfers) = thumb::observe(elf, entry, &catalog)?;
    let records = transfers.into_iter().map(|t| {
        let interpretation = catalog.interpret(t.address, t.width_bits, t.direction, t.value, t.slice, &digest);
        json!({
            "schema": 1, "engine": "zword", "function": function, "site": format!("{:#x}", t.site),
            "observed": {"address": t.address.map(|a| format!("{a:#x}")), "width_bits": t.width_bits,
                         "direction": t.direction, "method": t.method, "value": t.value, "slice": t.slice},
            "svd": interpretation
        })
    }).collect::<Vec<_>>();
    let mut evidence = json!({"schema": 1, "records": records});
    if !catalog.warnings.is_empty() {
        evidence["warnings"] = json!(catalog.warnings);
    }
    Ok(evidence)
}

/// Render a record emitted by `explain` for the native annotation store.
pub fn render(record: &Value) -> String {
    let obs = &record["observed"];
    let svd = &record["svd"];
    let reg = svd["alias"].as_str();
    let direction = obs["direction"].as_str().unwrap_or("unknown");
    let address = obs["address"].as_str().unwrap_or("?");
    let value = obs["value"].as_u64();
    let slice = obs["slice"][0].as_u64().zip(obs["slice"][1].as_u64());
    let mut text = match (direction, reg, value, slice) {
        ("write", Some(r), Some(v), _) => format!("{r} = {v:#x}; | "),
        ("read", Some(r), _, Some((lo, width @ 1..=64))) => {
            let mask = u64::MAX >> (64 - width);
            format!("({r} >> {lo}) & {mask:#x} | ")
        }
        _ => String::new(),
    };
    use std::fmt::Write;
    let _ = write!(
        text,
        "Observed: {direction} {}-bit @ {address}",
        obs["width_bits"]
    );
    if let Some(v) = value {
        let _ = write!(text, " value={v:#x}");
    }
    if let Some((lo, width)) = slice {
        let _ = write!(text, " bits[{}:{lo}]", lo + width - 1);
    }
    let method = obs["method"].as_str().unwrap_or("unknown");
    let label = reg.or_else(|| svd["status"].as_str()).unwrap_or("unknown");
    let _ = write!(text, " ({method}); SVD: {label}");
    for (key, prefix) in [("fields", "; "), ("candidates", "; views at address: ")] {
        if key == "candidates" && reg.is_some() {
            continue;
        }
        if let Some(items) = svd[key].as_array().filter(|v| !v.is_empty()) {
            text.push_str(prefix);
            for (i, label) in items.iter().filter_map(Value::as_str).enumerate() {
                if i != 0 {
                    text.push_str(", ");
                }
                text.push_str(label);
            }
        }
    }
    text.lines().collect::<Vec<_>>().join(" ")
}
