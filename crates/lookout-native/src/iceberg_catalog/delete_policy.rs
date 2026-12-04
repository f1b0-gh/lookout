// SPDX-License-Identifier: Apache-2.0
//! The indexed adapter and v3 cold graph require explicit zero live delete counts.
pub(super) fn verify(snapshot: &serde_json::Value) -> Result<(), &'static str> {
    for name in [
        "total-delete-files",
        "total-position-deletes",
        "total-equality-deletes",
    ] {
        if snapshot["summary"][name].as_str() != Some("0") {
            return Err("Snapshot requires explicit zero live delete totals");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn only_explicit_zero_delete_totals_are_admitted() {
        let zero = json!({"summary":{"total-delete-files":"0","total-position-deletes":"0","total-equality-deletes":"0"}});
        assert!(verify(&zero).is_ok());
        for field in [
            "total-delete-files",
            "total-position-deletes",
            "total-equality-deletes",
        ] {
            for value in [
                json!(null),
                json!(0),
                json!("1"),
                json!("-1"),
                json!("00"),
                json!("0 "),
                json!("x"),
            ] {
                let mut bad = zero.clone();
                bad["summary"][field] = value;
                assert!(verify(&bad).is_err(), "{field}");
            }
        }
        assert!(verify(&json!({})).is_err());
    }
}
