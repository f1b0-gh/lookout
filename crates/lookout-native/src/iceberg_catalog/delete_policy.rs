// SPDX-License-Identifier: Apache-2.0
//! Conservative gate for the direct indexed adapter, whose delete execution is
//! not qualified. This is not a general Iceberg-engine capability statement.
pub(super) fn verify(snapshot: &serde_json::Value) -> Result<(), &'static str> {
    for name in [
        "total-delete-files",
        "total-position-deletes",
        "total-equality-deletes",
    ] {
        if snapshot["summary"][name].as_str() != Some("0") {
            return Err(
                "Indexed snapshot requires qualified delete execution; missing or nonzero delete totals",
            );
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
