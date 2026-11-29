use lookout_store::registry::{ExceptionRevision, SiteExceptionRevision};
#[test]
fn one_governed_revision_schema() -> Result<(), lookout_store::registry::RegistryError> {
    let bytes = br#"{"id":"paris-maintenance","revision":1,"tenant":"tenant-a","rule_commit":"0123456789abcdef0123456789abcdef01234567","rule_ids":["rule-1"],"filter_yaml":"title: Site filter","valid_from":100,"valid_until":200,"reason":"Maintenance","owner":"operations","ticket":"OPS-42","mode":"observe"}"#;
    assert!(ExceptionRevision::from_json(bytes).is_ok());
    let revision = SiteExceptionRevision::from_json(bytes)?;
    assert_eq!(revision.owner, "operations");
    Ok(())
}

#[test]
fn shared_v1_fixture_preserves_the_exact_canonical_body()
-> Result<(), lookout_store::registry::RegistryError> {
    let package: serde_json::Value = serde_json::from_str(include_str!("fixtures/site-v1.json"))?;
    let snapshot: lookout_store::registry::SiteSnapshot =
        serde_json::from_value(package["snapshot"].clone())?;
    assert_eq!(snapshot.version, 1);
    assert_eq!(snapshot.exceptions.len(), 1);
    assert_eq!(snapshot.exceptions[0].owner, "operations");
    assert_eq!(serde_json::to_value(&snapshot)?, package["snapshot"]);
    assert!(
        serde_json::from_value::<lookout_store::registry::Snapshot>(package["snapshot"].clone())
            .is_ok()
    );
    Ok(())
}

#[test]
fn missing_governance_and_deployment_selectors_are_refused()
-> Result<(), lookout_store::registry::RegistryError> {
    let package: serde_json::Value = serde_json::from_str(include_str!("fixtures/site-v1.json"))?;
    let body = &package["snapshot"]["exceptions"][0];
    for field in ["owner", "ticket", "mode"] {
        let mut invalid = body.clone();
        if let Some(fields) = invalid.as_object_mut() {
            fields.remove(field);
        }
        assert!(ExceptionRevision::from_json(&serde_json::to_vec(&invalid)?).is_err());
    }
    for field in ["environment", "pipeline"] {
        let mut invalid = body.clone();
        invalid[field] = serde_json::Value::Null;
        assert!(ExceptionRevision::from_json(&serde_json::to_vec(&invalid)?).is_err());
    }
    Ok(())
}
