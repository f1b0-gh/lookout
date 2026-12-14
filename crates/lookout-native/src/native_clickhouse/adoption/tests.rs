use super::*;

fn expected(target: PolicyTarget) -> ExpectedAdoption<'static> {
    ExpectedAdoption {
        query_id: "original-operation",
        query: "original-controller-command",
        command_user: "default",
        target,
        policy: "scope",
        policy_id: "17478ef8-0ca4-4f72-8b3d-0f94d1870888",
        role: "team_dmz",
        select_filter: "host_group = 'dmz'",
    }
}

fn policy(database: &str, table: &str) -> Policy {
    Policy {
        short_name: "scope".into(),
        id: "17478ef8-0ca4-4f72-8b3d-0f94d1870888".into(),
        database: database.into(),
        table: table.into(),
        select_filter: "host_group = 'dmz'".into(),
        is_restrictive: 0,
        apply_to_all: 0,
        apply_to_list: vec!["team_dmz".into()],
        apply_to_except: vec![],
    }
}

#[test]
fn native_policy_must_belong_to_the_original_table_target() {
    // Same UUID/filter/account is insufficient when the policy belongs to a
    // different table. The view policy cannot stand in for its cold dependency.
    let logical = policy("logs", "events_ice_v");
    let cold = policy("ice", "logs.events_cold");
    assert!(verify_policy(&logical, &expected(PolicyTarget::LogicalLogs)).is_ok());
    assert!(verify_policy(&cold, &expected(PolicyTarget::IcebergCold)).is_ok());
    assert!(verify_policy(&logical, &expected(PolicyTarget::IcebergCold)).is_err());
    assert!(verify_policy(&cold, &expected(PolicyTarget::LogicalLogs)).is_err());
    for (database, table) in [
        ("*", "*"),
        ("logs", "events_cold"),
        ("ice", "other"),
        ("other", "logs.events_cold"),
    ] {
        let other = policy(database, table);
        for target in [PolicyTarget::LogicalLogs, PolicyTarget::IcebergCold] {
            assert!(verify_policy(&other, &expected(target)).is_err());
        }
    }
}

#[test]
fn explicit_table_target_does_not_relax_policy_adoption() {
    let expected = expected(PolicyTarget::IcebergCold);
    for field in 0..7 {
        let mut p = policy("ice", "logs.events_cold");
        match field {
            0 => p.short_name = "another".into(),
            1 => p.id = "different-id".into(),
            2 => p.select_filter = "true".into(),
            3 => p.is_restrictive = 1,
            4 => p.apply_to_all = 1,
            5 => p.apply_to_list.push("team_core".into()),
            6 => p.apply_to_except.push("team_dmz".into()),
            _ => unreachable!(),
        }
        assert!(verify_policy(&p, &expected).is_err(), "field {field}");
    }
}
