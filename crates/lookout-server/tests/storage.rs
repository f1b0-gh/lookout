//! Check the normal server and the disposable groups used for recovery tests.
use std::{collections::BTreeSet, process::Command};

#[test]
fn server_and_tests_share_the_vsr_client_without_voter_or_legacy_drivers() {
    for edges in ["normal", "normal,dev"] {
        let output = Command::new(env!("CARGO"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args([
                "tree",
                "--offline",
                "--locked",
                "--prefix",
                "none",
                "--edges",
                edges,
                "-p",
                "lookout-server",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let graph = String::from_utf8(output.stdout).unwrap();
        let packages = graph
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .collect::<BTreeSet<_>>();
        for expected in ["lo-ledger-vsr", "lo-storage-host", "lo-gnap-db"] {
            assert!(packages.contains(expected), "missing {expected} in {edges}");
        }
        for driver in [
            "lo-storage-slatedb",
            "slatedb",
            "lo-storage-tikv",
            "tikv-client",
            "surrealmx",
        ] {
            assert!(!packages.contains(driver), "unexpected {driver} in {edges}");
        }
    }
}
