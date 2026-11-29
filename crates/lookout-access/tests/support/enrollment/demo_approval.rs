//! Explicit wall-clock demo controller uses a dedicated loopback OIDC issuer.
use crate::Result;
use lo_gnap_core::{BrowserSessionId, VerifiedIdentity};
use lo_gnap_db::SlateGnapStore;
use std::{os::unix::fs::MetadataExt, path::PathBuf};
#[path = "../../../../lookout-server/src/state/demo_oidc.rs"]
mod demo_oidc;
pub(super) async fn verify(store: &SlateGnapStore) -> Result<VerifiedIdentity> {
    let provider = demo_oidc::provider(&std::env::var("LOOKOUT_DEMO_APPROVAL_ISSUER")?).await?;
    let root = PathBuf::from(std::env::var("LOOKOUT_DEMO_APPROVAL_TOKENS")?);
    assert_eq!(root.canonicalize()?, root);
    assert!(
        root.starts_with("/tmp/lookout/")
            && root.metadata()?.uid() == std::fs::metadata("/proc/self")?.uid()
            && root.metadata()?.mode() & 0o077 == 0
    );
    let mut result = None;
    for (name, browser) in [
        ("demo-editor", "admin-editor"),
        ("demo-activator", "admin-activator"),
        ("demo-release-approver", "trusted-host-binding"),
    ] {
        let (identity, tokens) = demo_oidc::actor(
            &provider,
            name,
            BrowserSessionId(browser.into()),
            "LOOKOUT_DEMO_OIDC ",
            || {
                let path = root.join(name);
                assert_eq!(path.canonicalize()?, path);
                assert!(
                    path.metadata()?.is_file()
                        && path.metadata()?.len() < 16384
                        && path.metadata()?.mode() & 0o077 == 0
                );
                Ok(std::fs::read_to_string(path)?)
            },
        )
        .await?;
        store.put_session(&identity, tokens).await?;
        result = Some(identity);
    }
    result.ok_or_else(|| "Missing verified synthetic approver".into())
}
