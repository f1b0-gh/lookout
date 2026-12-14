//! Derive a grant target only from the workload's private enrollment assignment.
use super::{Assignment, Custody, Profile, Role, Slot};
use crate::{Result, config::private_read, native::files};
use std::path::Path;

pub(super) const AUTHORITY: &str = "https://gnap.gnappy.org";
pub(super) const AUDIENCE: &str = "https://home.gnappy.org/lookout";
pub(super) const ALERT_BINDING: &str = "lookout-site-a1-alert-read";

pub(super) fn canonical_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(lower_hex)
}

fn lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

pub(super) fn canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                lower_hex(byte)
            }
        })
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Route<'a> {
    Alerts,
    Result {
        alert_id: &'a str,
        event_id: &'a str,
    },
    Source {
        alert_id: &'a str,
        event_id: &'a str,
    },
}

impl<'a> Route<'a> {
    pub(super) fn for_slot(slot: &'a Slot, tenant: &str) -> Result<Self> {
        let base = format!("lookout:tenant:{tenant}:site:{}:alerts", slot.site);
        let suffix = slot
            .binding
            .resource_id
            .strip_prefix(&base)
            .ok_or("incorrect Lookout resource")?;
        if suffix.is_empty() {
            return Ok(Self::Alerts);
        }
        let role = match slot.role {
            Role::Client => "client",
            Role::ResourceServer => "resource-server",
        };
        if let Some((parent, occurrence)) = suffix
            .strip_prefix(':')
            .and_then(|s| s.split_once(":result-with-source:"))
        {
            let result = lookout_api::alert_result::AlertResult::new(parent, occurrence)
                .ok_or("invalid alert result")?;
            if tenant != "A"
                || slot.site != "site-a1"
                || slot.binding.audience != AUDIENCE
                || result.resource() != slot.binding.resource_id
                || result.binding() != slot.binding.binding_id
                || slot.id != format!("{}-{role}", result.binding())
            {
                return Err("invalid reviewed result slot".into());
            }
            return Ok(Self::Result {
                alert_id: parent,
                event_id: occurrence,
            });
        }
        let (alert_id, event_id) = suffix
            .strip_prefix(':')
            .and_then(|s| s.split_once(":source-event:"))
            .ok_or("invalid Lookout source resource")?;
        if tenant != "A"
            || slot.site != "site-a1"
            || slot.binding.audience != AUDIENCE
            || !canonical_uuid(alert_id)
            || !canonical_digest(event_id)
            || slot.binding.binding_id != format!("lookout-site-a1-source-{event_id}-read")
            || slot.id != format!("{}-{role}", slot.binding.binding_id)
        {
            return Err("invalid reviewed Lookout source slot".into());
        }
        Ok(Self::Source { alert_id, event_id })
    }

    pub(super) fn path(self) -> String {
        match self {
            Self::Alerts => "/api/alerts".into(),
            Self::Source { alert_id, event_id } | Self::Result { alert_id, event_id } => {
                format!("/api/alerts/{alert_id}/source-events/{event_id}")
            }
        }
    }

    pub(super) fn matches_profile(self, slot: &Slot, tenant: &str, profile: &Profile) -> bool {
        match self {
            Self::Alerts => {
                profile.resource_id == slot.binding.resource_id
                    && profile
                        .reviewed_binding_id
                        .as_ref()
                        .is_none_or(|id| id == &slot.binding.binding_id)
            }
            Self::Source { alert_id, event_id } | Self::Result { alert_id, event_id } => {
                profile.reviewed_binding_id.as_deref() == Some(ALERT_BINDING)
                    && profile.resource_id
                        == format!("lookout:tenant:{tenant}:site:{}:alerts", slot.site)
                    && profile.source_event.as_ref().is_some_and(|s| {
                        s.binding_id == slot.binding.binding_id
                            && s.alert_id == alert_id
                            && s.source_event_id == event_id
                    })
            }
        }
    }
}

pub(super) fn client_source(directory: &Path, base: &Assignment) -> Result<Assignment> {
    let source: Assignment =
        files::decode(&private_read(&directory.join("source-assignment.json"))?)?;
    let (
        Custody::Client { trust, scalar_file },
        Custody::Client {
            trust: source_trust,
            scalar_file: source_scalar,
        },
    ) = (&base.custody, &source.custody)
    else {
        return Err("client source slot requires its appointed holder".into());
    };
    if base.slot.validate(&base.tenant, Role::Client)? != Route::Alerts
        || base.slot.binding.binding_id != ALERT_BINDING
        || !matches!(
            source.slot.validate(&source.tenant, Role::Client)?,
            Route::Source { .. } | Route::Result { .. }
        )
        || base.tenant != source.tenant
        || base.slot.site != source.slot.site
        || base.slot.binding.audience != source.slot.binding.audience
        || base.slot.cluster != source.slot.cluster
        || base.slot.namespace != source.slot.namespace
        || base.slot.deployment != source.slot.deployment
        || base.deployment_uid != source.deployment_uid
        || scalar_file != &directory.join("appkey.scalar")
        || source_scalar != scalar_file
        || source_trust.path != trust.path
        || source_trust.sha256 != trust.sha256
    {
        return Err("Lookout source assignment differs from the enrolled holder".into());
    }
    Ok(source)
}
