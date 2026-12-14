//! An operator-pinned source occurrence attached to one projected alert.
use super::super::site_alerts::ReadTarget;
use serde_json::{Value, json};

pub(super) struct SourceEvent {
    pub(super) binding_id: String,
    alert_id: String,
    occurrence: String,
    path: String,
    uri: String,
    resource: String,
    content: String,
}

impl SourceEvent {
    pub(super) fn new(
        inbox: &crate::EnrolledSiteAlerts,
        alert_id: String,
        occurrence: String,
        binding_id: String,
        content: String,
    ) -> std::io::Result<Self> {
        if !crate::uuid(&alert_id)
            || occurrence.len() != 64
            || !occurrence
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || binding_id.is_empty()
            || binding_id.len() > 255
            || binding_id.chars().any(char::is_control)
            || content.is_empty()
        {
            return Err(std::io::Error::other("invalid reviewed source event"));
        }
        let suffix = format!("/{alert_id}/source-events/{occurrence}");
        Ok(Self {
            path: format!("/api/alerts{suffix}"),
            uri: format!("{}{suffix}", inbox.public_uri),
            resource: format!("{}:{alert_id}:source-event:{occurrence}", inbox.resource_id),
            alert_id,
            occurrence,
            binding_id,
            content,
        })
    }

    pub(super) fn target(&self) -> ReadTarget<'_> {
        ReadTarget {
            path: &self.path,
            uri: &self.uri,
            resource: &self.resource,
            kind: "lookout-source-event",
        }
    }

    pub(super) fn projected_row<'a>(&self, rows: &'a mut Value) -> Option<&'a mut Value> {
        rows.as_array_mut()?.iter_mut().find(|row| {
            row["id"].as_str() == Some(&self.alert_id)
                && row["detectr"]["source_event_id"].as_str() == Some(&self.occurrence)
        })
    }

    pub(super) fn response(&self) -> Value {
        json!({"alert_id":self.alert_id, "source_event_id":self.occurrence, "content": self.content})
    }
}
