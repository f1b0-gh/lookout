//! A reviewed A1 result consists of one projected alert and its exact source occurrence.
use lo_gnap_core::{Access, AccessDescription};

pub const AUDIENCE: &str = "https://home.gnappy.org/lookout";

pub struct AlertResult {
    binding: String,
    resource: String,
    source_path: String,
}

impl AlertResult {
    pub fn new(parent: &str, occurrence: &str) -> Option<Self> {
        if !crate::uuid(parent)
            || occurrence.len() != 64
            || !occurrence
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return None;
        }
        Some(Self {
            binding: format!("lookout-site-a1-result-{occurrence}-read"),
            resource: format!(
                "lookout:tenant:A:site:site-a1:alerts:{parent}:result-with-source:{occurrence}"
            ),
            source_path: format!("/api/alerts/{parent}/source-events/{occurrence}"),
        })
    }

    pub fn binding(&self) -> &str {
        &self.binding
    }
    pub fn resource(&self) -> &str {
        &self.resource
    }
    pub fn right(&self) -> Access {
        Access::Description(AccessDescription {
            kind: "lookout-alert-result".into(),
            actions: vec!["read".into()],
            locations: vec![
                format!("{AUDIENCE}/api/alerts"),
                format!("{AUDIENCE}{}", self.source_path),
            ],
            identifier: Some(self.resource.clone()),
            datatypes: Vec::new(),
            privileges: Vec::new(),
        })
    }
}
