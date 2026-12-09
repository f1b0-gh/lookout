//! Positive provenance from the data owner's private site profile. A team can contain several sites.
use crate::{Error, Result, Store};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Publication {
    publication_id: String,
    receipt_sha256: String,
    source_event_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    tenant: String,
    site: String,
    publications: Vec<Publication>,
}

pub struct SiteAlerts {
    tenant: String,
    site: String,
    publications: Value,
}

impl SiteAlerts {
    /// A caller must load these bytes from its private, operator-adopted source profile.
    pub fn from_profile(input: &[u8]) -> Result<Self> {
        let doc: Document = serde_json::from_slice(input).map_err(|_| Error::Invalid)?;
        let name = |s: &str| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        };
        let digest = |s: &str| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        let mut ids = BTreeSet::new();
        if !name(&doc.tenant) || !name(&doc.site) || doc.publications.len() > 200 {
            return Err(Error::Invalid);
        }
        let mut publications = Vec::with_capacity(doc.publications.len());
        for p in doc.publications {
            if !digest(&p.publication_id)
                || !digest(&p.receipt_sha256)
                || !digest(&p.source_event_id)
                || !ids.insert(p.publication_id.clone())
            {
                return Err(Error::Invalid);
            }
            publications.push(serde_json::json!({"publication_id": p.publication_id,"receipt_sha256":p.receipt_sha256,"source_event_id":p.source_event_id}));
        }
        Ok(Self {
            tenant: doc.tenant,
            site: doc.site,
            publications: Value::Array(publications),
        })
    }
    pub fn tenant(&self) -> &str {
        &self.tenant
    }
    pub fn site(&self) -> &str {
        &self.site
    }
}

impl Store {
    pub async fn site_alerts(
        &self,
        actor: &str,
        issuer: &str,
        subject: &str,
        scope: &SiteAlerts,
    ) -> Result<Value> {
        // The API owns this connection through response delivery. Dropping it releases
        // the transaction and the actor, membership and tenant registry row locks.
        self.client.batch_execute("BEGIN").await?;
        let rows = self
            .client
            .query(
                include_str!("site_alerts.sql"),
                &[
                    &actor,
                    &scope.tenant,
                    &scope.site,
                    &scope.publications,
                    &issuer,
                    &subject,
                ],
            )
            .await?;
        let values = rows
            .into_iter()
            .map(|row| row.try_get(0))
            .collect::<std::result::Result<Vec<Value>, _>>()?;
        Ok(Value::Array(values))
    }
}
