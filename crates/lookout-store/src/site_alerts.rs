//! Positive provenance from the data owner's private site profile. A team can contain several sites.
use crate::{Error, Result, Store};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;
use tokio_postgres::types::Type;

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
        let member = self.client.query_opt(
            "SELECT t.team_id FROM lookout.registry_tenant t JOIN lookout.membership m ON m.team_id=t.team_id AND m.active
             JOIN lookout.actor u ON u.id=m.actor_id AND u.active WHERE t.tenant=$1 AND t.active AND u.id=$2::text::uuid
             AND u.issuer=$3 AND u.subject=$4 FOR SHARE OF t,m,u", &[&scope.tenant,&actor,&issuer,&subject]).await?;
        if member.is_none() {
            return Ok(Value::Array(Vec::new()));
        }
        self.scoped_publications(scope).await
    }

    /// Read the private source's exact publications for an independently reviewed request.
    /// A site-scoped grant never creates a local team membership or another investigation right.
    pub async fn reviewed_site_alerts(
        &self,
        scope: &SiteAlerts,
        tenant: &str,
        site: &str,
    ) -> Result<Value> {
        if scope.tenant() != tenant || scope.site() != site {
            return Err(Error::Denied);
        }
        self.client.batch_execute("BEGIN").await?;
        let retained: bool = self
            .client
            .query_typed_one(
                "SELECT lookout.retain_active_site_route($1) IS NOT NULL",
                &[(&tenant, Type::TEXT)],
            )
            .await?
            .get(0);
        if !retained {
            return Ok(Value::Array(Vec::new()));
        }
        self.scoped_publications(scope).await
    }

    async fn scoped_publications(&self, scope: &SiteAlerts) -> Result<Value> {
        let rows = self
            .client
            .query_typed(
                include_str!("site_alerts.sql"),
                &[
                    (&scope.tenant, Type::TEXT),
                    (&scope.site, Type::TEXT),
                    (&scope.publications, Type::JSONB),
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
