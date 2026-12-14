//! A session, an independently verified holder, a current AS operation for the local actor,
//! and governed publication provenance must agree before the site reader releases bytes.
use crate::{Reply, error, unavailable};
use http::{Method, Request};
use lo_gnap_client::{IntrospectionClient, OperationRoute, OwnedResourceObservation};
use lo_gnap_core::{Access, AccessDecision, AccessDescription};
use lo_gnap_http::{RequestEnvelope, credential::CredentialVerifier};
use lookout_store::site_alerts::SiteAlerts;
use std::sync::Arc;

// A contextual refusal can mean an inactive token or insufficient rights at this RS.
// Challenge without disclosing which condition or which other resource would succeed.
pub(super) fn grant_denied() -> Reply {
    challenge(http::StatusCode::FORBIDDEN)
}

fn challenge(status: http::StatusCode) -> Reply {
    with_challenge(error(status.as_u16(), "denied"))
}

pub(super) fn with_challenge(mut reply: Reply) -> Reply {
    reply.headers.get_or_insert_with(Default::default).insert(
        http::header::WWW_AUTHENTICATE,
        http::HeaderValue::from_static("GNAP"),
    );
    reply
}

/// Classify the route family without consulting a linked alert or occurrence.
pub(super) fn is_resource_read(request: &Request<Vec<u8>>) -> bool {
    let path = request.uri().path();
    request.method() == Method::GET
        && (path == "/api/alerts"
            || path
                .strip_prefix("/api/alerts/")
                .and_then(|tail| tail.split_once("/source-events/"))
                .is_some_and(|(alert, event)| {
                    !alert.is_empty()
                        && !alert.contains('/')
                        && !event.is_empty()
                        && !event.contains('/')
                }))
}

pub(super) fn introspection_error(cause: lo_gnap_client::Error) -> Reply {
    match cause {
        lo_gnap_client::Error::Binding | lo_gnap_client::Error::Expired => grant_denied(),
        _ => unavailable(false),
    }
}

pub struct EnrolledSiteAlerts {
    pub source: SiteAlerts,
    pub public_uri: String,
    pub resource_id: String,
    pub verifier: Arc<dyn CredentialVerifier>,
    pub authority: IntrospectionClient,
}

#[derive(Clone, Copy)]
pub(super) struct ReadTarget<'a> {
    pub(super) path: &'a str,
    pub(super) uri: &'a str,
    pub(super) resource: &'a str,
    pub(super) kind: &'static str,
}

impl EnrolledSiteAlerts {
    pub(crate) async fn account_read(
        &self,
        request: &Request<Vec<u8>>,
        account: &str,
    ) -> Result<OwnedResourceObservation, Reply> {
        let target = self.inbox();
        let proof = self.proof(request, target).await?;
        let right = target.right();
        let route = target.route(self.source.tenant());
        let observed = self
            .authority
            .observe_operation_for_account(&proof, route, account, vec![right])
            .await
            .map_err(introspection_error)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| unavailable(false))?
            .as_secs();
        match observed.decision_at(now) {
            Ok(AccessDecision::Accept) => Ok(observed.into_owned()),
            Ok(AccessDecision::Reject) => Err(grant_denied()),
            Err(cause) => Err(introspection_error(cause)),
            _ => Err(unavailable(false)),
        }
    }
    pub(crate) async fn proof(
        &self,
        request: &Request<Vec<u8>>,
        target: ReadTarget<'_>,
    ) -> Result<lo_gnap_http::AuthenticatedRequest, Reply> {
        let wire = resource_envelope(target.uri, target.path, request)?;
        let proof = self
            .verifier
            .authenticate(wire)
            .await
            .map_err(|error| match error {
                lo_gnap_http::ProofError::Unknown(_) => unavailable(false),
                _ => challenge(http::StatusCode::UNAUTHORIZED),
            })?;
        if proof.token().is_none() {
            return Err(challenge(http::StatusCode::UNAUTHORIZED));
        }
        Ok(proof)
    }
    pub(super) fn inbox(&self) -> ReadTarget<'_> {
        ReadTarget {
            path: "/api/alerts",
            uri: &self.public_uri,
            resource: &self.resource_id,
            kind: "lookout-site-alerts",
        }
    }
}

impl<'a> ReadTarget<'a> {
    pub(super) fn right(&self) -> Access {
        Access::Description(AccessDescription {
            kind: self.kind.into(),
            actions: vec!["read".into()],
            locations: vec![self.uri.to_owned()],
            datatypes: Vec::new(),
            identifier: Some(self.resource.to_owned()),
            privileges: Vec::new(),
        })
    }
    pub(super) fn route(&self, tenant: &'a str) -> OperationRoute<'a> {
        OperationRoute {
            tenant,
            action: "read",
            resource: self.resource,
        }
    }
}

fn resource_envelope(
    public_uri: &str,
    path: &str,
    request: &Request<Vec<u8>>,
) -> Result<RequestEnvelope, Reply> {
    if request.method() != Method::GET
        || request.uri().path_and_query().map(|p| p.as_str()) != Some(path)
        || !request.body().is_empty()
    {
        return Err(error(403, "denied"));
    }
    let target = request
        .extensions()
        .get::<crate::transport::ReceivedTarget>()
        .ok_or_else(|| error(403, "denied"))?;
    let registered: http::Uri = public_uri.parse().map_err(|_| unavailable(false))?;
    if target.0.scheme().is_some()
        || target.0.authority().is_some()
        || target.0.path_and_query() != registered.path_and_query()
    {
        return Err(error(403, "denied"));
    }
    let headers = request
        .headers()
        .iter()
        .map(|(key, value)| (key.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect();
    RequestEnvelope::new("GET", public_uri, headers, Vec::new()).map_err(|_| {
        let fields = request.headers().get_all(http::header::AUTHORIZATION);
        let mut credentials = fields.iter();
        if credentials.next().is_some_and(|field| {
            field
                .to_str()
                .ok()
                .and_then(lo_gnap_core::gnap_authorization_token)
                .is_none()
        }) || credentials.next().is_some()
        {
            challenge(http::StatusCode::UNAUTHORIZED)
        } else {
            error(400, "invalid_request")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::ReceivedTarget;

    #[test]
    fn reconstructed_resource_uses_the_original_http_target_and_exact_method() {
        let registered = "https://home.example/lookout/api/alerts";
        for (incoming, method, internal, body, ok) in [
            ("/lookout/api/alerts", "GET", "/api/alerts", "", true),
            ("/api/alerts", "GET", "/api/alerts", "", false),
            (
                "/lookout/api/alerts?site=other",
                "GET",
                "/api/alerts",
                "",
                false,
            ),
            (
                "https://other.example/lookout/api/alerts",
                "GET",
                "/api/alerts",
                "",
                false,
            ),
            ("/lookout/api/alerts", "POST", "/api/alerts", "", false),
            ("/lookout/api/alerts", "GET", "/api/cases", "", false),
            (
                "/lookout/api/alerts",
                "GET",
                "/api/alerts",
                "changed",
                false,
            ),
        ] {
            let request = Request::builder()
                .method(method)
                .uri(internal)
                .extension(ReceivedTarget(incoming.parse().unwrap()))
                .body(body.as_bytes().to_vec())
                .unwrap();
            assert_eq!(
                resource_envelope(registered, "/api/alerts", &request).is_ok(),
                ok,
                "{incoming} {method} {internal}"
            );
        }
        let without_received_target = Request::builder()
            .uri("/api/alerts")
            .body(Vec::new())
            .unwrap();
        assert!(resource_envelope(registered, "/api/alerts", &without_received_target).is_err());
    }
}
