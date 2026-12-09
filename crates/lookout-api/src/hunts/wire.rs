use super::{Actor, Binding, Profile, Reply, error, named, unavailable};
use serde::{Deserialize, Serialize};
use serde_json::{Value, value::RawValue};
use std::collections::{BTreeMap, BTreeSet, HashSet};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Create {
    request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hunt_id: Option<String>,
    hunt_reason: String,
    start_us: i64,
    end_us: i64,
    lookups: Vec<Lookup>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    event_filters: Vec<EventFilter>,
}
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub(super) struct EventFilter {
    // Flattening requires an object at the JSON boundary, including in callbacks.
    #[serde(flatten)]
    term: EventTerm,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "field", rename_all = "snake_case", deny_unknown_fields)]
enum EventTerm {
    Owner {
        value: String,
    },
    SrcIp {
        value: String,
    },
    DstIp {
        value: String,
    },
    EitherIp {
        value: String,
    },
    #[serde(rename = "host.id")]
    HostId {
        value: String,
    },
    #[serde(rename = "host.name")]
    HostName {
        value: String,
    },
}

fn valid_event_text(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

impl EventFilter {
    fn required_columns(&self) -> &'static [&'static str] {
        match self.term {
            EventTerm::Owner { .. } => &["owner"],
            EventTerm::SrcIp { .. } => &["src_ip"],
            EventTerm::DstIp { .. } => &["dst_ip"],
            EventTerm::EitherIp { .. } => &["src_ip", "dst_ip"],
            EventTerm::HostId { .. } => &["host_id"],
            EventTerm::HostName { .. } => &["host_name"],
        }
    }

    fn validate(&self, profile: &Profile) -> Result<(), Reply> {
        let valid = match &self.term {
            EventTerm::Owner { value }
            | EventTerm::HostId { value }
            | EventTerm::HostName { value } => valid_event_text(value),
            EventTerm::SrcIp { value }
            | EventTerm::DstIp { value }
            | EventTerm::EitherIp { value } => {
                value.len() <= 45 && value.parse::<std::net::IpAddr>().is_ok()
            }
        };
        if !valid {
            return Err(invalid());
        }
        if !self
            .required_columns()
            .iter()
            .all(|column| profile.permits_filter_column(column))
        {
            return Err(error(403, "denied"));
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Lookup {
    ioc: String,
    definition: String,
    predicates: Vec<Predicate>,
}
// Deserialize directly from the JSON stream. An internally tagged enum
// would buffer its operands through serde's generic number representation.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Predicate {
    op: String,
    scope: Scope,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<Box<RawValue>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lower: Option<Bound>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upper: Option<Bound>,
}
impl Predicate {
    fn valid(&self) -> bool {
        matches!(
            (
                self.op.as_str(),
                self.value.is_some(),
                self.pattern.is_some(),
                self.lower.is_some() || self.upper.is_some()
            ),
            ("equal", true, false, false)
                | ("wildcard", false, true, false)
                | ("range", false, false, true)
        )
    }
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Scope {
    Component,
    Context,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Bound {
    value: Box<RawValue>,
    inclusive: bool,
}
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct View {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    ursus_revision: Option<String>,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    source_request_id: Option<String>,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    rank_checkpoint: Option<bool>,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    rank_checkpoint_current: Option<bool>,
    #[serde(skip)]
    capture: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    history_cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance_cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    page_size: Option<usize>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Release {
    request_id: String,
}
pub(super) enum Command {
    Create(Create),
    View(View),
    Release(Release),
}
fn invalid() -> Reply {
    error(400, "invalid_request")
}
impl Command {
    pub(super) fn parse(operation: &str, body: &[u8]) -> Result<Self, Reply> {
        if body.len() > 65536 {
            return Err(invalid());
        }
        match operation {
            "/v1/hunts" => serde_json::from_slice(body).map(Self::Create),
            "/v1/hunts/view" => serde_json::from_slice(body).map(Self::View),
            "/v1/hunts/release" => serde_json::from_slice(body).map(Self::Release),
            _ => return Err(invalid()),
        }
        .map_err(|_| invalid())
    }
    pub(super) fn apply_view_headers<'a>(
        &mut self,
        headers: &'a http::HeaderMap,
    ) -> Result<Option<super::replay::RankReplay<'a>>, Reply> {
        fn single<'a>(headers: &'a http::HeaderMap, name: &str) -> Result<Option<&'a str>, Reply> {
            let mut values = headers.get_all(name).iter();
            let value = values
                .next()
                .map(|value| value.to_str().map_err(|_| invalid()))
                .transpose()?;
            if values.next().is_some() {
                return Err(invalid());
            }
            Ok(value)
        }
        let request = single(headers, "x-lookout-hunt-request")?;
        let replay = single(headers, "x-lookout-hunt-replay")?;
        let checkpoint = single(headers, "x-lookout-hunt-checkpoint")?;
        match (self, request, replay, checkpoint) {
            (_, None, None, None) => Ok(None),
            (Self::View(view), Some(id), replay, mode)
                if crate::uuid(id) && view.ursus_revision.is_none() =>
            {
                match mode {
                    None => (),
                    Some("v1") => view.rank_checkpoint = Some(true),
                    Some("capture-v1") => {
                        view.rank_checkpoint = Some(true);
                        view.capture = true;
                    }
                    Some("current-v1")
                        if view.cursor.is_none()
                            && view.history_cursor.is_none()
                            && view.provenance_cursor.is_none() =>
                    {
                        view.rank_checkpoint = Some(true);
                        view.rank_checkpoint_current = Some(true);
                    }
                    _ => return Err(invalid()),
                }
                view.source_request_id = Some(id.to_owned());
                replay
                    .map(|value| super::replay::RankReplay::parse(id, value))
                    .transpose()
            }
            _ => Err(invalid()),
        }
    }
    pub(super) fn event_filters(&self) -> &[EventFilter] {
        match self {
            Self::Create(c) => &c.event_filters,
            _ => &[],
        }
    }

    pub(super) fn worker_path(&self) -> &'static str {
        match self {
            Self::Create(c) if !c.event_filters.is_empty() => "/v1/hunts/filtered",
            Self::Create(_) => "/v1/hunts",
            Self::View(_) => "/v1/hunts/view",
            Self::Release(_) => "/v1/hunts/release",
        }
    }

    pub(super) fn clear_checkpoint(&mut self) {
        if let Self::View(v) = self {
            v.rank_checkpoint = None;
            v.rank_checkpoint_current = None;
            v.capture = false;
        }
    }

    pub(super) fn checkpoint_mode(&self) -> Option<super::checkpoint::Mode> {
        match self {
            Self::View(v) if v.rank_checkpoint_current == Some(true) => {
                Some(super::checkpoint::Mode::Current)
            }
            Self::View(v) if v.capture => Some(super::checkpoint::Mode::Capture),
            Self::View(v) if v.rank_checkpoint == Some(true) => {
                Some(super::checkpoint::Mode::Member)
            }
            _ => None,
        }
    }

    pub(super) fn source_request(&self) -> Option<&str> {
        match self {
            Self::View(view) => view.source_request_id.as_deref(),
            _ => None,
        }
    }
    pub(super) fn request_id(&self) -> Option<&str> {
        match self {
            Self::Create(x) => Some(&x.request_id),
            Self::Release(x) => Some(&x.request_id),
            Self::View(_) => None,
        }
    }
    pub(super) fn validate(&self, profile: &Profile) -> Result<(), Reply> {
        if self.request_id().is_some_and(|id| !crate::uuid(id)) {
            return Err(invalid());
        }
        match self {
            Self::Create(x) => {
                let mut filter_fields = HashSet::new();
                if x.hunt_id.as_ref().is_some_and(|id| !crate::uuid(id))
                    || x.start_us >= x.end_us
                    || x.hunt_reason.trim().is_empty()
                    || x.hunt_reason.len() > 4096
                    || x.event_filters.len() > 6
                    || x.event_filters
                        .iter()
                        .any(|f| !filter_fields.insert(std::mem::discriminant(&f.term)))
                    || !(1..=256).contains(&x.lookups.len())
                {
                    return Err(invalid());
                }
                for filter in &x.event_filters {
                    filter.validate(profile)?;
                }
                let mut labels = BTreeSet::new();
                for lookup in &x.lookups {
                    let members = profile
                        .definitions
                        .get(&lookup.definition)
                        .ok_or_else(|| error(403, "denied"))?;
                    if !named(&lookup.ioc)
                        || !labels.insert(&lookup.ioc)
                        || !(1..=32).contains(&lookup.predicates.len())
                    {
                        return Err(invalid());
                    }
                    for item in &lookup.predicates {
                        if !item.valid() {
                            return Err(invalid());
                        }
                        let (scope, name) = (&item.scope, &item.name);
                        let prefix = match scope {
                            Scope::Component => "component",
                            Scope::Context => "context",
                        };
                        if !members.contains_key(&format!("{prefix}:{name}")) {
                            return Err(error(403, "denied"));
                        }
                    }
                }
            }
            Self::View(v)
                if v.ursus_revision
                    .as_ref()
                    .is_some_and(|r| r.trim().is_empty() || r.len() > 512 || r.contains('\0'))
                    || v.page_size.is_some_and(|n| !(1..=500).contains(&n))
                    || (v.cursor.is_some() && v.provenance_cursor.is_some())
                    || [&v.cursor, &v.history_cursor, &v.provenance_cursor]
                        .into_iter()
                        .flatten()
                        .any(|s| s.is_empty() || s.len() > 8192) =>
            {
                return Err(invalid());
            }
            _ => (),
        }
        Ok(())
    }
    pub(super) fn encode(
        &self,
        binding: &Binding,
        native_target: (&str, &str),
        expiry: u64,
    ) -> Result<Vec<u8>, Reply> {
        // Keep RawValue equality/range operands verbatim, including integers
        // beyond the JavaScript and IEEE double precision range.
        #[derive(Serialize)]
        struct Message<'a, T> {
            #[serde(flatten)]
            context: &'a Binding,
            authority_expires_us: u64,
            native_target: NativeTarget,
            #[serde(flatten)]
            command: T,
        }
        #[derive(Serialize)]
        struct Intent<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            hunt_id: Option<&'a str>,
            hunt_reason: &'a str,
            start_us: i64,
            end_us: i64,
            lookups: &'a [Lookup],
        }
        fn encode<T: Serialize>(
            binding: &Binding,
            native_target: (&str, &str),
            expiry: u64,
            cmd: T,
        ) -> Result<Vec<u8>, Reply> {
            serde_json::to_vec(&Message {
                context: binding,
                authority_expires_us: expiry,
                native_target: NativeTarget {
                    server_uuid: native_target.0.into(),
                    table_uuid: native_target.1.into(),
                },
                command: cmd,
            })
            .map_err(|_| unavailable(false))
        }
        match self {
            Self::Create(x) => encode(
                binding,
                native_target,
                expiry,
                Intent {
                    hunt_id: x.hunt_id.as_deref(),
                    hunt_reason: &x.hunt_reason,
                    start_us: x.start_us,
                    end_us: x.end_us,
                    lookups: &x.lookups,
                },
            ),
            Self::View(x) => encode(binding, native_target, expiry, x),
            Self::Release(_) => encode(
                binding,
                native_target,
                expiry,
                BTreeMap::<String, String>::new(),
            ),
        }
    }
}
#[derive(Deserialize, Serialize)]
struct NativeTarget {
    server_uuid: String,
    table_uuid: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UrsusPage {
    revision: String,
    rows: Vec<UrsusRow>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UrsusRow {
    ordinal: usize,
    occurrence_id: String,
    event_time_us: i64,
}
impl UrsusPage {
    fn valid(&self) -> bool {
        // pg_ursus returns its complete grant, in zero-based slot order.
        let mut times = BTreeMap::new();
        self.rows.len() <= 64
            && self.rows.iter().enumerate().all(|(ordinal, row)| {
                row.ordinal == ordinal
                    && !row.occurrence_id.is_empty()
                    && row.occurrence_id.len() <= 256
                    && !row.occurrence_id.contains('\0')
                    && times
                        .insert(&row.occurrence_id, row.event_time_us)
                        .is_none_or(|t| t == row.event_time_us)
            })
    }
}
#[derive(Deserialize, Serialize)]
struct CaseView {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    ursus_page: Option<UrsusPage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_request_id: Option<String>,
    #[serde(default, skip_serializing)]
    rank_checkpoint: Option<String>,
    #[serde(default, skip_serializing)]
    rank_checkpoint_current: bool,
    #[serde(skip_serializing)]
    native_target: NativeTarget,
    // Require the worker to supply this field, including its explicit null
    // for a page containing only ended requests.
    #[serde(deserialize_with = "Option::deserialize")]
    valid_until_us: Option<i64>,
    requests: Vec<HuntRequest>,
    #[serde(default)]
    linked_requests: Vec<LinkedRequest>,
    next_history_cursor: Option<String>,
    rows: Vec<Row>,
    has_more: bool,
    next_cursor: Option<String>,
}
#[derive(Deserialize, Serialize)]
struct HuntRequest {
    request_id: String,
    hunt_id: String,
    hunt_reason: String,
    actor: Actor,
    status: String,
    start_us: i64,
    end_us: i64,
    expires_us: Option<i64>,
    ended_us: Option<i64>,
    end_actor: Option<Actor>,
    matched_count: usize,
    available_count: usize,
    problem: Option<SearchProblem>,
    #[serde(default)]
    gaps: Vec<Gap>,
    #[serde(default)]
    diagnostics: Vec<SourceDiagnostic>,
    #[serde(default)]
    retry_scheduled: bool,
    searched_start_us: Option<i64>,
    searched_end_us: Option<i64>,
}
#[derive(Deserialize, Serialize)]
struct LinkedRequest {
    request_id: String,
    hunt_id: String,
    hunt_reason: String,
    actor: Actor,
    expires_us: Option<i64>,
}
#[derive(Deserialize, Serialize)]
struct Gap {
    start_us: i64,
    end_us: i64,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum SearchProblem {
    OutsideRetention,
    CoverageIncomplete,
    SearchInterrupted,
    SearchTimedOut,
    SearchPageLimit,
    SearchBoundaryChanged,
    SearchCheckpointInvalid,
    SourceReadFailed,
    SourceIdentityConflict,
    SourceScopeMismatch,
    SourceProjectionMismatch,
    UnsupportedOriginalPayload,
    InvalidSearchDiagnostic,
    #[serde(other)]
    SearchUnverified,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum SourceTier {
    Hot,
    Lake,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum SearchStage {
    Coverage,
    Qualification,
    Search,
    Hydration,
    Recheck,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum SourceReason {
    OutsideInventory,
    ServerRefusal,
    SourceUnavailable,
    TimedOut,
    ResourceLimit,
    VerificationFailed,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SourceDiagnostic {
    tier: Option<SourceTier>,
    stage: SearchStage,
    reason: SourceReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<u32>,
    start_us: i64,
    end_us: i64,
}
impl SourceDiagnostic {
    fn valid(&self, start: i64, end: i64) -> bool {
        start <= self.start_us
            && self.start_us < self.end_us
            && self.end_us <= end
            && match (&self.reason, &self.stage, &self.tier, self.code) {
                (SourceReason::OutsideInventory, SearchStage::Coverage, None, None) => true,
                (SourceReason::OutsideInventory, ..) | (_, SearchStage::Coverage, ..) => false,
                (
                    SourceReason::ServerRefusal,
                    _,
                    Some(_),
                    Some(60 | 81 | 115 | 164 | 497 | 516),
                ) => true,
                (SourceReason::ServerRefusal, ..) => false,
                (_, _, Some(_), None) => true,
                _ => false,
            }
    }
}
#[derive(Deserialize, Serialize)]
struct Row {
    tenant: String,
    producer: String,
    occurrence_id: String,
    event_time_us: i64,
    status: String,
    hot_id: Option<i64>,
    payload: Option<BTreeMap<String, Value>>,
    provenance: Vec<Provenance>,
    next_provenance_cursor: Option<String>,
}
#[derive(Deserialize, Serialize)]
struct Provenance {
    request_id: String,
    iocs: Vec<String>,
}
impl CaseView {
    fn decode(bytes: &[u8], command: &Command) -> Result<Self, Reply> {
        let view: Self = serde_json::from_slice(bytes).map_err(|_| unavailable(false))?;
        let revision = match command {
            Command::View(v) => v.ursus_revision.as_deref(),
            _ => None,
        };
        if !view.matches_source_request(command.source_request())
            || revision != view.ursus_page.as_ref().map(|p| p.revision.as_str())
            || view.ursus_page.as_ref().is_some_and(|p| !p.valid())
        {
            return Err(unavailable(false));
        }
        Ok(view)
    }

    fn matches_source_request(&self, requested: Option<&str>) -> bool {
        // Older workers serve the case view. The public hint never grants access.
        let Some(applied) = self.source_request_id.as_deref() else {
            return true;
        };
        requested == Some(applied)
            && matches!(self.requests.as_slice(), [r] if r.request_id == applied)
            && self.next_history_cursor.is_none()
            && self.linked_requests.is_empty()
            && self.rows.iter().all(|row| {
                matches!(row.provenance.as_slice(), [owner] if owner.request_id == applied)
                    && row.next_provenance_cursor.is_none()
            })
    }
}
fn project_payload(payload: &mut BTreeMap<String, Value>, profile: &Profile) -> Result<(), Reply> {
    payload.retain(|name, _| profile.permits_column(name));
    if profile.destination_ip_filter
        && payload
            .get("dst_ip")
            .is_some_and(|value| !(value.is_null() || value.is_string()))
    {
        return Err(unavailable(false));
    }
    for field in profile
        .payload_fields
        .iter()
        .filter(|name| super::host_column(name))
    {
        match payload.get(field) {
            Some(Value::Null) => (),
            Some(Value::String(value)) if valid_event_text(value) => (),
            _ => return Err(unavailable(false)),
        }
    }
    Ok(())
}

fn native_payload(
    payload: &BTreeMap<String, Value>,
    native: &Value,
    profile: &Profile,
    id: i64,
) -> Result<Value, Reply> {
    let mut fields = serde_json::Map::new();
    for field in &profile.payload_fields {
        let value = native.get(field).ok_or_else(|| unavailable(false))?;
        match payload.get(field) {
            Some(original) if original != value => return Err(unavailable(false)),
            None if profile.destination_ip_filter && field == "dst_ip" => {
                // Missing originals are stored as SQL NULL. Preserve their absence in the public row.
                if !value.is_null() {
                    return Err(unavailable(false));
                }
                continue;
            }
            _ => (),
        }
        fields.insert(
            field.clone(),
            if field == "id" {
                id.to_string().into()
            } else {
                value.clone()
            },
        );
    }
    Ok(Value::Object(fields))
}

pub(super) struct Projected {
    pub(super) public: Value,
    pub(super) deadline: Option<std::time::SystemTime>,
    pub(super) worker_checkpoint: Option<String>,
    pub(super) worker_current: bool,
}

pub(super) async fn project(
    bytes: &[u8],
    command: &Command,
    profile: &Profile,
    source: &crate::QuerySource,
    catalogue: &lookout_executor::Catalogue,
    lease: std::sync::Arc<lookout_access::EnrolledLease>,
) -> Result<Projected, Reply> {
    let mut view = CaseView::decode(bytes, command)?;
    if !catalogue.matches_hunt_target(
        &view.native_target.server_uuid,
        &view.native_target.table_uuid,
    ) {
        return Err(unavailable(false));
    }
    let deadline = view
        .valid_until_us
        .map(|us| {
            let us = u64::try_from(us).map_err(|_| unavailable(false))?;
            std::time::UNIX_EPOCH
                .checked_add(std::time::Duration::from_micros(us))
                .ok_or_else(|| unavailable(false))
        })
        .transpose()?;
    if deadline.is_none()
        && (!view.rows.is_empty()
            || view.requests.iter().any(|r| {
                matches!(
                    r.status.as_str(),
                    "searching" | "authorization_wait" | "publishing" | "ready" | "incomplete"
                )
            }))
    {
        return Err(unavailable(false));
    }
    let ids: BTreeSet<_> = view
        .requests
        .iter()
        .map(|r| r.request_id.as_str())
        .chain(view.linked_requests.iter().map(|r| r.request_id.as_str()))
        .collect();
    if ids.len() != view.requests.len() + view.linked_requests.len()
        || view
            .linked_requests
            .iter()
            .any(|r| !crate::uuid(&r.request_id) || !crate::uuid(&r.hunt_id))
        || view.has_more != view.next_cursor.is_some()
        || view.rows.len() > 500
        || view.requests.iter().any(|r| {
            !crate::uuid(&r.request_id)
                || !matches!(
                    r.status.as_str(),
                    "searching"
                        | "authorization_wait"
                        | "publishing"
                        | "ready"
                        | "incomplete"
                        | "failed"
                        | "released"
                        | "expired"
                )
                || r.available_count > r.matched_count
                || (r.retry_scheduled && r.status != "searching")
                || r.diagnostics.len() > 5
                || r.diagnostics.iter().any(|d| !d.valid(r.start_us, r.end_us))
                || r.gaps.len() > 256
                || r.gaps.iter().any(|g| {
                    g.start_us < r.start_us || g.start_us >= g.end_us || g.end_us > r.end_us
                })
        })
    {
        return Err(unavailable(false));
    }
    let mut seen = BTreeSet::new();
    for row in &mut view.rows {
        if row.tenant != profile.tenant
            || row.producer != profile.producer
            || !seen.insert(row.occurrence_id.clone())
            || row.provenance.is_empty()
            || row
                .provenance
                .iter()
                .any(|p| !ids.contains(p.request_id.as_str()))
            || !matches!(
                (row.status.as_str(), row.payload.is_some()),
                ("available", true) | ("preparing" | "awaiting_verification", false)
            )
        {
            return Err(unavailable(false));
        }
        if let Some(payload) = &mut row.payload {
            project_payload(payload, profile)?;
        }
    }
    let mut times = BTreeMap::<i64, i64>::new();
    for row in &view.rows {
        match (row.status.as_str(), row.hot_id) {
            ("available", Some(id)) if times.insert(id, row.event_time_us).is_none() => (),
            ("preparing" | "awaiting_verification", None) => (),
            _ => return Err(unavailable(false)),
        }
    }
    // Resolve as fixed native reads. Bound the original time window and the
    // number of IDs in each batch, including pages spanning years.
    let mut stamps = times.iter().map(|(&id, &ts)| (ts, id)).collect::<Vec<_>>();
    stamps.sort_unstable();
    let mut actual = BTreeMap::new();
    let mut start = 0;
    while start < stamps.len() {
        let lo = stamps[start].0;
        let hi = lo.saturating_add(30 * 86400 * 1_000_000);
        let count = stamps[start..]
            .iter()
            .take(100)
            .take_while(|(ts, _)| *ts < hi)
            .count()
            .max(1);
        let batch = &stamps[start..start + count];
        let ids = batch.iter().map(|(_, id)| *id).collect::<Vec<_>>();
        let end = batch[count - 1]
            .0
            .checked_add(1)
            .ok_or_else(|| unavailable(false))?;
        for native in source
            .hunt_rows(lease.clone(), &ids, profile.native_projection(), lo, end)
            .await?
        {
            let id = native["id"].as_i64().ok_or_else(|| unavailable(false))?;
            let ts = native["ts"]
                .as_str()
                .and_then(|s| s.parse::<chrono::DateTime<chrono::Utc>>().ok())
                .ok_or_else(|| unavailable(false))?;
            if !ids.contains(&id)
                || times.get(&id) != Some(&ts.timestamp_micros())
                || native["host_group"] != profile.host_group
                || native["tier"] != "hot"
                || actual.insert(id, native).is_some()
            {
                return Err(unavailable(false));
            }
        }
        start += count;
    }
    let mut public = serde_json::to_value(&view).map_err(|_| unavailable(false))?;
    let rows = public["rows"]
        .as_array_mut()
        .ok_or_else(|| unavailable(false))?;
    for (row, json) in view.rows.iter().zip(rows) {
        if let Some(id) = row.hot_id {
            let native = actual.remove(&id).ok_or_else(|| unavailable(false))?;
            let payload = row.payload.as_ref().ok_or_else(|| unavailable(false))?;
            json["payload"] = native_payload(payload, &native, profile, id)?;
            json["hot_id"] = id.to_string().into();
        }
    }
    let ready = matches!(view.requests.as_slice(), [r] if
        view.source_request_id.as_deref() == Some(r.request_id.as_str())
        && r.status == "ready" && r.ended_us.is_none() && r.expires_us.is_some()
        && r.matched_count == r.available_count && r.matched_count <= 1_000_000);
    Ok(Projected {
        public,
        deadline,
        worker_checkpoint: view.rank_checkpoint.filter(|_| ready && deadline.is_some()),
        worker_current: view.rank_checkpoint_current,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn diagnostic_projection_accepts_only_scoped_allowlisted_causes() {
        let mut value = json!({"tier":"lake","stage":"qualification","reason":"server_refusal","code":164,"start_us":3,"end_us":20});
        let parsed: SourceDiagnostic = serde_json::from_value(value.clone()).unwrap();
        assert!(parsed.valid(3, 20));
        assert!(!parsed.valid(4, 20));
        assert_eq!(serde_json::to_value(parsed).unwrap(), value);
        value["code"] = json!(123456);
        assert!(
            !serde_json::from_value::<SourceDiagnostic>(value.clone())
                .unwrap()
                .valid(1, 25)
        );
        value["message"] = json!("private query or bearer");
        assert!(serde_json::from_value::<SourceDiagnostic>(value).is_err());
        let mismatch: SearchProblem =
            serde_json::from_value(json!("source_projection_mismatch")).unwrap();
        assert_eq!(
            serde_json::to_value(mismatch).unwrap(),
            "source_projection_mismatch"
        );
        let problem: SearchProblem = serde_json::from_str(r#""private query or bearer""#).unwrap();
        assert_eq!(serde_json::to_value(problem).unwrap(), "search_unverified");
    }
    fn hunt_body() -> Value {
        json!({
            "request_id":"00000000-0000-4000-8000-000000000001","hunt_reason":"find relay",
            "start_us":0,"end_us":3,"lookups":[{"ioc":"item","definition":"pid",
            "predicates":[{"scope":"component","name":"pid","op":"equal","value":1}]}]
        })
    }

    fn filtered_command(filters: Value) -> Result<Command, Reply> {
        let mut body = hunt_body();
        body["event_filters"] = filters;
        Command::parse("/v1/hunts", body.to_string().as_bytes())
    }

    #[test]
    fn legacy_destination_payload_keeps_its_original_grants_and_projection() {
        let mut team = profile();
        team.payload_fields = vec!["dst_ip".into(), "src_ip".into(), "owner".into()];
        assert!(team.event_filter_columns().is_none());
        for projection in [
            super::super::EventMetadataProjection::Legacy,
            super::super::EventMetadataProjection::EcsHostV1,
        ] {
            team.event_metadata_projection = projection;
            for field in ["dst_ip", "either_ip"] {
                let cmd = filtered_command(json!([{"field":field, "value":"::1"}]))
                    .ok()
                    .unwrap();
                assert_eq!(
                    cmd.validate(&team).err().unwrap().status,
                    http::StatusCode::FORBIDDEN
                );
            }
            assert!(!team.native_projection().destination_ip_filter);
        }
        assert_eq!(team.event_filter_columns().unwrap(), ["owner", "src_ip"]);
        let mut payload = BTreeMap::new();
        assert!(project_payload(&mut payload, &team).is_ok());
        let native = json!({"dst_ip":"192.0.2.1","src_ip":"::1","owner":"blue"});
        assert_eq!(
            native_payload(&payload, &native, &team, 10).ok(),
            Some(native)
        );
    }

    #[test]
    fn destination_filter_enrollment_requires_a_destination_payload_column() {
        let mut team = profile();
        team.destination_ip_filter = true;
        assert!(!team.valid_payload_fields());
        team.payload_fields.push("dst_ip".to_owned());
        assert!(team.valid_payload_fields());
        assert!(team.native_projection().destination_ip_filter);
    }

    #[test]
    fn endpoint_filters_require_their_physical_columns() {
        let mut allowed = profile();
        allowed.destination_ip_filter = true;
        let term = |field: &str| json!({"field":field, "value":"192.0.2.1"});
        for (fields, field, permitted) in [
            (vec!["src_ip"], "src_ip", true),
            (vec!["src_ip"], "dst_ip", false),
            (vec!["src_ip"], "either_ip", false),
            (vec!["dst_ip"], "src_ip", false),
            (vec!["dst_ip"], "dst_ip", true),
            (vec!["dst_ip"], "either_ip", false),
            (vec!["either_ip"], "either_ip", false),
            (vec!["src_ip", "dst_ip"], "either_ip", true),
        ] {
            allowed.payload_fields = fields.into_iter().map(str::to_owned).collect();
            let result = filtered_command(json!([term(field)])).and_then(|c| c.validate(&allowed));
            assert_eq!(
                result.err().map(|e| e.status),
                (!permitted).then_some(http::StatusCode::FORBIDDEN),
                "{field} with {:?}",
                allowed.payload_fields
            );
        }
        assert_eq!(
            allowed.event_filter_columns().unwrap(),
            ["dst_ip", "src_ip"]
        );
        allowed.destination_ip_filter = false;
        assert!(allowed.event_filter_columns().is_none());
    }

    #[test]
    fn malformed_or_repeated_endpoint_terms_are_rejected() {
        let mut allowed = profile();
        allowed.destination_ip_filter = true;
        allowed.payload_fields = vec!["src_ip".into(), "dst_ip".into()];
        for field in ["src_ip", "dst_ip", "either_ip"] {
            for value in [
                json!("1.2.3.4/32"),
                json!("fe80::1%lo"),
                json!(""),
                json!(42),
            ] {
                let filters = json!([{"field":field, "value":value}]);
                let result = filtered_command(filters).and_then(|c| c.validate(&allowed));
                assert_eq!(result.err().unwrap().status, http::StatusCode::BAD_REQUEST);
            }
            let repeated =
                json!([{"field":field,"value":"192.0.2.1"},{"field":field,"value":"::1"}]);
            let result = filtered_command(repeated).and_then(|c| c.validate(&allowed));
            assert_eq!(result.err().unwrap().status, http::StatusCode::BAD_REQUEST);
        }
    }

    #[test]
    fn event_filters_require_projected_fields_and_preserve_ip_spelling() {
        let owner = json!({"field":"owner","value":"é".repeat(128)});
        let ip = json!({"field":"src_ip","value":"2001:0DB8::1"});
        let dst = json!({"field":"dst_ip","value":"192.0.2.7"});
        let either = json!({"field":"either_ip","value":"::ffff:192.0.2.7"});
        let id = json!({"field":"host.id","value":" Éndpoint-42 "});
        let name = json!({"field":"host.name","value":"Relay.Example"});
        assert_eq!(
            filtered_command(json!([owner, owner]))
                .and_then(|c| c.validate(&profile()))
                .err()
                .unwrap()
                .status,
            http::StatusCode::BAD_REQUEST
        );
        let legacy_filters = json!([owner, ip]);
        let mut allowed = profile();
        allowed
            .payload_fields
            .extend(["owner", "src_ip", "host_group"].map(str::to_owned));
        assert!(
            filtered_command(legacy_filters)
                .and_then(|cmd| cmd.validate(&allowed))
                .is_ok()
        );
        let filters = json!([owner, ip, id, name, dst, either]);
        let cmd = filtered_command(filters.clone()).ok().unwrap();
        assert_eq!(
            cmd.validate(&profile()).err().unwrap().status,
            http::StatusCode::FORBIDDEN
        );
        allowed
            .payload_fields
            .extend(["host_id", "host_name"].map(str::to_owned));
        assert_eq!(
            cmd.validate(&allowed).err().unwrap().status,
            http::StatusCode::FORBIDDEN
        );
        let host_profile = |fields: Value| {
            serde_json::from_value::<Profile>(json!({
            "tenant":"t","producer":"p","host_group":"dmz","event_metadata_projection":"ecs-host-v1",
            "payload_fields":fields,"definitions":{"pid":{"component:pid":"id"}}
        })).unwrap()
        };
        let mut allowed =
            host_profile(json!(["owner", "src_ip", "host_id", "host_name", "dst_ip"]));
        allowed.destination_ip_filter = true;
        assert!(cmd.validate(&allowed).is_ok());
        let id_only = host_profile(json!(["host_id"]));
        assert!(
            filtered_command(json!([id]))
                .and_then(|c| c.validate(&id_only))
                .is_ok()
        );
        assert_eq!(
            filtered_command(json!([name]))
                .and_then(|c| c.validate(&id_only))
                .err()
                .unwrap()
                .status,
            http::StatusCode::FORBIDDEN
        );
        let name_only = host_profile(json!(["host_name"]));
        assert!(
            filtered_command(json!([name]))
                .and_then(|c| c.validate(&name_only))
                .is_ok()
        );
        assert!(
            filtered_command(json!([{"field":"host.name","value":"é".repeat(128)}]))
                .and_then(|c| c.validate(&name_only))
                .is_ok()
        );
        let binding = Binding {
            actor: Actor {
                issuer: "idp".into(),
                subject: "alice".into(),
            },
            authority_id: "lease".into(),
            case_id: "case".into(),
            request_id: cmd.request_id().map(str::to_owned),
            tenant: "t".into(),
            producer: "p".into(),
            host_group: "dmz".into(),
            event_filters: cmd.event_filters().to_vec(),
            event_filter_columns: allowed.event_filter_columns(),
        };
        let encoded: Value =
            serde_json::from_slice(&cmd.encode(&binding, ("s", "t"), 10).ok().unwrap()).unwrap();
        assert_eq!(encoded["event_filters"], filters);
        assert_eq!(
            encoded["event_filter_columns"],
            json!(["dst_ip", "host_id", "host_name", "owner", "src_ip"])
        );
        assert_eq!(id_only.event_filter_columns().unwrap(), ["host_id"]);
        assert!(profile().event_filter_columns().is_none());
        assert_eq!(
            host_profile(json!(["message"])).event_filter_columns(),
            Some(vec![])
        );
        let mut callback = serde_json::to_value(&binding).unwrap();
        assert_eq!(
            serde_json::from_value::<Binding>(callback.clone()).unwrap(),
            binding
        );
        callback["event_filter_columns"] = json!(["host_id", "host_name", "owner", "src_ip"]);
        assert_ne!(
            serde_json::from_value::<Binding>(callback.clone()).unwrap(),
            binding
        );
        callback
            .as_object_mut()
            .unwrap()
            .remove("event_filter_columns");
        assert_ne!(
            serde_json::from_value::<Binding>(callback).unwrap(),
            binding
        );
        assert_eq!(cmd.worker_path(), "/v1/hunts/filtered");
        let legacy = Command::parse("/v1/hunts", hunt_body().to_string().as_bytes())
            .ok()
            .unwrap();
        assert_eq!(legacy.worker_path(), "/v1/hunts");
        assert_eq!(
            filtered_command(json!([])).ok().unwrap().worker_path(),
            legacy.worker_path()
        );
        for bad in [
            Value::Null,
            json!({}),
            json!([["owner", "blue"]]),
            json!([owner, owner]),
            json!([owner, ip, owner]),
            json!([owner, ip, id, name, name]),
            json!([id, owner, id]),
            json!([{"field":"host_id","value":"id"}]),
            json!([{"field":"Host.Name","value":"name"}]),
            json!([{"field":"host.name","value":"a\u{85}"}]),
            json!([{"field":"host.id","value":""}]),
            json!([{"field":"host.id","value":"é".repeat(129)}]),
            json!([{"field":"owner","value":"a","op":"equal"}]),
            json!([{"field":"host_group","value":"dmz"}]),
            json!([{"field":"owner","value":7}]),
            json!([{"field":"owner","value":""}]),
            json!([{"field":"owner","value":"é".repeat(129)}]),
            json!([{"field":"owner","value":"a\u{85}"}]),
            json!([{"field":"src_ip","value":"1.2.3.4/32"}]),
            json!([{"field":"src_ip","value":"fe80::1%lo"}]),
        ] {
            assert!(
                filtered_command(bad)
                    .and_then(|cmd| cmd.validate(&allowed))
                    .is_err()
            );
        }
    }
    #[test]
    fn destination_readback_preserves_absence_null_and_original_spelling() {
        let mut allowed = profile();
        allowed.destination_ip_filter = true;
        allowed.payload_fields = vec!["dst_ip".into()];
        for (original, physical) in [
            (json!({}), Value::Null),
            (json!({"dst_ip":null}), Value::Null),
            (json!({"dst_ip":"2001:0DB8::7"}), json!("2001:0DB8::7")),
            (
                json!({"dst_ip":"invalid address"}),
                json!("invalid address"),
            ),
        ] {
            let mut fields = serde_json::from_value(original.clone()).unwrap();
            assert!(project_payload(&mut fields, &allowed).is_ok());
            let actual = native_payload(&fields, &json!({"dst_ip":physical}), &allowed, 123);
            assert_eq!(actual.ok(), Some(original));
        }
    }

    #[test]
    fn destination_readback_rejects_missing_or_different_native_values() {
        let mut allowed = profile();
        allowed.destination_ip_filter = true;
        allowed.payload_fields = vec!["dst_ip".into()];
        for (original, native) in [
            (json!({}), json!({})),
            (json!({}), json!({"dst_ip":"192.0.2.1"})),
            (json!({"dst_ip":null}), json!({"dst_ip":"192.0.2.1"})),
            (json!({"dst_ip":"192.0.2.1"}), json!({"dst_ip":null})),
            (json!({"dst_ip":"::1"}), json!({"dst_ip":"0:0:0:0:0:0:0:1"})),
        ] {
            let mut fields = serde_json::from_value(original).unwrap();
            assert!(project_payload(&mut fields, &allowed).is_ok());
            assert!(native_payload(&fields, &native, &allowed, 123).is_err());
        }
        let mut invalid = BTreeMap::from([("dst_ip".into(), json!(42))]);
        assert!(project_payload(&mut invalid, &allowed).is_err());
    }

    #[test]
    fn readback_requires_each_projected_host_value_and_omits_its_sibling() {
        let mut profile = profile();
        profile.event_metadata_projection = super::super::EventMetadataProjection::EcsHostV1;
        profile.payload_fields = vec!["host_name".into()];
        for name in [Value::Null, json!("Relay.Example")] {
            let mut fields = BTreeMap::from([
                ("host_name".into(), name.clone()),
                ("host_id".into(), json!("private-id")),
            ]);
            assert!(project_payload(&mut fields, &profile).is_ok());
            assert_eq!(fields, BTreeMap::from([("host_name".into(), name)]));
        }
        for original in [
            json!({"host_group":"dmz"}),
            json!({"host_name": 42}),
            json!({"host_name": ""}),
        ] {
            let mut fields = serde_json::from_value(original).unwrap();
            assert!(project_payload(&mut fields, &profile).is_err());
        }
    }
    fn profile() -> Profile {
        serde_json::from_value(json!({"tenant":"t","producer":"p","host_group":"dmz","payload_fields":["message"],"definitions":{"pid":{"component:pid":"id"}}})).unwrap()
    }
    #[test]
    fn ursus_revision_is_case_wide_and_never_accepts_grant_material() {
        let path = "/v1/hunts/view";
        let revision = json!({"ursus_revision": "case/r1"});
        let mut command = Command::parse(path, revision.to_string().as_bytes())
            .ok()
            .unwrap();
        assert!(command.validate(&profile()).is_ok());
        let binding = serde_json::from_value(json!({
            "case_id":"case", "authority_id":"lease", "actor":{"issuer":"issuer", "subject":"analyst"},
            "tenant":"tenant", "producer":"producer", "host_group":"dmz"
        })).unwrap();
        let message: Value = serde_json::from_slice(
            &command
                .encode(&binding, ("server", "table"), 123)
                .ok()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            message,
            json!({
                "case_id":"case", "authority_id":"lease", "actor":{"issuer":"issuer", "subject":"analyst"},
                "tenant":"tenant", "producer":"producer", "host_group":"dmz", "authority_expires_us":123,
                "native_target":{"server_uuid":"server", "table_uuid":"table"}, "ursus_revision":"case/r1"
            })
        );
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "x-lookout-hunt-request",
            "00000000-0000-4000-8000-000000000001".parse().unwrap(),
        );
        assert!(command.apply_view_headers(&headers).is_err());
        for key in ["handle", "proof", "proof_hex", "source_request_id"] {
            let input = json!({"ursus_revision": "case/r1", (key): "caller value"});
            assert!(Command::parse(path, input.to_string().as_bytes()).is_err());
        }
        for invalid in [
            Value::Null,
            json!(1),
            json!("   "),
            json!("r\u{0}1"),
            json!("é".repeat(257)),
        ] {
            let body = json!({"ursus_revision": invalid}).to_string();
            assert!(
                Command::parse(path, body.as_bytes())
                    .and_then(|c| c.validate(&profile()))
                    .is_err()
            );
        }
        let mut create = hunt_body();
        create["ursus_revision"] = json!("case/r1");
        assert!(Command::parse("/v1/hunts", create.to_string().as_bytes()).is_err());
        let release =
            json!({"request_id":"00000000-0000-4000-8000-000000000001","ursus_revision":"case/r1"});
        assert!(Command::parse("/v1/hunts/release", release.to_string().as_bytes()).is_err());
    }

    #[test]
    fn ursus_projection_requires_the_requested_revision_and_complete_ordered_slots() {
        let path = "/v1/hunts/view";
        let requested = Command::parse(path, br#"{"ursus_revision":"case/r1"}"#)
            .ok()
            .unwrap();
        let plain = Command::parse(path, b"{}").ok().unwrap();
        let mut reply = json!({"native_target":{"server_uuid":"s","table_uuid":"t"},"valid_until_us":null,
            "requests":[],"rows":[],"has_more":false});
        let decode =
            |body: &Value, cmd: &Command| CaseView::decode(&serde_json::to_vec(body).unwrap(), cmd);
        assert!(
            serde_json::to_value(decode(&reply, &plain).ok().unwrap())
                .unwrap()
                .get("ursus_page")
                .is_none()
        );
        assert!(decode(&reply, &requested).is_err());
        // Slot order, repeated IDs and times from the pg_ursus 0.1.3 AzPipeline receipt.
        let page = json!({"revision":"case/r1","rows":[
            {"ordinal":0,"occurrence_id":"occ-C","event_time_us":1740000000000033_i64},
            {"ordinal":1,"occurrence_id":"occ-A","event_time_us":1740000000000011_i64},
            {"ordinal":2,"occurrence_id":"occ-C","event_time_us":1740000000000033_i64}]});
        reply["ursus_page"] = page.clone();
        let projected = serde_json::to_value(decode(&reply, &requested).ok().unwrap()).unwrap();
        assert_eq!(projected["ursus_page"], page);
        assert!(decode(&reply, &plain).is_err());
        let mut malformed = vec![json!(null), json!({"revision":"other","rows":[]})];
        for (field, val) in [
            ("ordinal", json!(1)),
            ("ordinal", json!(-1)),
            ("event_time_us", json!(0.5)),
            ("event_time_us", json!(-1)),
            ("occurrence_id", json!("")),
            ("occurrence_id", json!("é".repeat(129))),
            ("proof_hex", json!("secret")),
        ] {
            let mut altered = page.clone();
            altered["rows"][2][field] = val;
            malformed.push(altered);
        }
        let id = "é".repeat(128);
        let mut slots: Vec<_> = (0..64)
            .map(|ordinal| json!({"ordinal":ordinal,"occurrence_id":id,"event_time_us":-1}))
            .collect();
        reply["ursus_page"]["rows"] = json!(slots);
        assert!(decode(&reply, &requested).is_ok());
        slots.push(json!({"ordinal":64,"occurrence_id":id,"event_time_us":-1}));
        malformed.push(json!({"revision":"case/r1","rows":slots}));
        for invalid in malformed {
            reply["ursus_page"] = invalid;
            assert!(decode(&reply, &requested).is_err());
        }
        reply["ursus_page"] = json!({"revision":"case/r1","rows":[]});
        assert!(decode(&reply, &requested).is_ok());
    }

    #[test]
    fn view_hint_is_canonical_and_separate_from_authority() {
        let id = "00000000-0000-4000-8000-000000000001";
        let mut cmd = Command::parse("/v1/hunts/view", b"{}").ok().unwrap();
        let mut headers = http::HeaderMap::new();
        headers.insert("x-lookout-hunt-request", id.parse().unwrap());
        assert!(cmd.apply_view_headers(&headers).is_ok());
        assert_eq!(cmd.source_request(), Some(id));
        assert_eq!(cmd.request_id(), None);
        let binding = Binding {
            case_id: id.into(),
            authority_id: "lease".into(),
            actor: Actor {
                issuer: "issuer".into(),
                subject: "analyst".into(),
            },
            tenant: "t".into(),
            producer: "p".into(),
            host_group: "dmz".into(),
            request_id: None,
            event_filters: vec![],
            event_filter_columns: None,
        };
        let value: Value =
            serde_json::from_slice(&cmd.encode(&binding, ("s", "t"), 1).ok().unwrap()).unwrap();
        assert_eq!(value["source_request_id"], id);
        assert!(value.get("request_id").is_none());
        headers.append("x-lookout-hunt-request", id.parse().unwrap());
        assert!(cmd.apply_view_headers(&headers).is_err());
        headers.insert("x-lookout-hunt-request", "invalid".parse().unwrap());
        assert!(cmd.apply_view_headers(&headers).is_err());
        assert!(Command::parse("/v1/hunts/view", br#"{"source_request_id":"forged"}"#).is_err());
    }

    #[test]
    fn checkpoint_negotiation_is_private_and_requires_one_scoped_view() {
        let id = "fade0000-0000-4000-8000-000000000001";
        let view = "/v1/hunts/view";
        for (request, values, permitted) in [
            (None, vec!["v1"], false),
            (Some(id), vec!["future"], false),
            (Some(id), vec!["v1", "v1"], false),
            (Some(id), vec!["v1"], true),
        ] {
            let mut headers = http::HeaderMap::new();
            if let Some(request) = request {
                headers.insert("x-lookout-hunt-request", request.parse().unwrap());
            }
            for value in values {
                headers.append("x-lookout-hunt-checkpoint", value.parse().unwrap());
            }
            let mut cmd = Command::parse(view, b"{}").unwrap_or_else(|_| panic!("view"));
            assert_eq!(cmd.apply_view_headers(&headers).is_ok(), permitted);
            if permitted {
                let Command::View(view) = cmd else {
                    panic!("view")
                };
                assert_eq!(serde_json::to_value(view).unwrap()["rank_checkpoint"], true);
            }
        }
        let mut headers = http::HeaderMap::new();
        headers.insert("x-lookout-hunt-request", id.parse().unwrap());
        headers.insert("x-lookout-hunt-checkpoint", "current-v1".parse().unwrap());
        let mut cmd = Command::parse(view, b"{}").unwrap_or_else(|_| panic!("view"));
        assert!(cmd.apply_view_headers(&headers).is_ok());
        assert!(matches!(
            cmd.checkpoint_mode(),
            Some(super::super::checkpoint::Mode::Current)
        ));
        let Command::View(guard) = cmd else {
            panic!("view")
        };
        assert_eq!(
            serde_json::to_value(guard).unwrap()["rank_checkpoint_current"],
            true
        );
        let mut seek =
            Command::parse(view, br#"{"cursor":"x"}"#).unwrap_or_else(|_| panic!("view"));
        assert!(seek.apply_view_headers(&headers).is_err());
        assert!(Command::parse(view, br#"{"rank_checkpoint_current":true}"#).is_err());
        assert!(Command::parse(view, br#"{"rank_checkpoint":true}"#).is_err());
    }

    #[test]
    fn replay_headers_require_one_scoped_view_and_bounded_ordered_positions() {
        let id = "fade0000-0000-4000-8000-000000000001";
        let digest = "ab".repeat(32);
        let scoped = |requests: &[&str], replays: &[&str], operation: &str, body: &[u8]| {
            let mut headers = http::HeaderMap::new();
            for id in requests {
                headers.append("x-lookout-hunt-request", id.parse().unwrap());
            }
            for replay in replays {
                headers.append("x-lookout-hunt-replay", replay.parse().unwrap());
            }
            Command::parse(operation, body)
                .and_then(|mut cmd| cmd.apply_view_headers(&headers).map(|_| ()))
        };
        let view = "/v1/hunts/view";
        assert!(scoped(&[], &[&digest], view, b"{}").is_err());
        assert!(scoped(&[id], &[&digest, &digest], view, b"{}").is_err());
        assert!(scoped(&[id, id], &[&digest], view, b"{}").is_err());
        assert!(scoped(&[&id.to_ascii_uppercase()], &[&digest], view, b"{}").is_err());
        let release = json!({"request_id": id}).to_string();
        assert!(scoped(&[id], &[&digest], "/v1/hunts/release", release.as_bytes()).is_err());
        let create =
            json!({"request_id":id, "hunt_reason":"find", "start_us":1,"end_us":2,"lookups":[]})
                .to_string();
        assert!(scoped(&[id], &[&digest], "/v1/hunts", create.as_bytes()).is_err());
        for malformed in [
            digest.to_uppercase(),
            "ab".repeat(31),
            "ab".repeat(33),
            "z".repeat(64),
        ] {
            assert!(scoped(&[id], &[&malformed], view, b"{}").is_err());
        }
        let positions = (0..100)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        for suffix in [
            ";",
            ";+1",
            ";-1",
            ";01",
            "; 1",
            ";1,1",
            ";2,1",
            ";500",
            ";1,",
            ";1;2",
            &format!(";{positions},100"),
        ] {
            assert!(
                scoped(&[id], &[&format!("{digest}{suffix}")], view, b"{}").is_err(),
                "{suffix}"
            );
        }
        for suffix in ["", ";0,499", &format!(";{positions}")] {
            assert!(scoped(&[id], &[&format!("{digest}{suffix}")], view, b"{}").is_ok());
        }
        assert!(Command::parse(view, br#"{"rank_replay":"v1"}"#).is_err());
    }

    #[test]
    fn an_applied_request_hint_confines_history_and_provenance() {
        let id = "00000000-0000-4000-8000-000000000001";
        let other = "00000000-0000-4000-8000-000000000002";
        let source = json!({"tenant":"t","producer":"p","occurrence_id":"log","event_time_us":4,
            "status":"preparing","provenance":[{"request_id":id,"iocs":["item"]}]});
        let mut body = json!({"native_target":{"server_uuid":"s","table_uuid":"t"},"valid_until_us":99,
            "requests":[{"request_id":id,"hunt_id":id,"hunt_reason":"reason","actor":{"issuer":"i","subject":"a"},
            "status":"ready","start_us":1,"end_us":5,"matched_count":1,"available_count":1}],
            "rows":[source],"has_more":false});
        let accepts = |v: &Value, hint| {
            serde_json::from_value::<CaseView>(v.clone())
                .unwrap()
                .matches_source_request(hint)
        };
        assert!(accepts(&body, Some(id))); // Old worker, normal case projection.
        body["source_request_id"] = json!(id);
        assert!(accepts(&body, Some(id)));
        assert!(!accepts(&body, None));
        assert!(!accepts(&body, Some(other)));
        body["rows"][0]["provenance"][0]["request_id"] = json!(other);
        assert!(!accepts(&body, Some(id)));
        body["rows"] = json!([]);
        body["next_history_cursor"] = json!("extra history");
        assert!(!accepts(&body, Some(id)));
        body["next_history_cursor"] = Value::Null;
        body["requests"][0]["request_id"] = json!(other);
        assert!(!accepts(&body, Some(id)));
    }

    #[test]
    fn admission_preserves_exact_numeric_operand_and_refuses_scope_forgery() {
        let id = "00000000-0000-4000-8000-000000000001";
        let body = format!(
            r#"{{"request_id":"{id}","hunt_reason":"investigate","start_us":4,"end_us":7,"lookups":[{{"ioc":"pid","definition":"pid","predicates":[{{"scope":"component","name":"pid","op":"equal","value":9007199254740993123444444440}}]}}]}}"#
        );
        let command = Command::parse("/v1/hunts", body.as_bytes()).ok().unwrap();
        command.validate(&profile()).ok().unwrap();
        let binding = Binding {
            actor: Actor {
                issuer: "issuer".into(),
                subject: "alice".into(),
            },
            authority_id: "xxx".into(),
            case_id: id.into(),
            request_id: Some(id.into()),
            event_filters: vec![],
            event_filter_columns: None,
            tenant: "t".into(),
            producer: "p".into(),
            host_group: "dmz".into(),
        };
        let encoded = String::from_utf8(
            command
                .encode(&binding, ("server", "table"), 2)
                .ok()
                .unwrap(),
        )
        .unwrap();
        assert!(encoded.contains("9007199254740993123444444440"));
        assert_eq!(encoded.matches("\"request_id\"").count(), 1);
        let forbidden = body.replace("component", "context");
        assert!(
            Command::parse("/v1/hunts", forbidden.as_bytes())
                .ok()
                .unwrap()
                .validate(&profile())
                .is_err()
        );
        let forged = body.replacen('{', r#"{"tenant":"other","#, 1);
        assert!(Command::parse("/v1/hunts", forged.as_bytes()).is_err());
    }
}
