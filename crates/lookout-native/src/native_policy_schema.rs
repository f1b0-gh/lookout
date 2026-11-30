//! Required native string types are checked before admission and in the actual
//! native query. A PostgreSQL foreign-column declaration alone is insufficient.
use crate::route::{ROUTE_SQL, Route};
use lookout_sql::Requirements;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use tokio_postgres::{Transaction, types::Type};

type Error = Box<dyn std::error::Error + Send + Sync>;

/// Created only after fixed metadata and the actual installed setting match.
/// JSON explains this result but cannot reconstruct a live query profile.
pub struct QualifiedSchema {
    pub(crate) evidence: Value,
}
impl QualifiedSchema {
    pub fn evidence(&self) -> &Value {
        &self.evidence
    }
    pub fn filters(&self) -> Option<&Value> {
        self.evidence.get("execution_filters")
    }
}

fn accepted_types(required: bool, nullable_only: bool) -> &'static [&'static str] {
    if nullable_only {
        &["Nullable(String)"]
    } else if required {
        &["String"]
    } else {
        &["String", "Nullable(String)"]
    }
}

// Both ClickHouse string values and pg_clickhouse v0.11.1's option parser use
// backslash escaping. PostgreSQL SQL parameters themselves remain bound values.
fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'"))
}

pub async fn qualify(
    tx: &Transaction<'_>,
    principal: &str,
    requirements: &Requirements,
    foreign: bool,
) -> Result<Value, Error> {
    let columns = requirements
        .rows
        .iter()
        .map(|row| (row.field().column().to_string(), false))
        .collect();
    qualify_contract(tx, principal, &columns, foreign, true, &[])
        .await
        .map(|schema| schema.evidence)
}

pub async fn qualify_compiled(
    tx: &Transaction<'_>,
    principal: &str,
    columns: &BTreeMap<String, bool>,
    foreign: bool,
) -> Result<Value, Error> {
    qualify_compiled_profile(tx, principal, columns, foreign)
        .await
        .map(|schema| schema.evidence)
}

pub async fn qualify_compiled_profile(
    tx: &Transaction<'_>,
    principal: &str,
    columns: &BTreeMap<String, bool>,
    foreign: bool,
) -> Result<QualifiedSchema, Error> {
    qualify_contract(tx, principal, columns, foreign, false, &[]).await
}

pub(crate) async fn qualify_contract(
    tx: &Transaction<'_>,
    principal: &str,
    columns: &BTreeMap<String, bool>,
    foreign: bool,
    legacy: bool,
    nullable_only: &[&str],
) -> Result<QualifiedSchema, Error> {
    if columns.len() > 32
        || columns.keys().any(|name| {
            name.is_empty()
                || name.len() > 63
                || !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        })
    {
        return Err("Unsupported native schema contract".into());
    }
    if !foreign || columns.is_empty() {
        return Ok(QualifiedSchema {
            evidence: Value::Null,
        });
    }
    let routes = tx.query_typed(ROUTE_SQL, &[]).await?;
    if routes.len() != 1 {
        return Err("Native schema verification requires one explicit current-role route".into());
    }
    let route: Route = serde_json::from_value(routes[0].get(0))?;
    // Unknown server/table settings may override authority or change transport
    // behavior. This is the qualified HTTP fixture route, not a generic adapter.
    if route.native_user != principal
        || !route
            .server_options
            .keys()
            .map(String::as_str)
            .eq(["dbname", "driver", "host", "port"])
        || !route.foreign_options.keys().map(String::as_str).eq([
            "database",
            "engine",
            "table_name",
        ])
        || route.server_options["driver"] != "http"
        || route.server_options["dbname"] != "logs"
        || route.foreign_options["database"] != "logs"
        || route.foreign_options["table_name"] != "events_ice_v"
    {
        return Err("Native policy schema verification requires the qualified HTTP route".into());
    }
    let names = columns
        .keys()
        .map(|name| quote(name))
        .collect::<Vec<_>>()
        .join(",");
    // Fixed source plus validated trusted mapping names only; never analyst SQL.
    // Read only bounded metadata, without defaults, comments or row values.
    let sql = format!(
        "SELECT name,if(length(type)<=64,type,'unsupported_native_type'),currentUser(),toInt32(getSetting('readonly')),toInt32(empty(getSetting('additional_table_filters'))),version() FROM system.columns WHERE database='logs' AND table='events_ice_v' AND name IN ({names}) ORDER BY name LIMIT {}",
        columns.len() + 1
    );
    let rows = tx.query_typed("SELECT * FROM public.clickhouse_query($1,$2) AS metadata(name text,native_type text,native_user text,read_only integer,filters_empty integer,native_version text)", &[(&route.server_name, Type::TEXT), (&sql, Type::TEXT)]).await?;
    if rows.len() != columns.len() {
        return Err("Required native policy attributes are missing or ambiguous".into());
    }
    let mut schema = Vec::new();
    let mut seen = BTreeSet::new();
    let mut version = None;
    for row in rows {
        let name: String = row.get(0);
        let native_type: String = row.get(1);
        let native_version: String = row.get(5);
        if !columns.get(&name).is_some_and(|required| {
            accepted_types(*required, nullable_only.contains(&name.as_str()))
                .contains(&native_type.as_str())
        }) || !seen.insert(name.clone())
            || row.get::<_, String>(2) != principal
            || row.get::<_, i32>(3) != 1
            || row.get::<_, i32>(4) != 1
            || version.as_ref().is_some_and(|v| v != &native_version)
        {
            return Err("Native policy attributes require qualified string types, identity, read-only mode and no inherited additional filters".into());
        }
        version = Some(native_version);
        schema.push(json!({"name":name,"type":native_type}));
    }
    let guard = columns
        .iter()
        .map(|(name, required)| {
            let ident = if legacy {
                name.clone()
            } else {
                format!("`{name}`")
            };
            let types = accepted_types(*required, nullable_only.contains(&name.as_str()))
                .iter()
                .map(|ty| quote(ty))
                .collect::<Vec<_>>()
                .join(",");
            format!("throwIf(toTypeName({ident}) NOT IN ({types}), 'SOC_NATIVE_POLICY_TYPE') = 0")
        })
        .collect::<Vec<_>>()
        .join(" AND ");
    if guard.len() > 4096 {
        return Err("Native schema guard exceeds retained evidence budget".into());
    }
    let filters = json!({"logs.events_ice_v":guard});
    let encoded_map = format!("{{{}:{}}}", quote("logs.events_ice_v"), quote(&guard));
    if encoded_map.len() > 4096 {
        return Err("Native schema guard exceeds retained evidence budget".into());
    }
    let option = format!("additional_table_filters {}", quote(&encoded_map));
    tx.query_typed_one("SELECT pg_catalog.set_config('pg_clickhouse.session_settings',pg_catalog.concat_ws(', ',NULLIF(pg_catalog.current_setting('pg_clickhouse.session_settings',true),''),$1::text),true)", &[(&option, Type::TEXT)]).await?;
    // Verify that the actual read-only native user accepted the setting before
    // admitting a data query. Preserve all other inherited FDW session settings.
    let applied = tx
        .query_typed_one(
            "SELECT filters FROM public.clickhouse_query($1,$2) AS settings(filters text)",
            &[
                (&route.server_name, Type::TEXT),
                (
                    &"SELECT toJSONString(getSetting('additional_table_filters'))",
                    Type::TEXT,
                ),
            ],
        )
        .await?;
    let actual: Value = serde_json::from_str(&applied.get::<_, String>(0))?;
    if actual != filters {
        return Err("Native policy type guard was not adopted".into());
    }
    Ok(QualifiedSchema {
        evidence: json!({"source":"native system.columns through the current role's HTTP FDW",
        "principal":principal,"native_version":version,"required_columns":schema,
        "route":route,"execution_setting":"additional_table_filters","execution_filters":filters,
        "setting_verified_before_admission":true,
        "boundary":"Metadata is preflight evidence; the native table filter checks the query's actual required attribute types during execution"}),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn required_attributes_cannot_be_nullable_or_coerced() {
        assert_eq!(accepted_types(false, true), ["Nullable(String)"]);
        for (required, ty, accepted) in [
            (true, "String", true),
            (false, "String", true),
            (false, "Nullable(String)", true),
            (true, "Nullable(String)", false),
            (false, "Int64", false),
            (false, "LowCardinality(String)", false),
        ] {
            assert_eq!(
                accepted_types(required, false).contains(&ty),
                accepted,
                "{required}/{ty}"
            );
        }
    }
}
