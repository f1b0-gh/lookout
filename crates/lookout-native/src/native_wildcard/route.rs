use super::*;
use std::net::IpAddr;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub snapshot_source: String,
    snapshot_oid: String,
    mapping_sha256: String,
    extension_version: String,
    handler_oid: String,
    matcher_oid: String,
    support_oid: String,
    data_columns: Value,
    metadata_columns: Value,
}

pub(crate) async fn uses_wildcard(tx: &Transaction<'_>) -> Result<bool, Error> {
    let row=tx.query_typed_one("SELECT w.fdwname FROM pg_catalog.pg_foreign_table f JOIN pg_catalog.pg_foreign_server s ON s.oid=f.ftserver JOIN pg_catalog.pg_foreign_data_wrapper w ON w.oid=s.srvfdw WHERE f.ftrelid='logs.events_ice_v'::regclass",&[]).await?;
    Ok(row.try_get::<_, String>(0)? == "wildcard_fdw")
}
const OBSERVE:&str="SELECT jsonb_build_object(
'relation_oid',f.ftrelid::text,'server_oid',s.oid::text,'server_name',s.srvname,
'server_options',(SELECT jsonb_object_agg(option_name,option_value) FROM pg_catalog.pg_options_to_table(s.srvoptions)),
'foreign_options',(SELECT jsonb_object_agg(option_name,option_value) FROM pg_catalog.pg_options_to_table(f.ftoptions)),
'native_user',current_user,
'wildcard',jsonb_build_object(
'snapshot_source',(SELECT option_value FROM pg_catalog.pg_options_to_table(mf.ftoptions) WHERE option_name='table'),
'snapshot_oid',mf.ftrelid::text,
'mapping_sha256',pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(um.umoptions::text,'UTF8')),'hex'),
'extension_version',e.extversion,'handler_oid',w.fdwhandler::text,
'matcher_oid',m.oid::text,'support_oid',r.oid::text,
'data_columns',(SELECT jsonb_agg(jsonb_build_array(a.attname,pg_catalog.format_type(a.atttypid,a.atttypmod),CASE WHEN a.attcollation=0 THEN NULL ELSE a.attcollation='pg_catalog.\"C\"'::regcollation END) ORDER BY a.attname) FROM pg_catalog.pg_attribute a WHERE a.attrelid=f.ftrelid AND a.attnum>0 AND NOT a.attisdropped),
'metadata_columns',(SELECT jsonb_agg(jsonb_build_array(a.attname,pg_catalog.format_type(a.atttypid,a.atttypmod)) ORDER BY a.attname) FROM pg_catalog.pg_attribute a WHERE a.attrelid=mf.ftrelid AND a.attnum>0 AND NOT a.attisdropped)))
FROM pg_catalog.pg_foreign_table f JOIN pg_catalog.pg_foreign_server s ON s.oid=f.ftserver
JOIN pg_catalog.pg_foreign_data_wrapper w ON w.oid=s.srvfdw
JOIN pg_catalog.pg_depend d ON d.classid='pg_catalog.pg_foreign_data_wrapper'::regclass AND d.objid=w.oid AND d.refclassid='pg_catalog.pg_extension'::regclass AND d.deptype='e'
JOIN pg_catalog.pg_extension e ON e.oid=d.refobjid AND e.extname='pg_wildcard'
JOIN pg_catalog.pg_proc m ON m.oid='public.wc_match(pg_catalog.text,pg_catalog.text,pg_catalog.text)'::regprocedure
JOIN pg_catalog.pg_proc r ON r.oid='public.wc_rewrite_support(pg_catalog.internal)'::regprocedure
JOIN pg_catalog.pg_user_mappings um ON um.srvid=s.oid AND um.usename=current_user
JOIN pg_catalog.pg_foreign_table mf ON mf.ftserver=s.oid AND mf.ftrelid='lookout_native.snapshot'::regclass
JOIN pg_catalog.pg_class c ON c.oid=f.ftrelid
JOIN pg_catalog.pg_class mc ON mc.oid=mf.ftrelid
WHERE f.ftrelid='logs.events_ice_v'::regclass AND w.fdwname='wildcard_fdw'
AND e.extnamespace='public'::regnamespace
AND m.pronamespace=e.extnamespace AND r.pronamespace=e.extnamespace
AND m.prorettype='pg_catalog.bool'::regtype AND m.proisstrict AND m.prosupport=r.oid
AND m.pronargdefaults=1 AND pg_catalog.pg_get_expr(m.proargdefaults,0)='''raw''::text'
AND r.prorettype='pg_catalog.internal'::regtype AND NOT r.proisstrict AND r.prosupport=0 AND r.pronargdefaults=0
AND m.prosrc='wc_match_wrapper' AND r.prosrc='wc_rewrite_support_wrapper'
AND pg_catalog.has_function_privilege(current_user,m.oid,'EXECUTE')
AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid IN(m.oid,r.oid) AND
 (p.prolang<>(SELECT oid FROM pg_catalog.pg_language WHERE lanname='c') OR p.prokind<>'f'
  OR p.provolatile<>'i' OR p.proparallel<>'s' OR p.prosecdef OR p.proretset
  OR p.proconfig IS NOT NULL OR p.provariadic<>0 OR p.probin IS DISTINCT FROM 'pg_wildcard'
  OR pg_catalog.pg_has_role(current_user,p.proowner,'USAGE')
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_depend pd WHERE pd.classid='pg_catalog.pg_proc'::regclass AND pd.objid=p.oid AND pd.refclassid='pg_catalog.pg_extension'::regclass AND pd.refobjid=e.oid AND pd.deptype='e')))
AND NOT pg_catalog.pg_has_role(current_user,s.srvowner,'USAGE')
AND NOT pg_catalog.pg_has_role(current_user,c.relowner,'USAGE')
AND NOT pg_catalog.pg_has_role(current_user,mc.relowner,'USAGE')
AND (SELECT array_agg(option_name ORDER BY option_name) FROM pg_catalog.pg_options_to_table(um.umoptions))=ARRAY['bearer_token']::text[]
AND (SELECT array_agg(option_name ORDER BY option_name) FROM pg_catalog.pg_options_to_table(mf.ftoptions))=ARRAY['table']::text[]";

pub(crate) async fn observe_route(tx: &Transaction<'_>, principal: &str) -> Result<Route, Error> {
    let rows = tx.query_typed(OBSERVE, &[]).await?;
    let [row] = rows.as_slice() else {
        return Err(Error::Refused(
            "One protected current-role wildcard route is required",
        ));
    };
    let value: Value = row.try_get(0)?;
    if serde_json::to_vec(&value)?.len() > 32768 {
        return Err(Error::Refused(
            "Wildcard route exceeds its bounded metadata contract",
        ));
    }
    let route: Route = serde_json::from_value(value)?;
    validate(&route, principal)?;
    Ok(route)
}
fn validate(route: &Route, principal: &str) -> Result<(), Error> {
    let binding = route
        .wildcard
        .as_ref()
        .ok_or(Error::Refused("Missing wildcard binding"))?;
    let opts = &route.server_options;
    if route.native_user != principal
        || route.server_name.is_empty()
        || route.server_name.len() > 63
        || !opts.keys().map(String::as_str).eq([
            "batch_bytes",
            "database",
            "settings",
            "terminal_policy",
            "timeout_ms",
            "url",
        ])
        || !route
            .foreign_options
            .keys()
            .map(String::as_str)
            .eq(["table"])
        || route.foreign_options.get("table").map(String::as_str) != Some("logs.events_ice_v")
        || opts.get("database").map(String::as_str) != Some("logs")
        || opts.get("batch_bytes").map(String::as_str) != Some("65536")
        || opts.get("terminal_policy").map(String::as_str) != Some("in_band")
        || opts.get("timeout_ms").map(String::as_str) != Some("10000")
        || opts.get("settings").map(String::as_str) != Some("max_threads=1,max_execution_time=5")
        || binding.extension_version != "0.2.3"
        || [&binding.matcher_oid, &binding.support_oid]
            .iter()
            .any(|oid| !oid.parse::<u32>().is_ok_and(|oid| oid != 0))
        || binding.matcher_oid == binding.support_oid
        || binding.mapping_sha256.len() != 64
        || !binding
            .mapping_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
        || binding.snapshot_source.is_empty()
        || binding.snapshot_source.len() > 16384
        || binding.metadata_columns != json!([["document", "text"], ["section", "integer"]])
        || binding.data_columns
            != json!([
                ["host_group", "text", true],
                ["id", "bigint", null],
                ["message", "text", true],
                ["owner", "text", true],
                ["src_ip", "text", true],
                ["tier", "text", true],
                ["ts", "timestamp with time zone", null]
            ])
    {
        return Err(Error::Refused(
            "Unsupported wildcard extension, mapping or logical schema",
        ));
    }
    let url = opts
        .get("url")
        .and_then(|s| reqwest::Url::parse(s).ok())
        .ok_or(Error::Refused("Invalid wildcard endpoint"))?;
    let address: IpAddr = url
        .host_str()
        .and_then(|s| s.parse().ok())
        .ok_or(Error::Refused(
            "Wildcard endpoint must be a numeric private address",
        ))?;
    let private = match address {
        IpAddr::V4(a) => a.is_private() || a.is_loopback(),
        IpAddr::V6(a) => a.is_unique_local() || a.is_loopback(),
    };
    if !private
        || url.scheme() != "http"
        || url.port_or_known_default() != Some(8123)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(Error::Refused("Unsupported wildcard transport endpoint"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn route() -> Value {
        json!({"relation_oid":"11","server_oid":"12","server_name":"antalya",
        "server_options":{"batch_bytes":"65536","database":"logs","settings":"max_threads=1,max_execution_time=5","terminal_policy":"in_band","timeout_ms":"10000","url":"http://127.0.0.1:8123/"},
        "foreign_options":{"table":"logs.events_ice_v"},"native_user":"team_dmz",
        "wildcard":{"snapshot_source":"(approved original snapshot)","snapshot_oid":"13","mapping_sha256":"a".repeat(64),"extension_version":"0.2.3","handler_oid":"14","matcher_oid":"15","support_oid":"16",
        "data_columns":[["host_group","text",true],["id","bigint",null],["message","text",true],["owner","text",true],["src_ip","text",true],["tier","text",true],["ts","timestamp with time zone",null]],
        "metadata_columns":[["document","text"],["section","integer"]]}})
    }
    fn check(value: Value) -> bool {
        serde_json::from_value::<Route>(value).is_ok_and(|r| validate(&r, "team_dmz").is_ok())
    }
    #[test]
    fn wildcard_route_rejects_alternate_authority_transport_and_pruning() {
        let valid = route();
        assert!(check(valid.clone()));
        for bad in [json!("0"), json!("15"), json!("missing")] {
            let mut changed = valid.clone();
            changed["wildcard"]["support_oid"] = bad;
            assert!(!check(changed));
        }
        for (field, value) in [
            ("url", "http://192.0.2.1:8123/"),
            ("url", "http://127.0.0.1:8123/?user=default"),
            ("url", "http://user@127.0.0.1:8123/"),
            ("terminal_policy", "observe_only"),
            ("settings", "max_threads=64"),
            ("batch_bytes", "16777216"),
        ] {
            let mut changed = valid.clone();
            changed["server_options"][field] = json!(value);
            assert!(!check(changed));
        }
        let mut changed = valid.clone();
        changed["native_user"] = json!("other");
        assert!(!check(changed));
        let mut changed = valid.clone();
        changed["foreign_options"]["lake_index"] = json!("unqualified");
        assert!(!check(changed));
        let mut changed = valid.clone();
        changed["wildcard"]["extension_version"] = json!("unknown");
        assert!(!check(changed));
        let mut changed = valid;
        changed["wildcard"]["data_columns"][3][2] = json!(false);
        assert!(!check(changed));
    }
}
