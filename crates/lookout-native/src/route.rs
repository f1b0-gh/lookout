//! Fixed current-role HTTP FDW route contract extracted from SQLCoord.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const ROUTE_SQL: &str = "SELECT jsonb_build_object(
'relation_oid',f.ftrelid::text,'server_oid',s.oid::text,'server_name',s.srvname,
'server_options',(SELECT jsonb_object_agg(option_name,option_value) FROM pg_catalog.pg_options_to_table(s.srvoptions)),
'foreign_options',(SELECT jsonb_object_agg(option_name,option_value) FROM pg_catalog.pg_options_to_table(f.ftoptions)),
'native_user',(SELECT option_value FROM pg_catalog.pg_options_to_table(m.umoptions) WHERE option_name='user'))
FROM pg_catalog.pg_foreign_table f JOIN pg_catalog.pg_foreign_server s ON s.oid=f.ftserver
JOIN pg_catalog.pg_user_mappings m ON m.srvid=s.oid AND m.usename=current_user
WHERE f.ftrelid='logs.events_ice_v'::regclass";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub relation_oid: String,
    pub server_oid: String,
    pub server_name: String,
    pub server_options: BTreeMap<String, String>,
    pub foreign_options: BTreeMap<String, String>,
    pub native_user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) wildcard: Option<crate::native_wildcard::Binding>,
}
