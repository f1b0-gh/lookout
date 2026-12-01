//! A catalogue is projected from the same qualified native schema as execution.
use super::*;
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct CatalogueColumn {
    pub name: String,
    pub data_type: String,
}
#[derive(Clone, Debug, Serialize)]
pub struct Catalogue {
    pub relation: &'static str,
    pub columns: Vec<CatalogueColumn>,
    pub digest: String,
    /// Qualified logical capability, not a client-selected execution profile.
    pub wildcard: bool,
    #[serde(skip)]
    scopes: Vec<Scope>,
    #[serde(skip)]
    whole_hunt_scope: bool,
    #[serde(skip)]
    hot_group: Option<&'static str>,
    #[serde(skip)]
    hunt_target: Option<(String, String)>,
    #[serde(skip)]
    inventory: [u8; 32],
    #[serde(skip)]
    policy: [u8; 32],
}

impl Catalogue {
    pub fn hunt_target(&self) -> Option<(&str, &str)> {
        self.hunt_target
            .as_ref()
            .map(|(s, t)| (s.as_str(), t.as_str()))
    }
    pub fn matches_hunt_target(&self, server_uuid: &str, table_uuid: &str) -> bool {
        self.hunt_target
            .as_ref()
            .is_some_and(|(s, t)| s == server_uuid && t == table_uuid)
    }

    /// Search can cover current and archived events in the same request. Every
    /// configured field and both source scopes must be readable before counts.
    pub fn permits_hunt(&self, group: &str, fields: &[String]) -> bool {
        self.whole_hunt_scope
            && self.hot_group == Some(group)
            && !self.wildcard
            && ["hot", "cold"].iter().all(|tier| {
                self.scopes
                    .iter()
                    .any(|s| s.host_group == group && s.tier == *tier)
            })
            && fields
                .iter()
                .all(|f| self.columns.iter().any(|c| &c.name == f))
    }
}
fn hunt_request(request: &Value) -> bool {
    request["method"] == "POST"
        && matches!(
            request["action"].as_str(),
            Some("hunt.create" | "hunt.read" | "hunt.release")
        )
}

fn catalogue_request(request: &Value) -> bool {
    request["action"] == "catalogue.read" && request["method"] == "GET"
        || request["method"] == "POST"
            && matches!(
                request["action"].as_str(),
                Some("sql.generate" | "hunt.create" | "hunt.read" | "hunt.release")
            )
}

// The first seven columns are the existing qualified inventory contract used
// by prepare(). The extra value is private custody, never model/browser data.
const INVENTORY: &str = "WITH observed(name, allowed, foreign_relation, data_type, required, relation_id, deterministic, metadata, ordinal) AS ( \
    SELECT a.attname, has_column_privilege(current_user,a.attrelid,a.attnum,'SELECT'), \
    c.relkind='f', pg_catalog.format_type(a.atttypid,a.atttypmod), a.attnotnull, \
    a.attrelid::text, a.atttypid='pg_catalog.text'::regtype AND COALESCE(co.collisdeterministic,false), \
    jsonb_build_object( \
      'database',current_database(),'session_role',session_user,'role',current_user, \
      'address',inet_server_addr(),'port',inet_server_port(),'started',pg_postmaster_start_time(), \
      'session',jsonb_build_array(sr.oid,sr.rolsuper,sr.rolinherit,sr.rolcreaterole,sr.rolcreatedb,sr.rolcanlogin,sr.rolreplication,sr.rolbypassrls), \
      'request',jsonb_build_array(rr.oid,rr.rolsuper,rr.rolinherit,rr.rolcreaterole,rr.rolcreatedb,rr.rolcanlogin,rr.rolreplication,rr.rolbypassrls), \
      'relation',jsonb_build_array(c.oid,c.relnamespace,c.relowner,c.relkind,c.relacl,c.relrowsecurity,c.relforcerowsecurity), \
      'column',jsonb_build_array(a.attnum,a.attname,a.atttypid,a.atttypmod,a.attnotnull,a.attcollation,a.attacl), \
      'collation',to_jsonb(co),'select',has_column_privilege(current_user,a.attrelid,a.attnum,'SELECT')), a.attnum \
    FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid \
    LEFT JOIN pg_catalog.pg_collation co ON co.oid=a.attcollation \
    JOIN pg_catalog.pg_roles sr ON sr.rolname=session_user \
    JOIN pg_catalog.pg_roles rr ON rr.rolname=current_user \
    WHERE a.attrelid='logs.events_ice_v'::regclass AND a.attnum>0 AND NOT a.attisdropped ORDER BY a.attnum LIMIT 101) \
    SELECT name,allowed,foreign_relation,data_type,required,relation_id,deterministic, \
    CASE WHEN octet_length(metadata::text)<=16384 THEN metadata ELSE '{\"oversized\":true}'::jsonb END \
    FROM observed ORDER BY ordinal";

pub(super) async fn inventory(
    tx: &Transaction<'_>,
) -> Result<(Vec<tokio_postgres::Row>, [u8; 32])> {
    let rows = tx.query_typed(INVENTORY, &[]).await?;
    if rows.is_empty() || rows.len() > 100 {
        return Err("Native catalogue inventory exceeds its supported bounds".into());
    }
    let private = rows
        .iter()
        .map(|row| row.try_get::<_, Value>(7))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if private.iter().any(|record| record["oversized"] == true) {
        return Err("Native catalogue metadata exceeds its byte budget".into());
    }
    Ok((rows, Sha256::digest(serde_json::to_vec(&private)?).into()))
}

pub(super) async fn current_scopes(tx: &Transaction<'_>) -> Result<Vec<Scope>> {
    Ok(tx.query_typed(
            "SELECT host_group,tier FROM (VALUES ('dmz','hot'),('dmz','cold'),('data','hot'),('data','cold')) \
             AS candidate(host_group,tier) WHERE policy.allowed(current_user::text,'ReadLogs',host_group,tier)", &[]
        ).await?.iter().map(|row| Scope { host_group: row.get(0), tier: row.get(1) }).collect())
}

fn policy_digest(policy: &ManagedQueryPolicy) -> Result<[u8; 32]> {
    Ok(Sha256::digest(serde_json::to_vec(&policy.retained_inputs())?).into())
}

fn project(
    columns: Vec<CatalogueColumn>,
    access: &ColumnAccess,
    forbidden: &[String],
) -> Vec<CatalogueColumn> {
    columns
        .into_iter()
        .filter(|c| access.allowed.contains(&c.name) && !forbidden.contains(&c.name))
        .collect()
}

fn scope_keys(scopes: &[Scope]) -> BTreeSet<(&str, &str)> {
    scopes
        .iter()
        .map(|s| (s.host_group.as_str(), s.tier.as_str()))
        .collect()
}

impl Executor {
    pub async fn hunt_rank_snapshot(
        &self,
        lease: Arc<EnrolledLease>,
        expected: &Catalogue,
        projection: HuntProjection<'_>,
    ) -> Result<Option<HuntRankSnapshot>> {
        self.hunt_rank_observation(lease, expected, projection, true)
            .await
    }

    pub async fn hunt_rank_checkpoint(
        &self,
        lease: Arc<EnrolledLease>,
        expected: &Catalogue,
        projection: HuntProjection<'_>,
    ) -> Result<Option<String>> {
        Ok(self
            .hunt_rank_observation(lease, expected, projection, false)
            .await?
            .map(|snapshot| snapshot.checkpoint().to_owned()))
    }

    async fn hunt_rank_observation(
        &self,
        lease: Arc<EnrolledLease>,
        expected: &Catalogue,
        projection: HuntProjection<'_>,
        capture: bool,
    ) -> Result<Option<HuntRankSnapshot>> {
        let Some(group) = expected.hot_group else {
            return Ok(None);
        };
        let fields = projection.fields;
        if projection.destination_ip_filter != fields.iter().any(|field| field == "dst_ip")
            || lease.request_evidence()["action"] != "hunt.read"
            || !hunt_request(lease.request_evidence())
            || lookout_native::native_clickhouse::rank_shape(fields).is_none()
            || !expected.permits_hunt(group, fields)
        {
            return Ok(None);
        }
        let mut attempt = Attempt {
            lease,
            complete: false,
        };
        let lease = &attempt.lease;
        let result = tokio::time::timeout_at(lease.work_deadline(), async {
            let policy = self.policy_for(lease.data_selection()?)?;
            if !policy.permits_whole_hunt_scope() || policy_digest(&policy)? != expected.policy {
                return Err("Original hunt rank policy changed".into());
            }
            let authority = lease.publish(|guard| guard.evidence()).await?;
            let phase = Arc::new(AtomicU8::new(socket::PREPARATION));
            let stream = socket::Socket::new(
                TcpStream::connect(self.address).await?,
                lease.clone(),
                phase.clone(),
            )?;
            let (client, driver) = self
                .config
                .connect_raw(stream, tokio_postgres::NoTls)
                .await?;
            let mut conn = Connection {
                client,
                _driver: Driver(tokio::spawn(async move {
                    let _ = driver.await;
                })),
            };
            let prepared = self
                .prepare(
                    &mut conn.client,
                    &authority,
                    &policy,
                    lease.work_deadline(),
                    projection,
                )
                .await?;
            if prepared.target.hunt_table_identity() != expected.hunt_target()
                || prepared.target.admitted_hot_group() != Some(group)
                || prepared.catalogue_inventory != expected.inventory
                || scope_keys(&prepared.scopes) != scope_keys(&expected.scopes)
            {
                return Err("Original hunt rank catalogue changed".into());
            }
            // clickhouse_query uses the enrolled FDW mapping. Check the actual
            // PG column grants and compiled field policy for every hashed field,
            // including the fixed ID/time/scope fields outside the public payload.
            let forbidden = &policy.requirements().forbidden_columns;
            let readable = ["id", "ts", "host_group", "tier"]
                .into_iter()
                .chain(fields.iter().map(String::as_str))
                .all(|name| {
                    prepared.columns.allowed.iter().any(|column| column == name)
                        && !forbidden.iter().any(|column| column == name)
                });
            if !readable {
                prepared.tx.rollback().await?;
                return Ok(None);
            }
            let scope = Sha256::digest(serde_json::to_vec(&(
                "lookout-ranked-authority-v1",
                &prepared.schema,
                prepared.target.binding(),
                scope_keys(&prepared.scopes),
                expected.inventory,
                expected.policy,
                fields,
                group,
            ))?)
            .into();
            let scan_ms = lease
                .work_deadline()
                .saturating_duration_since(Instant::now())
                .as_millis()
                .clamp(1, 60_000);
            prepared
                .tx
                .batch_execute(&format!(
                    "SET LOCAL statement_timeout='{scan_ms}ms'; SAVEPOINT rank_scan"
                ))
                .await?;
            lease.publish(|_| Ok(())).await?;
            phase.store(socket::ANALYST, Ordering::Release);
            let result = prepared
                .target
                .hunt_rank_content(&prepared.tx, fields, capture, &scope)
                .await;
            lease.publish(|_| Ok(())).await?;
            phase.store(socket::FINAL_METADATA, Ordering::Release);
            // Unsupported settings, a bounded native resource refusal or missing
            // optional metadata grants can disable ranking on an otherwise valid page.
            // Roll back the optional statement and verify the original target again.
            prepared
                .tx
                .batch_execute("ROLLBACK TO SAVEPOINT rank_scan")
                .await?;
            prepared.target.verify(&prepared.tx, &prepared.pg).await?;
            prepared.tx.rollback().await?;
            lease.publish(|_| Ok(())).await?;
            match result {
                Ok(content) => Ok(content),
                Err(e)
                    if e.downcast_ref::<tokio_postgres::Error>()
                        .is_some_and(|db| db.as_db_error().is_some()) =>
                {
                    Ok(None)
                }
                Err(e) => Err(e),
            }
        })
        .await??;
        attempt.complete = true;
        Ok(result)
    }

    /// Recheck exact local metadata/GRANTs under the original live native and
    /// business owners. The initial full qualification remains mandatory;
    /// private catalogue custody cannot be constructed from received JSON.
    pub async fn revalidate_catalogue(
        &self,
        expected: &Catalogue,
        lease: Arc<EnrolledLease>,
    ) -> Result<()> {
        let mut attempt = Attempt {
            lease,
            complete: false,
        };
        tokio::time::timeout_at(
            attempt.lease.work_deadline(),
            self.revalidate_inventory(expected, attempt.lease.clone()),
        )
        .await??;
        attempt.complete = true;
        Ok(())
    }

    async fn revalidate_inventory(
        &self,
        expected: &Catalogue,
        lease: Arc<EnrolledLease>,
    ) -> Result<()> {
        let request = lease.request_evidence();
        if !catalogue_request(request) {
            return Err("Catalogue revalidation requires its original request".into());
        }
        let policy = self.policy_for(lease.data_selection()?)?;
        if policy_digest(&policy)? != expected.policy {
            return Err("Original catalogue policy changed".into());
        }
        let hunt = hunt_request(request);
        if hunt {
            lease.check_local()?;
        } else {
            lease.publish(|_| Ok(())).await?;
        }
        // Match initial catalogue preparation's private metadata phase:
        // only fixed host metadata statements run between live guards.
        // This client is never exposed and never enters analyst execution.
        let stream = socket::Socket::new(
            TcpStream::connect(self.address).await?,
            lease.clone(),
            Arc::new(AtomicU8::new(socket::PREPARATION)),
        )?;
        let (client, driver) = self
            .config
            .connect_raw(stream, tokio_postgres::NoTls)
            .await?;
        let mut connection = Connection {
            client,
            _driver: Driver(tokio::spawn(async move {
                let _ = driver.await;
            })),
        };
        let tx = connection.client.transaction().await?;
        let role = self.role.replace('"', "\"\"");
        tx.batch_execute(&format!(
            "SET TRANSACTION READ ONLY; SET LOCAL search_path=pg_catalog; \
             SET LOCAL ROLE \"{role}\"; SET LOCAL row_security=on; \
             SET LOCAL TIME ZONE 'UTC'; SET LOCAL statement_timeout='3500ms'; \
             SET LOCAL idle_in_transaction_session_timeout='5s'"
        ))
        .await?;
        let (_, current) = inventory(&tx).await?;
        if hunt {
            let scopes = current_scopes(&tx).await?;
            if scope_keys(&scopes) != scope_keys(&expected.scopes) {
                return Err("Native hunt scopes changed".into());
            }
        }
        if current != expected.inventory {
            return Err("Original catalogue metadata or column grants changed".into());
        }
        tx.rollback().await?;
        drop(connection);
        if hunt {
            // Fixed host metadata remains private. The caller still obtains
            // the complete original publication guard at the actual write.
            lease.check_local()?;
        } else {
            lease.publish(|_| Ok(())).await?;
        }
        Ok(())
    }
    /// Inspect only host-owned metadata under this original enrolled request.
    /// The returned value is staged: output and model disclosure require the
    /// same live owner, and this catalogue conveys no execution permission.
    pub async fn catalogue(&self, lease: Arc<EnrolledLease>) -> Result<Catalogue> {
        self.catalogue_for_hunt_fields(lease, &[]).await
    }
    pub async fn catalogue_for_hunt_fields(
        &self,
        lease: Arc<EnrolledLease>,
        hunt_fields: &[String],
    ) -> Result<Catalogue> {
        let projection = HuntProjection {
            fields: hunt_fields,
            ..Default::default()
        };
        self.catalogue_for_hunt_projection(lease, projection).await
    }

    pub async fn catalogue_for_hunt_projection(
        &self,
        lease: Arc<EnrolledLease>,
        projection: HuntProjection<'_>,
    ) -> Result<Catalogue> {
        let mut attempt = Attempt {
            lease,
            complete: false,
        };
        let result = tokio::time::timeout_at(
            attempt.lease.work_deadline(),
            self.read_catalogue(attempt.lease.clone(), projection),
        )
        .await??;
        attempt.complete = true;
        Ok(result)
    }

    async fn read_catalogue(
        &self,
        lease: Arc<EnrolledLease>,
        projection: HuntProjection<'_>,
    ) -> Result<Catalogue> {
        let request = lease.request_evidence();
        if !catalogue_request(request) {
            return Err("Catalogue requires its original read or generation request".into());
        }
        let policy = self.policy_for(lease.data_selection()?)?;
        let authority = lease.publish(|guard| guard.evidence()).await?;
        let phase = Arc::new(AtomicU8::new(socket::PREPARATION));
        let stream = socket::Socket::new(
            TcpStream::connect(self.address).await?,
            lease.clone(),
            phase,
        )?;
        let (client, driver) = self
            .config
            .connect_raw(stream, tokio_postgres::NoTls)
            .await?;
        let mut connection = Connection {
            client,
            _driver: Driver(tokio::spawn(async move {
                let _ = driver.await;
            })),
        };
        let (columns, digest, wildcard, inventory_digest, scopes, hot_group, hunt_target) = {
            let prepared = self
                .prepare(
                    &mut connection.client,
                    &authority,
                    &policy,
                    lease.work_deadline(),
                    projection,
                )
                .await?;
            let columns = project(
                prepared.catalogue_columns,
                &prepared.columns,
                &policy.requirements().forbidden_columns,
            );
            if columns.is_empty() || columns.len() > 100 {
                return Err("Catalogue is empty or exceeds its supported bounds".into());
            }
            prepared.target.verify(&prepared.tx, &prepared.pg).await?;
            let (_, current) = inventory(&prepared.tx).await?;
            if current != prepared.catalogue_inventory {
                return Err("Catalogue metadata changed during qualification".into());
            }
            let hot_group = prepared.target.admitted_hot_group();
            let hunt_target = prepared
                .target
                .hunt_table_identity()
                .map(|(s, t)| (s.to_owned(), t.to_owned()));
            let wildcard = prepared.target.wildcard_scan_rows().is_some();
            // Hash the qualified source and policy context without disclosing their
            // protected physical configuration in the public logical catalogue.
            let digest = format!(
                "{:x}",
                Sha256::digest(serde_json::to_vec(&json!({
                    "columns":columns, "wildcard":wildcard, "source":prepared.target.binding(),
                    "schema":prepared.schema, "policy":policy.retained_inputs()
                }))?)
            );
            let Prepared {
                tx,
                target,
                pg,
                columns: native_columns,
                non_null,
                scopes,
                schema,
                ..
            } = prepared;
            tx.rollback().await?;
            drop((target, pg, native_columns, non_null, schema));
            (
                columns,
                digest,
                wildcard,
                current,
                scopes,
                hot_group,
                hunt_target,
            )
        };
        drop(connection);
        if hunt_request(request) {
            lease.check_local()?;
        } else {
            lease.publish(|_| Ok(())).await?;
        }
        Ok(Catalogue {
            relation: "logs",
            columns,
            digest,
            wildcard,
            scopes,
            hot_group,
            hunt_target,
            whole_hunt_scope: policy.permits_whole_hunt_scope(),
            inventory: inventory_digest,
            policy: policy_digest(&policy)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalogue_excludes_native_denied_and_policy_denied_fields() {
        let columns = ["id", "secret", "native_denied"]
            .into_iter()
            .map(|name| CatalogueColumn {
                name: name.into(),
                data_type: "text".into(),
            })
            .collect();
        let access = ColumnAccess {
            available: vec!["id".into(), "secret".into(), "native_denied".into()],
            allowed: vec!["id".into(), "secret".into()],
        };
        let result = project(columns, &access, &["secret".into()]);
        assert_eq!(
            result.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
            vec!["id"]
        );
    }

    #[test]
    fn hunt_counts_require_every_configured_host_grant() {
        let catalogue = Catalogue {
            relation: "logs",
            columns: vec![CatalogueColumn {
                name: "host_id".into(),
                data_type: "text".into(),
            }],
            digest: String::new(),
            wildcard: false,
            scopes: ["hot", "cold"]
                .map(|tier| Scope {
                    host_group: "dmz".into(),
                    tier: tier.into(),
                })
                .into(),
            whole_hunt_scope: true,
            hot_group: Some("dmz"),
            hunt_target: Some(("server".into(), "table".into())),
            inventory: [0; 32],
            policy: [0; 32],
        };
        assert!(catalogue.permits_hunt("dmz", &["host_id".into()]));
        assert!(!catalogue.permits_hunt("dmz", &["host_id".into(), "dst_ip".into()]));
        assert!(!catalogue.permits_hunt("dmz", &["host_id".into(), "host_name".into()]));
    }

    #[tokio::test]
    #[ignore = "requires an explicitly owned disposable PostgreSQL native fixture"]
    async fn native_inventory_detects_effective_column_grant_drift() {
        assert_eq!(
            std::env::var("LOOKOUT_CATALOGUE_GRANT_FIXTURE").as_deref(),
            Ok("1")
        );
        let admin: tokio_postgres::Config = std::env::var("LOOKOUT_NATIVE_TEST_ADMIN_URL")
            .unwrap()
            .parse()
            .unwrap();
        let reader: tokio_postgres::Config = std::env::var("LOOKOUT_NATIVE_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(admin.get_dbname(), Some("lookout_native_test"));
        assert_eq!(reader.get_dbname(), Some("lookout_native_test"));
        let (admin, driver) = admin.connect(tokio_postgres::NoTls).await.unwrap();
        let admin_driver = tokio::spawn(driver);
        let (mut reader, driver) = reader.connect(tokio_postgres::NoTls).await.unwrap();
        let reader_driver = tokio::spawn(driver);
        assert!(
            admin
                .query_one(
                    "SELECT has_table_privilege('team_dmz','logs.events_ice_v','SELECT')",
                    &[]
                )
                .await
                .unwrap()
                .get::<_, bool>(0)
        );
        admin.batch_execute("REVOKE SELECT ON logs.events_ice_v FROM team_dmz; GRANT SELECT(id,ts,host_group,tier,owner,src_ip,message) ON logs.events_ice_v TO team_dmz").await.unwrap();
        async fn observe(client: &mut Client) -> Result<(bool, [u8; 32])> {
            let tx = client.transaction().await?;
            tx.batch_execute("SET TRANSACTION READ ONLY; SET LOCAL ROLE team_dmz; SET LOCAL search_path=pg_catalog; SET LOCAL TIME ZONE 'UTC'").await?;
            let (rows, digest) = inventory(&tx).await?;
            let allowed = rows
                .iter()
                .find(|row| row.get::<_, String>(0) == "message")
                .ok_or("Missing fixture message column")?
                .try_get(1)?;
            tx.rollback().await?;
            Ok((allowed, digest))
        }
        let outcome: Result<()> = async {
            let (allowed, original) = observe(&mut reader).await?;
            if !allowed || observe(&mut reader).await?.1 != original {
                return Err("Initial disposable column grant is unavailable or unstable".into());
            }
            admin
                .batch_execute("REVOKE SELECT(message) ON logs.events_ice_v FROM team_dmz")
                .await?;
            let (allowed, changed) = observe(&mut reader).await?;
            if allowed || changed == original {
                return Err(
                    "Column grant withdrawal was not detected in actual PostgreSQL metadata".into(),
                );
            }
            Ok(())
        }
        .await;
        // Restore the fixture's original table-wide grant even when observation
        // fails. Run before source adoption, never against the live demo source.
        let restored = admin.batch_execute("GRANT SELECT ON logs.events_ice_v TO team_dmz; REVOKE SELECT(id,ts,host_group,tier,owner,src_ip,message) ON logs.events_ice_v FROM team_dmz").await;
        drop((admin, reader));
        admin_driver.await.unwrap().unwrap();
        reader_driver.await.unwrap().unwrap();
        restored.unwrap();
        outcome.unwrap();
    }
}
