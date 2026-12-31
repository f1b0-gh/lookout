//! Attributed questions and at-most-once execution claims. These records confer
//! no data access: retained rows must pass the reader's current policy separately.
use crate::{CompletedQuery, Error, Result, Store, bounded, case_access, digest, query_digest};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_postgres::types::{ToSql, Type};

pub fn canonical_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QuestionCommand {
    pub id: String,
    pub expected_revision: i64,
    pub objective: String,
    pub assignee_id: String,
    pub status: String,
    pub evidence_ids: Vec<String>,
    pub request_key: String,
}
impl QuestionCommand {
    pub fn validate(&self) -> Result<()> {
        if !bounded(&self.objective, 4096)
            || !bounded(&self.request_key, 128)
            || self.objective.contains('\0')
            || self.request_key.contains('\0')
        {
            return Err(Error::Invalid);
        }
        if !canonical_id(&self.id)
            || !canonical_id(&self.assignee_id)
            || self.expected_revision < 0
            || self.expected_revision == i64::MAX
            || self.evidence_ids.len() > 20
            || self.evidence_ids.iter().any(|id| !canonical_id(id))
            || self
                .evidence_ids
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.evidence_ids.len()
            || !["to_verify", "supported", "contradicted", "unknown"]
                .contains(&self.status.as_str())
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StatusCommand {
    pub status: String,
    pub expected_revision: i64,
    pub request_key: String,
}

impl StatusCommand {
    pub fn validate(&self) -> Result<()> {
        if !matches!(self.status.as_str(), "open" | "waiting" | "closed")
            || !(1..i64::MAX).contains(&self.expected_revision)
            || !bounded(&self.request_key, 128)
            || self.request_key.contains('\0')
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

// Hold the membership and case locks even on replay. The same key cannot
// authorize different commands, including across cases or types of edit.
async fn previous_edit(
    tx: &tokio_postgres::Transaction<'_>,
    actor: &str,
    case: &str,
    key: &str,
    request: &str,
) -> Result<Option<Value>> {
    case_access(tx, actor, case, true).await?;
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
        &[&format!("{actor}/{key}")],
    )
    .await?;
    let row = tx.query_opt(
        "SELECT request_digest,result FROM lookout.operation WHERE actor_id=$1::text::uuid AND request_key=$2",
        &[&actor,&key],
    ).await?;
    match row {
        Some(row) if row.get::<_, String>(0) != request => Err(Error::Conflict),
        Some(row) => Ok(Some(row.get(1))),
        None => Ok(None),
    }
}

impl Store {
    pub async fn change_status(
        &mut self,
        actor: &str,
        case: &str,
        command: &StatusCommand,
    ) -> Result<Value> {
        command.validate()?;
        let request = digest(
            &serde_json::to_vec(&json!({
                "action":"case.status","case":case,"command":command
            }))
            .map_err(|_| Error::Invalid)?,
        );
        let tx = self.client.transaction().await?;
        if let Some(result) =
            previous_edit(&tx, actor, case, &command.request_key, &request).await?
        {
            tx.commit().await?;
            return Ok(result);
        }
        let revision: i64 = tx
            .query_opt(
                "UPDATE lookout.investigation SET workflow_status=$2, revision=revision+1
             WHERE id=$1::text::uuid AND revision=$3 AND workflow_status<>$2 RETURNING revision",
                &[&case, &command.status, &command.expected_revision],
            )
            .await?
            .ok_or(Error::Conflict)?
            .get(0);
        let result = json!({"id":case,"status":command.status,"revision":revision});
        tx.execute(
            "INSERT INTO lookout.activity(investigation_id,actor_id,kind,detail)
             VALUES($1::text::uuid,$2::text::uuid,$3,$4)",
            &[&case, &actor, &format!("case_{}", command.status), &result],
        )
        .await?;
        tx.execute(
            "INSERT INTO lookout.operation(actor_id,request_key,request_digest,result)
             VALUES($1::text::uuid,$2,$3,$4)",
            &[&actor, &command.request_key, &request, &result],
        )
        .await?;
        tx.commit().await?;
        Ok(result)
    }

    pub async fn put_question(
        &mut self,
        actor: &str,
        case: &str,
        command: &QuestionCommand,
    ) -> Result<Value> {
        command.validate()?;
        let content = json!(command);
        let request = digest(
            &serde_json::to_vec(&json!({"action":"question.put","case":case,"command":content}))
                .map_err(|_| Error::Invalid)?,
        );
        let tx = self.client.transaction().await?;
        if let Some(result) =
            previous_edit(&tx, actor, case, &command.request_key, &request).await?
        {
            tx.commit().await?;
            return Ok(result);
        }
        let assigned=tx.query_opt("SELECT 1 FROM lookout.actor a JOIN lookout.membership m ON m.actor_id=a.id JOIN lookout.investigation i ON i.team_id=m.team_id WHERE i.id=$1::text::uuid AND a.id=$2::text::uuid AND a.active AND m.active FOR SHARE OF a,m", &[&case,&command.assignee_id]).await?;
        if assigned.is_none() {
            return Err(Error::Denied);
        }
        for evidence in &command.evidence_ids {
            if tx.query_opt("SELECT 1 FROM lookout.evidence WHERE id=$1::text::uuid AND investigation_id=$2::text::uuid", &[&evidence,&case]).await?.is_none() {return Err(Error::Denied)}
        }
        let revision = command.expected_revision + 1;
        let changed = if command.expected_revision == 0 {
            let count: i64 = tx
                .query_one(
                    "SELECT count(*) FROM lookout.question WHERE investigation_id=$1::text::uuid",
                    &[&case],
                )
                .await?
                .get(0);
            if count >= 100 {
                return Err(Error::Invalid);
            }
            tx.execute("INSERT INTO lookout.question(id,investigation_id,objective,assignee_id,status,revision,updated_by) VALUES($1::text::uuid,$2::text::uuid,$3,$4::text::uuid,$5,1,$6::text::uuid) ON CONFLICT(id) DO NOTHING", &[&command.id,&case,&command.objective,&command.assignee_id,&command.status,&actor]).await?
        } else {
            tx.execute("UPDATE lookout.question SET objective=$3,assignee_id=$4::text::uuid,status=$5,revision=revision+1,updated_by=$6::text::uuid,updated_at=now() WHERE id=$1::text::uuid AND investigation_id=$2::text::uuid AND revision=$7", &[&command.id,&case,&command.objective,&command.assignee_id,&command.status,&actor,&command.expected_revision]).await?
        };
        if changed != 1 {
            return Err(Error::Conflict);
        }
        tx.execute(
            "DELETE FROM lookout.question_evidence WHERE question_id=$1::text::uuid",
            &[&command.id],
        )
        .await?;
        for evidence in &command.evidence_ids {
            tx.execute("INSERT INTO lookout.question_evidence VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid)", &[&command.id,&case,&evidence]).await?;
        }
        tx.execute("INSERT INTO lookout.question_revision(question_id,revision,actor_id,content) VALUES($1::text::uuid,$2,$3::text::uuid,$4)", &[&command.id,&revision,&actor,&content]).await?;
        tx.execute(
            "UPDATE lookout.investigation SET revision=revision+1 WHERE id=$1::text::uuid",
            &[&case],
        )
        .await?;
        tx.execute("INSERT INTO lookout.activity(investigation_id,actor_id,kind,detail) VALUES($1::text::uuid,$2::text::uuid,'question_updated',$3)", &[&case,&actor,&json!({"question_id":command.id,"revision":revision})]).await?;
        let result = json!({"id":command.id,"revision":revision});
        tx.execute("INSERT INTO lookout.operation(actor_id,request_key,request_digest,result) VALUES($1::text::uuid,$2,$3,$4)", &[&actor,&command.request_key,&request,&result]).await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Returns true only for the first claim. A crash after commit is an unknown
    /// outcome, never a reusable ticket. Duplicate/changed requests cannot run SQL.
    pub async fn begin_attempt(
        &mut self,
        actor: &str,
        case: &str,
        id: &str,
        request_digest: &str,
    ) -> Result<bool> {
        if !canonical_id(id) {
            return Err(Error::Invalid);
        }
        let tx = self.client.transaction().await?;
        case_access(&tx, actor, case, false).await?;
        let inserted=tx.execute("INSERT INTO lookout.query_attempt(id,investigation_id,actor_id,request_digest) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,$4) ON CONFLICT(id) DO NOTHING", &[&id,&case,&actor,&request_digest]).await?;
        if inserted == 0 {
            let same=tx.query_opt("SELECT 1 FROM lookout.query_attempt WHERE id=$1::text::uuid AND investigation_id=$2::text::uuid AND actor_id=$3::text::uuid AND request_digest=$4", &[&id,&case,&actor,&request_digest]).await?;
            if same.is_none() {
                return Err(Error::Conflict);
            }
        }
        tx.commit().await?;
        Ok(inserted == 1)
    }
    pub async fn attempt(&mut self, actor: &str, case: &str, id: &str) -> Result<Value> {
        let tx = self.client.transaction().await?;
        case_access(&tx, actor, case, false).await?;
        let row=tx.query_opt("SELECT jsonb_build_object('id',id,'query_id',query_id,'started_at',started_at,'work',CASE WHEN query_id IS NULL THEN 'started' ELSE 'completed' END,'result',CASE WHEN query_id IS NULL THEN 'unconfirmed' ELSE 'available' END,'delivery','unknown') FROM lookout.query_attempt WHERE id=$1::text::uuid AND investigation_id=$2::text::uuid AND actor_id=$3::text::uuid", &[&id,&case,&actor]).await?.ok_or(Error::Denied)?;
        let result = row.get(0);
        tx.commit().await?;
        Ok(result)
    }
    /// One guarded implicit transaction binds a completed result to its exact
    /// original claim; a lost commit reply is recoverable without executing again.
    pub async fn record_attempt_query_for_identity(
        &self,
        issuer: &str,
        subject: &str,
        case: &str,
        id: &str,
        query: &CompletedQuery,
    ) -> Result<String> {
        let hash = query_digest(query)?;
        let request = query.source["request"]["body_sha256"]
            .as_str()
            .ok_or(Error::Invalid)?;
        let rows = json!(query.rows);
        let params: [(&(dyn ToSql + Sync), Type); 11] = [
            (&issuer, Type::TEXT),
            (&subject, Type::TEXT),
            (&case, Type::TEXT),
            (&id, Type::TEXT),
            (&request, Type::TEXT),
            (&query.sql, Type::TEXT),
            (&query.source, Type::JSONB),
            (&query.policy, Type::JSONB),
            (&query.scope, Type::JSONB),
            (&rows, Type::JSONB),
            (&hash, Type::TEXT),
        ];
        let records=self.client.query_typed("WITH permitted AS MATERIALIZED (
          SELECT t.id,t.investigation_id,t.actor_id FROM lookout.query_attempt t
          JOIN lookout.investigation i ON i.id=t.investigation_id
          JOIN lookout.membership m ON m.team_id=i.team_id AND m.actor_id=t.actor_id
          JOIN lookout.actor a ON a.id=m.actor_id
          WHERE a.issuer=$1 AND a.subject=$2 AND i.id=$3::text::uuid AND t.id=$4::text::uuid
            AND t.request_digest=$5 AND t.query_id IS NULL AND a.active AND m.active
          FOR SHARE OF i,m,a FOR UPDATE OF t
        ), inserted AS (
          INSERT INTO lookout.query_execution(investigation_id,actor_id,sql,source,policy,scope,rows,digest,completion)
          SELECT investigation_id,actor_id,$6,$7,$8,$9,$10,$11,'confirmed' FROM permitted RETURNING id
        ) UPDATE lookout.query_attempt t SET query_id=inserted.id FROM inserted,permitted
          WHERE t.id=permitted.id RETURNING inserted.id::text", &params).await?;
        records
            .first()
            .ok_or(Error::Denied)?
            .try_get(0)
            .map_err(Error::Database)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn question_rejects_unstorable_text_before_a_mutation() {
        let mut command = QuestionCommand {
            id: "00000000-0000-4000-8000-000000000001".into(),
            expected_revision: 0,
            objective: "Check approval".into(),
            assignee_id: "00000000-0000-4000-8000-000000000002".into(),
            status: "to_verify".into(),
            evidence_ids: vec![],
            request_key: "save".into(),
        };
        assert!(command.validate().is_ok());
        command.objective = "nul\0text".into();
        assert!(matches!(command.validate(), Err(Error::Invalid)));
        command.objective = "Check approval".into();
        command.request_key = "nul\0key".into();
        assert!(matches!(command.validate(), Err(Error::Invalid)));
    }
}
