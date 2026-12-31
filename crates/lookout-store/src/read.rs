//! Bounded case metadata and protected single-evidence reads. Only the service
//! may release evidence, after current row/field checks and public projection.
use crate::{Error, Result, Store, case_access};
use serde_json::Value;
use tokio_postgres::types::Type;

impl Store {
    /// Recent references contain no evidence label, SQL, rows, note body or
    /// source/policy receipt. Truncation is explicit rather than an empty result.
    pub async fn case_overview(&mut self, actor: &str, case: &str) -> Result<Value> {
        let tx = self.client.transaction().await?;
        case_access(&tx, actor, case, false).await?;
        let mut view: Value = tx
            .query_typed_one(
                include_str!("case_overview.sql"),
                &[(&case, Type::TEXT), (&actor, Type::TEXT)],
            )
            .await?
            .try_get(0)?;
        trim(&mut view, "recent_evidence", "evidence_has_more")?;
        trim(&mut view, "recent_activity", "activity_has_more")?;
        let members = view["members"].as_array_mut().ok_or(Error::Invalid)?;
        let more = members.len() > 200;
        members.truncate(200);
        view["members_has_more"] = more.into();
        trim(&mut view, "recent_queries", "queries_has_more")?;
        tx.commit().await?;
        Ok(view)
    }
    /// Protected backend value, including complete historical source/policy.
    /// Membership grants no release authority. Consumers must check the current
    /// reader's data/field rights and serialize an explicit public projection.
    pub async fn evidence_for_read(
        &mut self,
        actor: &str,
        case: &str,
        evidence: &str,
    ) -> Result<Value> {
        let tx = self.client.transaction().await?;
        case_access(&tx, actor, case, false).await?;
        let mut view: Value = tx
            .query_typed_opt(
                "SELECT jsonb_build_object(
              'id',e.id,'label',e.label,'actor_id',e.actor_id,'actor_name',u.display_name,
              'rows',e.rows,'digest',e.digest,'recorded_at',e.recorded_at,
              'query_id',q.id,'sql',q.sql,'source',q.source,'policy',q.policy,'scope',q.scope,
              'notes',COALESCE((SELECT jsonb_agg(jsonb_build_object(
                  'id',n.id,'body',n.body,'actor_id',n.actor_id,'actor_name',nu.display_name,
                  'recorded_at',n.recorded_at) ORDER BY n.recorded_at DESC,n.id DESC)
                FROM (SELECT id,body,actor_id,recorded_at FROM lookout.note
                  WHERE evidence_id=e.id AND investigation_id=e.investigation_id
                  ORDER BY recorded_at DESC,id DESC LIMIT 21) n
                JOIN lookout.actor nu ON nu.id=n.actor_id),'[]'::jsonb))
             FROM lookout.evidence e JOIN lookout.query_execution q
               ON q.id=e.query_id AND q.investigation_id=e.investigation_id
               AND q.actor_id=e.actor_id AND q.completion='confirmed'
             JOIN lookout.actor u ON u.id=e.actor_id
             WHERE e.id=$1::text::uuid AND e.investigation_id=$2::text::uuid",
                &[(&evidence, Type::TEXT), (&case, Type::TEXT)],
            )
            .await?
            .ok_or(Error::Denied)?
            .try_get(0)?;
        trim(&mut view, "notes", "notes_has_more")?;
        tx.commit().await?;
        Ok(view)
    }
}

fn trim(view: &mut Value, field: &str, flag: &str) -> Result<()> {
    let entries = view
        .get_mut(field)
        .and_then(Value::as_array_mut)
        .ok_or(Error::Invalid)?;
    let has_more = entries.len() > 20;
    entries.truncate(20);
    view[flag] = has_more.into();
    Ok(())
}
