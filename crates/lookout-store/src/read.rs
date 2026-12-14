//! Bounded case metadata and protected single-evidence reads. Only the service
//! may release evidence, after current row/field checks and public projection.
use crate::{Error, Result, Store, case_access};
use serde_json::Value;

impl Store {
    /// Recent references contain no evidence label, SQL, rows, note body or
    /// source/policy receipt. Truncation is explicit rather than an empty result.
    pub async fn case_overview(&mut self, actor: &str, case: &str) -> Result<Value> {
        let tx = self.client.transaction().await?;
        case_access(&tx, actor, case, false).await?;
        let mut view: Value = tx
            .query_one(
                "SELECT jsonb_build_object(
              'id',i.id,'title',i.title,'team_id',i.team_id,'revision',i.revision,
              'status',i.workflow_status,'conclusion',i.conclusion,
              'alert',jsonb_build_object('id',ar.id,'title',ar.title,'source',ar.source,
                  'external_id',ar.external_id,'revision',ar.revision,'context',ar.context,'detectr',d.finding),
              'recent_evidence',COALESCE((SELECT jsonb_agg(jsonb_build_object(
                  'id',e.id,'actor_id',e.actor_id,'actor_name',u.display_name,
                  'recorded_at',e.recorded_at) ORDER BY e.recorded_at DESC,e.id DESC)
                FROM (SELECT id,actor_id,recorded_at FROM lookout.evidence
                  WHERE investigation_id=i.id ORDER BY recorded_at DESC,id DESC LIMIT 21) e
                JOIN lookout.actor u ON u.id=e.actor_id),'[]'::jsonb),
              'recent_activity',COALESCE((SELECT jsonb_agg(jsonb_build_object(
                  'id',a.id,'actor_id',a.actor_id,'actor_name',u.display_name,
                  'kind',a.kind,'recorded_at',a.recorded_at) ORDER BY a.id DESC)
                FROM (SELECT id,actor_id,kind,recorded_at FROM lookout.activity
                  WHERE investigation_id=i.id ORDER BY id DESC LIMIT 21) a
                JOIN lookout.actor u ON u.id=a.actor_id),'[]'::jsonb))
             FROM lookout.investigation i JOIN lookout.alert_reference ar
               ON ar.id=i.alert_id AND ar.team_id=i.team_id
             LEFT JOIN lookout.detectr_alert_overview d ON d.alert_id=ar.id AND d.team_id=i.team_id WHERE i.id=$1::text::uuid",
                &[&case],
            )
            .await?
            .get(0);
        trim(&mut view, "recent_evidence", "evidence_has_more")?;
        trim(&mut view, "recent_activity", "activity_has_more")?;
        view["questions"] = tx.query_one("SELECT COALESCE(jsonb_agg(item ORDER BY updated_at DESC,id),'[]'::jsonb) FROM (
          SELECT q.id,q.updated_at,jsonb_build_object('id',q.id,'objective',q.objective,
            'assignee_id',q.assignee_id,'assignee_name',a.display_name,'status',q.status,
            'revision',q.revision,'updated_by',q.updated_by,'updated_at',q.updated_at,
            'evidence_ids',COALESCE((SELECT jsonb_agg(e.evidence_id ORDER BY e.evidence_id) FROM lookout.question_evidence e WHERE e.question_id=q.id),'[]'::jsonb)) AS item
          FROM lookout.question q JOIN lookout.actor a ON a.id=q.assignee_id WHERE q.investigation_id=$1::text::uuid ORDER BY q.updated_at DESC,q.id LIMIT 100) q", &[&case]).await?.get(0);
        view["members"] = tx.query_one("SELECT COALESCE(jsonb_agg(jsonb_build_object('id',id,'name',display_name) ORDER BY display_name,id),'[]'::jsonb) FROM (SELECT a.id,a.display_name FROM lookout.actor a JOIN lookout.membership m ON m.actor_id=a.id JOIN lookout.investigation i ON i.team_id=m.team_id WHERE i.id=$1::text::uuid AND m.active AND a.active ORDER BY a.display_name,a.id LIMIT 201) a", &[&case]).await?.get(0);
        let members = view["members"].as_array_mut().ok_or(Error::Invalid)?;
        let more = members.len() > 200;
        members.truncate(200);
        view["members_has_more"] = more.into();
        view["recent_queries"] = tx.query_one("SELECT COALESCE(jsonb_agg(jsonb_build_object('id',id,'started_at',started_at,'work',CASE WHEN query_id IS NULL THEN 'started' ELSE 'completed' END,'result',CASE WHEN query_id IS NULL THEN 'unconfirmed' ELSE 'available' END,'delivery','unknown') ORDER BY started_at DESC,id DESC),'[]'::jsonb) FROM (SELECT id,started_at,query_id FROM lookout.query_attempt WHERE investigation_id=$1::text::uuid AND actor_id=$2::text::uuid ORDER BY started_at DESC,id DESC LIMIT 21) t", &[&case,&actor]).await?.get(0);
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
            .query_opt(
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
                &[&evidence, &case],
            )
            .await?
            .ok_or(Error::Denied)?
            .get(0);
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
