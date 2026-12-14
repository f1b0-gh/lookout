//! Protected SQL recipes. Membership checks here do not replace current service
//! disclosure policy. Loading a recipe never admits or executes its SQL.
use crate::{Error, Result, Store, bounded, canonical_id, digest};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio_postgres::Transaction;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SavedSearchVisibility {
    Private,
    Team,
}
impl SavedSearchVisibility {
    fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Team => "team",
        }
    }
}

/// An owned snapshot: capture its ID, revision and exact SQL in execution
/// provenance. Later edits/deletion cannot change this value. It conveys no grant.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SavedSearch {
    pub id: String,
    pub team_id: String,
    pub owner_id: String,
    pub visibility: SavedSearchVisibility,
    pub title: String,
    pub sql: String,
    pub revision: i64,
    pub updated_by: String,
    pub updated_at: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SavedSearchCommand {
    pub id: String,
    pub title: String,
    pub sql: String,
    pub visibility: SavedSearchVisibility,
    /// Zero creates; a positive value updates that exact revision.
    pub expected_revision: i64,
    pub request_key: String,
}
impl SavedSearchCommand {
    pub fn validate(&self) -> Result<()> {
        validate_mutation(&self.id, self.expected_revision, &self.request_key)?;
        if !valid_text(&self.title, 256) || !valid_text(&self.sql, 32768) {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteSavedSearch {
    pub id: String,
    pub expected_revision: i64,
    pub request_key: String,
}
impl DeleteSavedSearch {
    pub fn validate(&self) -> Result<()> {
        validate_mutation(&self.id, self.expected_revision, &self.request_key)?;
        if self.expected_revision == 0 {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

/// Original operation acknowledgment, including on replay. This is not current
/// recipe content and does not prove that the recipe still exists.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SavedSearchMutation {
    pub id: String,
    /// Created/updated revision, or the removed revision for deletion.
    pub revision: i64,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SavedSearchList {
    pub items: Vec<SavedSearch>,
    /// Exclusive ID cursor; ordering is stable across content edits.
    pub next_after: Option<String>,
}

impl Store {
    /// Check active membership for a trusted service action. The service still
    /// supplies its own current action and data-disclosure authorization.
    pub async fn check_team_member(&mut self, actor: &str, team: &str) -> Result<()> {
        validate_scope(actor, team)?;
        // A fresh implicit transaction observes both active rows and holds the
        // same row locks through this statement. No decision or snapshot is
        // retained between checks. Mutations keep their explicit transactions.
        self.client
            .query_typed_opt(
                "SELECT 1 FROM lookout.membership m JOIN lookout.actor a ON a.id=m.actor_id
             WHERE m.team_id=$1::text::uuid AND m.actor_id=$2::text::uuid AND m.active AND a.active
             FOR SHARE OF m,a",
                &[
                    (
                        &team as &(dyn tokio_postgres::types::ToSql + Sync),
                        tokio_postgres::types::Type::TEXT,
                    ),
                    (&actor, tokio_postgres::types::Type::TEXT),
                ],
            )
            .await?
            .ok_or(Error::Denied)?;
        Ok(())
    }

    pub async fn saved_search(&mut self, actor: &str, team: &str, id: &str) -> Result<SavedSearch> {
        validate_scope(actor, team)?;
        if !canonical_id(id) {
            return Err(Error::Invalid);
        }
        let tx = self.client.transaction().await?;
        team_access(&tx, actor, team).await?;
        let result = load_search(&tx, actor, team, id, false).await?;
        tx.commit().await?;
        Ok(result)
    }

    /// At most 100 SQL recipes (each at most 32 KiB) per page. Rechecks authority
    /// on every page; the cursor is not an authorization token or snapshot claim.
    pub async fn saved_searches(
        &mut self,
        actor: &str,
        team: &str,
        after: Option<&str>,
        limit: u32,
    ) -> Result<SavedSearchList> {
        validate_scope(actor, team)?;
        if !(1..=100).contains(&limit) || after.is_some_and(|id| !canonical_id(id)) {
            return Err(Error::Invalid);
        }
        let tx = self.client.transaction().await?;
        team_access(&tx, actor, team).await?;
        let rows = tx
            .query(
                "SELECT to_jsonb(s) FROM lookout.saved_search s
             WHERE NOT deleted AND team_id=$1::text::uuid AND (owner_id=$2::text::uuid OR visibility='team')
             AND ($3::text IS NULL OR id>$3::text::uuid) ORDER BY id LIMIT $4 FOR SHARE OF s",
                &[&team, &actor, &after, &(i64::from(limit) + 1)],
            )
            .await?;
        let mut items = rows
            .into_iter()
            .map(|row| serde_json::from_value(row.try_get(0)?).map_err(|_| Error::Invalid))
            .collect::<Result<Vec<SavedSearch>>>()?;
        let next_after = if items.len() > limit as usize {
            items.pop();
            items.last().map(|item| item.id.clone())
        } else {
            None
        };
        tx.commit().await?;
        Ok(SavedSearchList { items, next_after })
    }

    /// Current team members may edit shared recipes; only their owner may change
    /// visibility. Receipts contain no historical title or SQL.
    pub async fn save_search(
        &mut self,
        actor: &str,
        team: &str,
        command: &SavedSearchCommand,
    ) -> Result<SavedSearchMutation> {
        validate_scope(actor, team)?;
        command.validate()?;
        let request = request_digest("saved_search.save", team, command)?;
        let tx = self.client.transaction().await?;
        team_access(&tx, actor, team).await?;
        if let Some(receipt) = replay(&tx, actor, &command.request_key, &request).await? {
            // An old operation must not bypass a later visibility change or deletion.
            load_search(&tx, actor, team, &command.id, false).await?;
            tx.commit().await?;
            return Ok(receipt);
        }
        let visibility = command.visibility.as_str();
        if command.expected_revision == 0 {
            let changed = tx.execute(
                "INSERT INTO lookout.saved_search(id,team_id,owner_id,visibility,title,sql,revision,updated_by)
                 VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,$4,$5,$6,1,$3::text::uuid)
                 ON CONFLICT(id) DO NOTHING",
                &[&command.id, &team, &actor, &visibility, &command.title, &command.sql],
            ).await?;
            if changed != 1 {
                return Err(Error::Conflict);
            }
        } else {
            let current = load_search(&tx, actor, team, &command.id, true).await?;
            if current.owner_id != actor && current.visibility != command.visibility {
                return Err(Error::Denied);
            }
            if current.revision != command.expected_revision {
                return Err(Error::Conflict);
            }
            let changed = tx.execute(
                "UPDATE lookout.saved_search SET visibility=$3,title=$4,sql=$5,revision=revision+1,
                 updated_by=$6::text::uuid,updated_at=clock_timestamp()
                 WHERE id=$1::text::uuid AND team_id=$2::text::uuid AND revision=$7",
                &[&command.id, &team, &visibility, &command.title, &command.sql, &actor, &command.expected_revision],
            ).await?;
            if changed != 1 {
                return Err(Error::Conflict);
            }
        }
        let receipt = SavedSearchMutation {
            id: command.id.clone(),
            revision: command.expected_revision + 1,
        };
        record_operation(&tx, actor, &command.request_key, &request, &receipt).await?;
        tx.commit().await?;
        Ok(receipt)
    }

    pub async fn delete_saved_search(
        &mut self,
        actor: &str,
        team: &str,
        command: &DeleteSavedSearch,
    ) -> Result<SavedSearchMutation> {
        validate_scope(actor, team)?;
        command.validate()?;
        let request = request_digest("saved_search.delete", team, command)?;
        let tx = self.client.transaction().await?;
        team_access(&tx, actor, team).await?;
        if let Some(receipt) = replay(&tx, actor, &command.request_key, &request).await? {
            // The digest binds team, actor-owned ledger key, ID and removed revision.
            // This acknowledgment discloses no recipe content and never deletes again.
            tx.commit().await?;
            return Ok(receipt);
        }
        let current = load_search(&tx, actor, team, &command.id, true).await?;
        if current.revision != command.expected_revision {
            return Err(Error::Conflict);
        }
        let changed = tx.execute(
            "UPDATE lookout.saved_search SET deleted=true,title='',sql='',updated_by=$4::text::uuid,
             updated_at=clock_timestamp() WHERE id=$1::text::uuid AND team_id=$2::text::uuid AND revision=$3 AND NOT deleted",
            &[&command.id, &team, &command.expected_revision, &actor],
        ).await?;
        if changed != 1 {
            return Err(Error::Conflict);
        }
        let receipt = SavedSearchMutation {
            id: command.id.clone(),
            revision: current.revision,
        };
        record_operation(&tx, actor, &command.request_key, &request, &receipt).await?;
        tx.commit().await?;
        Ok(receipt)
    }
}

fn valid_text(value: &str, max: usize) -> bool {
    bounded(value, max) && !value.contains('\0')
}
fn validate_scope(actor: &str, team: &str) -> Result<()> {
    if !canonical_id(actor) || !canonical_id(team) {
        return Err(Error::Invalid);
    }
    Ok(())
}
fn validate_mutation(id: &str, revision: i64, key: &str) -> Result<()> {
    if !canonical_id(id) || !(0..i64::MAX).contains(&revision) || !valid_text(key, 128) {
        return Err(Error::Invalid);
    }
    Ok(())
}
fn request_digest(action: &str, team: &str, command: &impl Serialize) -> Result<String> {
    Ok(digest(
        &serde_json::to_vec(&json!({"action":action,"team":team,"command":command}))
            .map_err(|_| Error::Invalid)?,
    ))
}
async fn team_access(tx: &Transaction<'_>, actor: &str, team: &str) -> Result<()> {
    tx.query_opt(
        "SELECT 1 FROM lookout.membership m JOIN lookout.actor a ON a.id=m.actor_id
         WHERE m.team_id=$1::text::uuid AND m.actor_id=$2::text::uuid AND m.active AND a.active
         FOR SHARE OF m,a",
        &[&team, &actor],
    )
    .await?
    .ok_or(Error::Denied)?;
    Ok(())
}
async fn load_search(
    tx: &Transaction<'_>,
    actor: &str,
    team: &str,
    id: &str,
    write: bool,
) -> Result<SavedSearch> {
    let mode = if write { "UPDATE" } else { "SHARE" };
    let row = tx
        .query_opt(
            &format!(
                "SELECT to_jsonb(s) FROM lookout.saved_search s
         WHERE NOT deleted AND id=$1::text::uuid AND team_id=$2::text::uuid
         AND (owner_id=$3::text::uuid OR visibility='team') FOR {mode} OF s"
            ),
            &[&id, &team, &actor],
        )
        .await?
        .ok_or(Error::Denied)?;
    serde_json::from_value(row.try_get(0)?).map_err(|_| Error::Invalid)
}
async fn replay(
    tx: &Transaction<'_>,
    actor: &str,
    key: &str,
    request: &str,
) -> Result<Option<SavedSearchMutation>> {
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
        &[&format!("{actor}/{key}")],
    )
    .await?;
    let Some(row) = tx.query_opt(
        "SELECT request_digest,result FROM lookout.operation WHERE actor_id=$1::text::uuid AND request_key=$2",
        &[&actor, &key],
    ).await? else { return Ok(None) };
    if row.try_get::<_, String>(0)? != request {
        return Err(Error::Conflict);
    }
    Ok(Some(
        serde_json::from_value(row.try_get(1)?).map_err(|_| Error::Invalid)?,
    ))
}
async fn record_operation(
    tx: &Transaction<'_>,
    actor: &str,
    key: &str,
    request: &str,
    receipt: &SavedSearchMutation,
) -> Result<()> {
    tx.execute(
        "INSERT INTO lookout.operation(actor_id,request_key,request_digest,result) VALUES($1::text::uuid,$2,$3,$4)",
        &[&actor, &key, &request, &json!(receipt)],
    ).await?;
    Ok(())
}
