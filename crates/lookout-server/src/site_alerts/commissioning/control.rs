//! Grant management on the holder's private commissioning socket.
use super::browser::Scope;
use crate::Result;
use serde::{Deserialize, Serialize};
use std::{sync::mpsc, time::Duration};
use tokio::{sync::mpsc::Sender, time::Instant};

#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    GrantReceipt {
        session_ref: String,
        scope: Scope,
        interaction_ref: String,
    },
    Revoke {
        session_ref: String,
        scope: Scope,
        interaction_ref: String,
        expected_grant_ref: String,
    },
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(super) enum Response {
    Issued {
        grant_ref: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        expires_at: Option<u64>,
    },
    Revoked {
        grant_ref: String,
    },
}

pub(super) struct Call {
    pub request: Request,
    pub deadline: Instant,
    pub reply: mpsc::SyncSender<Option<Response>>,
}

pub(super) fn query(owner: Option<&Sender<Call>>, request: Request) -> Result<Vec<u8>> {
    let owner = owner.ok_or("browser holder unavailable")?;
    let (reply, response) = mpsc::sync_channel(1);
    let budget = Duration::from_secs(50);
    owner
        .try_send(Call {
            request,
            deadline: Instant::now() + budget,
            reply,
        })
        .map_err(|_| "browser holder busy")?;
    let receipt = response
        .recv_timeout(budget)?
        .ok_or("grant inquiry rejected")?;
    Ok(serde_json::to_vec(&receipt)?)
}
