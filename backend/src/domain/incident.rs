//! Only opaque evidence references belong in the identity service.
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Suspend,
    Dismiss,
    Vote,
    AuthorizeRecovery,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct Incident {
    pub id: Uuid,
    pub team_id: Uuid,
    pub subject_id: Uuid,
    pub manager_id: Uuid,
    pub status: String,
    pub opened_at: DateTime<Utc>,
    pub deadline: DateTime<Utc>,
    pub vote_until: Option<DateTime<Utc>>,
    pub suspended_at: Option<DateTime<Utc>>,
    pub eligible: i64,
    pub votes: i64,
}

impl Incident {
    pub fn quorum(&self) -> bool {
        self.eligible > 0 && self.votes > self.eligible / 4
    }
}
