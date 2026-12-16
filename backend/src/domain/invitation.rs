use chrono::{DateTime, Utc};
use uuid::Uuid;

/// The persisted credential contains only a digest. The raw token is
/// returned to the issuer once and never included in this record.
#[derive(Clone)]
pub struct Invitation {
    pub id: Uuid,
    pub email: String,
    pub token_hash: String,
    pub issued_by: Uuid,
    pub expires_at: DateTime<Utc>,
}
