//! Test doubles and helpers.
//!
//! The adapters here satisfy the same ports the Postgres and Redis ones do, so
//! the tests that use them drive the real router, the real middleware and the
//! real services — only the storage is swapped. That is what lets the security
//! behavior be tested on every `cargo test`, with no database to stand up, and
//! it is the practical payoff of defining the ports in the first place.

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use chrono::{DateTime, Duration, Utc};
use http_body_util::BodyExt;
use secure_auth_service::api::routes::build_router;
use secure_auth_service::api::state::AppState;
use secure_auth_service::config::Config;
use secure_auth_service::core::error::{ServiceError, ServiceResult};
use secure_auth_service::core::ports::{
    LoginProtection, PermissionResolver, RefreshTokenRepository, RevocationStore, UserRepository,
};
use secure_auth_service::core::services::access_service::AccessService;
use secure_auth_service::core::services::admin_service::AdminService;
use secure_auth_service::core::services::auth_service::AuthService;
use secure_auth_service::domain::invitation::Invitation;
use secure_auth_service::domain::permission::{Permission, RolePolicy};
use secure_auth_service::domain::session::{RefreshTokenRecord, RevocationReason};
use secure_auth_service::domain::user::{User, UserRole};
use secure_auth_service::infra::repo::access_repo::PgAccessRepository;
use secure_auth_service::infra::security::token::TokenService;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

pub const JWT_SECRET: &str = "an-integration-test-secret-of-sufficient-length";
pub const JWT_ISSUER: &str = "secure-auth-service";
pub const JWT_AUDIENCE: &str = "banking-api";
pub const DEFAULT_EMAIL: &str = "casey@bank.example";
pub const DEFAULT_PASSWORD: &str = "correct-horse-battery";

pub fn current_code(seed: &str) -> String {
    use ring::hmac;
    let key = data_encoding::BASE32.decode(seed.as_bytes()).unwrap();
    let digest = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key),
        &(Utc::now().timestamp() / 30).to_be_bytes(),
    );
    let start = usize::from(digest.as_ref()[19] % 16);
    let number = digest.as_ref()[start..start + 4]
        .iter()
        .fold(0u32, |v, b| (v << 8) | u32::from(*b));
    format!("{:06}", (number & 0x7fff_ffff) % 1_000_000)
}

// ---------------------------------------------------------------------------
// In-memory adapters
// ---------------------------------------------------------------------------

struct FixtureLogin;

#[async_trait]
impl LoginProtection for FixtureLogin {
    async fn admit(&self, _: &str, _: std::net::IpAddr) -> ServiceResult<()> {
        Ok(())
    }

    async fn verify_totp(&self, _: Uuid, code: &str) -> ServiceResult<()> {
        if code == "123456" {
            Ok(())
        } else {
            Err(ServiceError::InvalidCredentials)
        }
    }
}

#[derive(Default)]
pub struct InMemoryUserRepository {
    users: Mutex<HashMap<Uuid, User>>,
    pending: Mutex<HashMap<String, Invitation>>,
    records: Mutex<HashMap<Uuid, RefreshTokenRecord>>,
    denied: Mutex<HashSet<Uuid>>,
}

#[async_trait]
impl UserRepository for InMemoryUserRepository {
    async fn create(&self, user: &User) -> ServiceResult<User> {
        let mut users = self.users.lock().unwrap();
        if users.values().any(|stored| stored.email == user.email) {
            return Err(ServiceError::EmailAlreadyRegistered);
        }
        users.insert(user.id, user.clone());
        Ok(user.clone())
    }

    async fn issue_invitation(&self, invitation: &Invitation) -> ServiceResult<()> {
        let mut pending = self.pending.lock().unwrap();
        let users = self.users.lock().unwrap();
        if !users.get(&invitation.issued_by).is_some_and(|u| {
            u.is_active && matches!(u.role, UserRole::Admin | UserRole::SuperAdmin)
        }) {
            return Err(ServiceError::PermissionDenied(Permission::UsersWrite));
        }
        if users.values().any(|u| u.email == invitation.email) {
            return Err(ServiceError::EmailAlreadyRegistered);
        }
        pending.insert(invitation.email.clone(), invitation.clone());
        Ok(())
    }

    async fn revoke_invitation(&self, id: Uuid, actor: Uuid) -> ServiceResult<()> {
        let mut pending = self.pending.lock().unwrap();
        if !self.users.lock().unwrap().get(&actor).is_some_and(|u| {
            u.is_active && matches!(u.role, UserRole::Admin | UserRole::SuperAdmin)
        }) {
            return Err(ServiceError::PermissionDenied(Permission::UsersWrite));
        }
        let email = pending
            .values()
            .find(|inv| inv.id == id)
            .ok_or(ServiceError::InvalidInvitation)?
            .email
            .clone();
        pending.remove(&email);
        Ok(())
    }

    async fn check_invitation(&self, email: &str, token_hash: &str) -> ServiceResult<()> {
        self.pending
            .lock()
            .unwrap()
            .get(email)
            .filter(|inv| inv.token_hash == token_hash && inv.expires_at > Utc::now())
            .map(|_| ())
            .ok_or(ServiceError::InvalidInvitation)
    }

    async fn create_invited(&self, user: &User, token_hash: &str) -> ServiceResult<User> {
        let mut pending = self.pending.lock().unwrap();
        let mut users = self.users.lock().unwrap();
        let inv = pending
            .get(&user.email)
            .filter(|inv| inv.token_hash == token_hash && inv.expires_at > Utc::now())
            .ok_or(ServiceError::InvalidInvitation)?;
        if !users.get(&inv.issued_by).is_some_and(|u| {
            u.is_active && matches!(u.role, UserRole::Admin | UserRole::SuperAdmin)
        }) {
            return Err(ServiceError::InvalidInvitation);
        }
        if users.values().any(|stored| stored.email == user.email) {
            return Err(ServiceError::EmailAlreadyRegistered);
        }
        users.insert(user.id, user.clone());
        pending.remove(&user.email);
        Ok(user.clone())
    }

    async fn find_by_email(&self, email: &str) -> ServiceResult<Option<User>> {
        let users = self.users.lock().unwrap();
        Ok(users.values().find(|user| user.email == email).cloned())
    }

    async fn find_by_id(&self, id: Uuid) -> ServiceResult<Option<User>> {
        Ok(self.users.lock().unwrap().get(&id).cloned())
    }

    async fn find_for_session(&self, id: Uuid, jti: Uuid) -> ServiceResult<Option<User>> {
        let users = self.users.lock().unwrap();
        if self.denied.lock().unwrap().contains(&jti) {
            return Ok(None);
        }
        Ok(users.get(&id).cloned())
    }

    async fn list(&self, limit: i64, offset: i64) -> ServiceResult<Vec<User>> {
        let users = self.users.lock().unwrap();
        let mut all: Vec<User> = users.values().cloned().collect();
        all.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.id.cmp(&b.id)));
        Ok(all
            .into_iter()
            .skip(offset.max(0) as usize)
            .take(limit.max(0) as usize)
            .collect())
    }

    async fn update_role(
        &self,
        id: Uuid,
        expected: UserRole,
        role: UserRole,
    ) -> ServiceResult<User> {
        let mut users = self.users.lock().unwrap();
        let user = users.get_mut(&id).ok_or(ServiceError::UserNotFound(id))?;
        if user.role != expected {
            return Err(ServiceError::UserNotFound(id));
        }
        user.role = role;
        self.retire(user, RevocationReason::RoleChanged, Utc::now());
        user.updated_at = Utc::now();
        Ok(user.clone())
    }

    async fn update_active(
        &self,
        id: Uuid,
        expected: UserRole,
        is_active: bool,
    ) -> ServiceResult<User> {
        let mut users = self.users.lock().unwrap();
        let user = users.get_mut(&id).ok_or(ServiceError::UserNotFound(id))?;
        if user.role != expected {
            return Err(ServiceError::UserNotFound(id));
        }
        user.is_active = is_active;
        if !is_active {
            self.retire(user, RevocationReason::AccountDeactivated, Utc::now());
        }
        user.updated_at = Utc::now();
        Ok(user.clone())
    }

    async fn update_password_hash(
        &self,
        id: Uuid,
        password_hash: &str,
        expected_epoch: i64,
    ) -> ServiceResult<()> {
        let mut users = self.users.lock().unwrap();
        let user = users.get_mut(&id).ok_or(ServiceError::UserNotFound(id))?;
        if user.security_epoch != expected_epoch {
            return Err(ServiceError::TokenRevoked);
        }
        user.password_hash = password_hash.to_owned();
        self.retire(user, RevocationReason::PasswordChanged, Utc::now());
        user.updated_at = Utc::now();
        Ok(())
    }
}

// Share account and family state, locking the account first as in Postgres.
impl InMemoryUserRepository {
    fn retire(&self, user: &mut User, reason: RevocationReason, at: DateTime<Utc>) -> u64 {
        let mut records = self.records.lock().unwrap();
        let mut changed = 0;
        for record in records.values_mut() {
            if record.user_id == user.id && record.revoked_at.is_none() {
                record.revoked_at = Some(at);
                record.revoked_reason = Some(reason.as_str().to_owned());
                changed += 1;
            }
        }
        user.token_version += 1;
        changed
    }
}

#[async_trait]
impl RefreshTokenRepository for InMemoryUserRepository {
    async fn insert(
        &self,
        record: &RefreshTokenRecord,
        expected_version: i64,
    ) -> ServiceResult<()> {
        let users = self.users.lock().unwrap();
        if users.get(&record.user_id).map(|u| u.token_version) != Some(expected_version) {
            return Err(ServiceError::TokenRevoked);
        }
        self.records
            .lock()
            .unwrap()
            .insert(record.id, record.clone());
        Ok(())
    }

    async fn find_by_hash(&self, token_hash: &str) -> ServiceResult<Option<RefreshTokenRecord>> {
        let records = self.records.lock().unwrap();
        Ok(records
            .values()
            .find(|record| record.token_hash == token_hash)
            .cloned())
    }

    async fn rotate(&self, id: Uuid, successor: &RefreshTokenRecord) -> ServiceResult<bool> {
        let mut records = self.records.lock().unwrap();
        let now = Utc::now();

        // Mirrors the conditional UPDATE the Postgres adapter runs: the guard
        // and the write happen without releasing the lock, so a token cannot be
        // consumed twice.
        let Some(record) = records.get_mut(&id) else {
            return Ok(false);
        };
        if !record.is_usable(now) {
            return Ok(false);
        }

        record.used_at = Some(now);
        record.replaced_by = Some(successor.id);
        records.insert(successor.id, successor.clone());

        Ok(true)
    }

    async fn logout(
        &self,
        user_id: Uuid,
        jti: Uuid,
        expires_at: DateTime<Utc>,
        refresh_hash: Option<&str>,
    ) -> ServiceResult<()> {
        let _accounts = self.users.lock().unwrap();
        let now = Utc::now();
        if expires_at <= now || !self.denied.lock().unwrap().insert(jti) {
            return Err(ServiceError::TokenRevoked);
        }
        let mut records = self.records.lock().unwrap();
        let family = records
            .values()
            .find(|row| row.user_id == user_id && Some(row.token_hash.as_str()) == refresh_hash)
            .map(|row| row.family_id);
        for row in records.values_mut() {
            if row.user_id == user_id && Some(row.family_id) == family && row.revoked_at.is_none() {
                row.revoked_at = Some(now);
                row.revoked_reason = Some(RevocationReason::Logout.as_str().to_owned());
            }
        }
        Ok(())
    }

    async fn revoke_family(
        &self,
        family_id: Uuid,
        reason: RevocationReason,
        at: DateTime<Utc>,
    ) -> ServiceResult<u64> {
        let mut users = self.users.lock().unwrap();
        let mut records = self.records.lock().unwrap();
        let mut changed = 0;
        for record in records.values_mut() {
            if record.family_id == family_id && record.revoked_at.is_none() {
                if changed == 0 && reason == RevocationReason::ReuseDetected {
                    users.get_mut(&record.user_id).unwrap().token_version += 1;
                }
                record.revoked_at = Some(at);
                record.revoked_reason = Some(reason.as_str().to_owned());
                changed += 1;
            }
        }
        Ok(changed)
    }

    async fn revoke_all_for_user(
        &self,
        user_id: Uuid,
        reason: RevocationReason,
        at: DateTime<Utc>,
    ) -> ServiceResult<u64> {
        let mut users = self.users.lock().unwrap();
        let user = users
            .get_mut(&user_id)
            .ok_or(ServiceError::UserNotFound(user_id))?;
        Ok(self.retire(user, reason, at))
    }

    async fn list_for_user(&self, user_id: Uuid) -> ServiceResult<Vec<RefreshTokenRecord>> {
        let records = self.records.lock().unwrap();
        let mut found: Vec<RefreshTokenRecord> = records
            .values()
            .filter(|record| record.user_id == user_id)
            .cloned()
            .collect();
        found.sort_by_key(|record| std::cmp::Reverse(record.issued_at));
        Ok(found)
    }
}

impl InMemoryUserRepository {
    /// Move every stored token's expiry into the past, so the expiry branch can
    /// be exercised without waiting out a seven-day lifetime.
    pub fn expire_all(&self) {
        let past = Utc::now() - Duration::days(1);
        for record in self.records.lock().unwrap().values_mut() {
            record.expires_at = past;
        }
    }
}

#[derive(Default)]
pub struct InMemoryRevocationStore {
    jtis: Mutex<HashMap<Uuid, DateTime<Utc>>>,
    versions: Mutex<HashMap<Uuid, i64>>,
}

#[async_trait]
impl RevocationStore for InMemoryRevocationStore {
    async fn cache_denial(&self, jti: Uuid, expires_at: DateTime<Utc>) -> ServiceResult<()> {
        self.jtis.lock().unwrap().insert(jti, expires_at);
        Ok(())
    }

    async fn has_cached_denial(&self, jti: Uuid) -> ServiceResult<bool> {
        let jtis = self.jtis.lock().unwrap();
        // Stands in for Redis expiry: an entry past its expiry answers the same
        // as a missing one.
        Ok(jtis
            .get(&jti)
            .is_some_and(|expires_at| *expires_at > Utc::now()))
    }

    async fn check_version(&self, user_id: Uuid, version: i64) -> ServiceResult<()> {
        let mut versions = self.versions.lock().unwrap();
        let latest = versions.entry(user_id).or_default();
        if *latest > version {
            return Err(ServiceError::TokenRevoked);
        }
        *latest = version;
        Ok(())
    }

    async fn sync_pending(&self, _user_id: Uuid) -> ServiceResult<()> {
        Ok(())
    }
}

/// Serves the same grants the shipped migration seeds, parsed from that file so
/// the two cannot drift apart.
pub struct SeededPermissionResolver {
    grants: Mutex<HashMap<UserRole, RolePolicy>>,
}

impl Default for SeededPermissionResolver {
    fn default() -> Self {
        Self {
            grants: Mutex::new(
                seed_grants()
                    .into_iter()
                    .map(|(role, set)| {
                        let mut permissions: Vec<_> = set.into_iter().collect();
                        permissions.sort();
                        (
                            role,
                            RolePolicy {
                                role,
                                version: Uuid::new_v4(),
                                permissions,
                            },
                        )
                    })
                    .collect(),
            ),
        }
    }
}

/// Read the role grants from the migrations that seed them.
///
/// Hand-copying the seed into the tests would let a migration change pass
/// unnoticed; reading the file means a permission added or removed in SQL shows
/// up here immediately.
pub fn seed_grants() -> HashMap<UserRole, HashSet<Permission>> {
    use std::str::FromStr;

    let sql = concat!(
        include_str!("../../migrations/0003_role_permissions.sql"),
        include_str!("../../migrations/0005_scoped_access.sql")
    );
    let mut grants: HashMap<UserRole, HashSet<Permission>> = HashMap::new();

    for line in sql.lines() {
        let line = line.trim();
        if !line.starts_with('(') {
            continue;
        }

        let values: Vec<String> = line
            .trim_start_matches('(')
            .split(')')
            .next()
            .unwrap_or_default()
            .split(',')
            .map(|field| field.trim().trim_matches('\'').to_owned())
            .collect();

        if values.len() != 2 {
            continue;
        }

        let role = UserRole::from_str(&values[0]).expect("migration names a known role");
        let permission =
            Permission::from_str(&values[1]).expect("migration names a known permission");
        grants.entry(role).or_default().insert(permission);
    }

    assert!(!grants.is_empty(), "the migration seeds at least one grant");
    grants
}

#[async_trait]
impl PermissionResolver for SeededPermissionResolver {
    async fn permissions_for(&self, role: UserRole) -> ServiceResult<HashSet<Permission>> {
        let grants = self.grants.lock().unwrap();
        Ok(grants[&role].permissions.iter().copied().collect())
    }

    async fn grants(&self) -> ServiceResult<Vec<RolePolicy>> {
        let grants = self.grants.lock().unwrap();
        Ok(UserRole::ALL
            .into_iter()
            .map(|role| grants[&role].clone())
            .collect())
    }

    async fn replace_role_permissions(
        &self,
        _actor: secure_auth_service::domain::access::Actor,
        role: UserRole,
        expected_version: Uuid,
        permissions: &[Permission],
    ) -> ServiceResult<()> {
        let mut grants = self.grants.lock().unwrap();
        let current = grants.get_mut(&role).unwrap();
        if current.version != expected_version {
            return Err(ServiceError::PolicyConflict);
        }
        let mut next = permissions.to_vec();
        next.sort();
        next.dedup();
        if current.permissions != next {
            current.permissions = next;
            current.version = Uuid::new_v4();
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Application harness
// ---------------------------------------------------------------------------

pub struct TestApp {
    pub router: Router,
    pub state: AppState,
    pub users: Arc<InMemoryUserRepository>,
    pub refresh_tokens: Arc<InMemoryUserRepository>,
}

impl TestApp {
    pub fn new() -> Self {
        Self::with_access_ttl_minutes(15)
    }

    /// Build the application. A negative access-token lifetime mints tokens
    /// that are already expired, which is how the expiry path is tested without
    /// sleeping.
    pub fn with_access_ttl_minutes(access_ttl_minutes: i64) -> Self {
        let config = test_config(access_ttl_minutes);

        let users = Arc::new(InMemoryUserRepository::default());
        let refresh_tokens = users.clone();
        let revocations = Arc::new(InMemoryRevocationStore::default());
        let permissions = Arc::new(SeededPermissionResolver::default());

        let tokens = Arc::new(TokenService::new(
            &config.jwt_secret,
            config.jwt_issuer.clone(),
            config.jwt_audience.clone(),
            config.jwt_expiration_minutes,
        ));

        let auth = Arc::new(AuthService::new(
            users.clone(),
            refresh_tokens.clone(),
            revocations.clone(),
            tokens.clone(),
            config.refresh_token_expiration_days,
            Arc::new(FixtureLogin),
        ));

        let admin = Arc::new(AdminService::new(
            users.clone(),
            refresh_tokens.clone(),
            permissions.clone(),
            auth.clone(),
        ));

        // Scoped endpoints are exercised against live storage in the adapter suite.
        // The other routes never acquire a connection from this lazy pool.
        let pool = sqlx::PgPool::connect_lazy(&config.database_url).unwrap();
        let state = AppState {
            passkeys: None,
            browser: Arc::new(
                secure_auth_service::infra::repo::browser::BrowserStore::new(
                    pool.clone(),
                    &config.mfa_key,
                ),
            ),
            oidc: Arc::new(secure_auth_service::infra::oidc::Provider::new(
                pool.clone(),
                redis::Client::open(config.redis_url.as_str()).unwrap(),
                &config.mfa_key,
            )),
            incidents: Arc::new(
                secure_auth_service::infra::repo::incident_repo::PgIncidents(pool.clone()),
            ),
            access: Arc::new(AccessService::new(Arc::new(PgAccessRepository::new(pool)))),
            auth,
            admin,
            tokens,
            revocations,
            permissions,
            config: Arc::new(config),
        };

        Self {
            router: build_router(state.clone()),
            state,
            users,
            refresh_tokens,
        }
    }

    /// Age every issued refresh token past its expiry.
    pub async fn expire_refresh_tokens(&self) {
        self.refresh_tokens.expire_all();
    }

    /// Mint a token with this service's signing key and issuer but a different
    /// audience, standing in for a peer service that shares the secret.
    pub fn foreign_token_for_audience(&self, audience: &str) -> String {
        let foreign = TokenService::new(JWT_SECRET, JWT_ISSUER.into(), audience.into(), 15);
        foreign
            .issue_access_token(Uuid::new_v4(), UserRole::User, 0, false)
            .expect("minting a token cannot fail")
            .0
    }

    pub async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        bearer: Option<&str>,
    ) -> (StatusCode, Value) {
        request(&self.router, method, path, body, bearer).await
    }

    pub async fn register(&self, email: &str, password: &str) -> Value {
        let issuer_email = "fixture-issuer@bank.example";
        let actor = match self.users_id_for(issuer_email).await {
            Some(id) => id,
            None => {
                self.users
                    .create(&User::new(
                        issuer_email.into(),
                        String::new(),
                        UserRole::Admin,
                    ))
                    .await
                    .unwrap()
                    .id
            }
        };
        let invitation = self.state.auth.invite(actor, email).await.unwrap();
        let (status, body) = self
            .request(
                "POST",
                "/api/v1/auth/register",
                Some(json!({ "email": email, "password": password, "invitation_token": invitation.invitation_token })),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "registration failed: {body}");
        body
    }

    pub async fn login(&self, email: &str, password: &str) -> Value {
        let (status, body) = self
            .request(
                "POST",
                "/api/v1/auth/login",
                Some(json!({ "email": email, "password": password, "totp": "123456" })),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "login failed: {body}");
        body
    }

    /// Register the default fixture user and sign them in.
    pub async fn signed_in(&self) -> Value {
        self.register(DEFAULT_EMAIL, DEFAULT_PASSWORD).await;
        self.login(DEFAULT_EMAIL, DEFAULT_PASSWORD).await
    }

    /// Send a request with the `Authorization` header set verbatim, so header
    /// parsing itself can be exercised.
    pub async fn request_with_raw_authorization(
        &self,
        method: &str,
        path: &str,
        authorization: &str,
    ) -> StatusCode {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", authorization)
            .body(Body::empty())
            .unwrap();

        self.router.clone().oneshot(request).await.unwrap().status()
    }

    /// Look up a user id by address, for building request paths.
    pub async fn users_id_for(&self, email: &str) -> Option<Uuid> {
        self.users
            .find_by_email(email)
            .await
            .unwrap()
            .map(|user| user.id)
    }

    /// Register a user, promote them, and sign them in.
    pub async fn signed_in_as(&self, email: &str, password: &str, role: UserRole) -> Value {
        let user = self.register(email, password).await;

        if role != UserRole::User {
            let id: Uuid = user["id"].as_str().unwrap().parse().unwrap();
            self.users
                .update_role(id, UserRole::User, role)
                .await
                .unwrap();
        }

        self.login(email, password).await
    }
}

pub fn test_config(access_ttl_minutes: i64) -> Config {
    Config {
        port: 0,
        database_url: "postgres://unused".into(),
        database_max_connections: 1,
        redis_url: "redis://unused".into(),
        jwt_secret: JWT_SECRET.into(),
        mfa_key: [7; 32],
        jwt_issuer: JWT_ISSUER.into(),
        oidc_issuer: "http://localhost:3000".into(),
        jwt_audience: JWT_AUDIENCE.into(),
        jwt_expiration_minutes: access_ttl_minutes,
        refresh_token_expiration_days: 7,
        permission_cache_seconds: 300,
        cors_allowed_origins: "*".into(),
        bootstrap_admin_email: None,
        bootstrap_admin_password: None,
    }
}

pub fn access_token(body: &Value) -> String {
    body["access_token"]
        .as_str()
        .expect("access token")
        .to_owned()
}

pub fn refresh_token(body: &Value) -> String {
    body["refresh_token"]
        .as_str()
        .expect("refresh token")
        .to_owned()
}

pub fn error_code(body: &Value) -> &str {
    body["error"].as_str().unwrap_or("<no error code>")
}

pub async fn request(
    router: &Router,
    method: &str,
    path: &str,
    body: Option<Value>,
    bearer: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);

    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }

    let request = match body {
        Some(payload) => builder
            .header("content-type", "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };

    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();

    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };

    (status, value)
}
