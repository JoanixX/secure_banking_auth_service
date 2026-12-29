#[path = "oidc/refresh.rs"]
mod refresh;
#[path = "oidc/services.rs"]
mod services;
mod support;

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    response::Response,
    Router,
};
use data_encoding::{BASE64, BASE64URL_NOPAD};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use secure_auth_service::{
    api::routes::build_router,
    build_state,
    core::ports::UserRepository,
    domain::{
        oidc::{digest, random_token},
        user::{User, UserRole},
    },
    infra::{self, repo::user_repo::PgUserRepository, security::hashing},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use support::{request, DEFAULT_PASSWORD};
use tower::ServiceExt;
use url::{form_urlencoded, Url};
use uuid::Uuid;

const REDIRECT: &str = "https://client.example/callback";
const ISSUER: &str = "http://localhost:3000";
const USERINFO: &str = "/oauth/userinfo";

struct Lab {
    pool: PgPool,
    api: Router,
    replica: Router,
    app: Uuid,
    team: Uuid,
    subject: User,
    owner: User,
    admin: String,
    bearer: String,
    verifier: String,
}

async fn read(response: Response) -> String {
    String::from_utf8(
        to_bytes(response.into_body(), 65536)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

fn form(params: &[(&str, &str)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish()
}

async fn submit(
    router: &Router,
    path: &str,
    client: &str,
    secret: Option<&str>,
    fields: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut builder =
        Request::post(path).header("content-type", "application/x-www-form-urlencoded");
    // Give each synthetic client a stable socket peer across replicas and
    // isolate its Redis budget from other tests using the same database.
    if let Ok(id) = Uuid::parse_str(client) {
        let addr = std::net::SocketAddr::from((*id.as_bytes(), 443));
        builder = builder.extension(axum::extract::ConnectInfo(addr));
    }
    let mut params = fields.to_vec();
    if let Some(secret) = secret {
        builder = builder.header(
            "authorization",
            format!(
                "Basic {}",
                BASE64.encode(format!("{client}:{secret}").as_bytes())
            ),
        );
    } else {
        params.push(("client_id", client));
    }
    let response = router
        .clone()
        .oneshot(builder.body(Body::from(form(&params))).unwrap())
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let data = read(response).await;
    (
        status,
        if data.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&data).unwrap()
        },
    )
}

impl Lab {
    async fn new() -> Option<Self> {
        let (Ok(db), Ok(cache)) = (
            std::env::var("TEST_DATABASE_URL"),
            std::env::var("TEST_REDIS_URL"),
        ) else {
            assert!(std::env::var_os("REQUIRE_INTEGRATION_TESTS").is_none());
            return None;
        };
        let pool = infra::db::connect(&db, 6).await.unwrap();
        infra::db::run_migrations(&pool).await.unwrap();
        let mut config = support::test_config(15);
        config.jwt_secret = random_token();
        let redis = infra::cache::connect(&cache).unwrap();
        let state = build_state(config.clone(), pool.clone(), redis.clone());
        let replica = build_router(build_state(config, pool.clone(), redis));
        let users = PgUserRepository::new(pool.clone());
        let hash = hashing::hash_password(DEFAULT_PASSWORD).unwrap();
        let account = |role| {
            User::new(
                format!("{}@bank.example", Uuid::new_v4()),
                hash.clone(),
                role,
            )
        };
        let owner = account(UserRole::SuperAdmin);
        let subject = account(UserRole::User);
        let manager = account(UserRole::User);
        for user in [&owner, &subject, &manager] {
            users.create(user).await.unwrap();
        }
        let app = Uuid::new_v4();
        let team = Uuid::new_v4();
        sqlx::query("INSERT INTO applications VALUES ($1,$2)")
            .bind(app)
            .bind(format!("<app>{app}"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO teams VALUES ($1,$2,'Finance')")
            .bind(team)
            .bind(app)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO team_members(team_id,user_id,is_manager) VALUES ($1,$2,true),($1,$3,false)")
            .bind(team).bind(manager.id).bind(subject.id).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO team_assignments VALUES ($1,$2,$3,'viewer')")
            .bind(team)
            .bind(manager.id)
            .bind(subject.id)
            .execute(&pool)
            .await
            .unwrap();
        let issue = |u: &User| {
            state
                .tokens
                .issue_access_token(u.id, u.role, 0, u.role.requires_mfa())
                .unwrap()
                .0
        };
        let admin = issue(&owner);
        let bearer = issue(&subject);
        Some(Self {
            api: build_router(state),
            replica,
            pool,
            owner,
            admin,
            subject,
            bearer,
            app,
            team,
            verifier: random_token(),
        })
    }

    fn clients(&self) -> String {
        format!("/api/v1/admin/applications/{}/clients", self.app)
    }

    async fn register(&self, confidential: bool) -> (String, Option<String>) {
        self.registration(confidential, false).await
    }

    async fn registration(&self, confidential: bool, offline: bool) -> (String, Option<String>) {
        let mut scopes = vec!["openid", "email", "payments:read", "payments:approve"];
        if offline {
            scopes.push("offline_access");
        }
        let (status, body) = request(
            &self.api,
            "POST",
            &self.clients(),
            Some(json!({
                "redirect_uri":REDIRECT,"confidential":confidential,"team_id":self.team,
                "scopes":scopes
            })),
            Some(&self.admin),
        )
        .await;
        assert_eq!(status, 201);
        assert_eq!(
            body["audience"],
            format!("urn:bank:application:{}", self.app)
        );
        assert_eq!(
            body["grant_types"]
                .as_array()
                .unwrap()
                .contains(&json!("refresh_token")),
            offline
        );
        let secret = body["client_secret"].as_str().map(str::to_owned);
        assert_eq!(secret.is_some(), confidential);
        (body["client_id"].as_str().unwrap().to_owned(), secret)
    }

    fn authorize(&self, client: &str, scope: &str) -> String {
        let challenge = digest(&self.verifier);
        let mut params = vec![
            ("client_id", client),
            ("scope", scope),
            ("state", "opaque+&state"),
            ("redirect_uri", REDIRECT),
            ("response_type", "code"),
            ("code_challenge_method", "S256"),
            ("code_challenge", &challenge),
        ];
        if scope.contains("offline_access") {
            params.push(("prompt", "consent"));
        }
        if scope.contains("openid") {
            params.push(("nonce", "client-nonce"));
        }
        format!("/oauth/authorize?{}", form(&params))
    }

    async fn start(&self, client: &str, scope: &str) -> (String, String) {
        let response = self
            .api
            .clone()
            .oneshot(
                Request::get(self.authorize(client, scope))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
        assert!(cookie.contains("HttpOnly"));
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let cookie = cookie.split(';').next().unwrap().to_owned();
        let html = read(response).await;
        assert!(html.contains("&lt;app&gt;"));
        assert_eq!(
            html.contains("Keep access after you leave"),
            scope.contains("offline_access")
        );
        let csrf = html
            .split_once("name=\"csrf\" value=\"")
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap()
            .to_owned();
        (cookie, csrf)
    }

    async fn decide(&self, cookie: &str, csrf: &str, user: &User, decision: &str) -> Response {
        let body = form(&[
            ("csrf", csrf),
            ("email", &user.email),
            ("password", DEFAULT_PASSWORD),
            ("decision", decision),
        ]);
        self.replica
            .clone()
            .oneshot(
                Request::post("/oauth/authorize")
                    .header("cookie", cookie)
                    .header("origin", ISSUER)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn code(&self, client: &str, scope: &str) -> String {
        let (cookie, csrf) = self.start(client, scope).await;
        let response = self.decide(&cookie, &csrf, &self.subject, "allow").await;
        assert_eq!(response.status(), 303);
        let callback = Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
        assert_eq!(callback.as_str().split('?').next(), Some(REDIRECT));
        let params: std::collections::HashMap<_, _> = callback.query_pairs().collect();
        assert_eq!(params["state"], "opaque+&state");
        assert_eq!(params["iss"], ISSUER);
        params["code"].to_string()
    }

    async fn exchange(
        &self,
        client: &str,
        code: &str,
        verifier: &str,
        redirect: &str,
        secret: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::post("/oauth/token")
            .header("content-type", "application/x-www-form-urlencoded");
        let mut params = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("code_verifier", verifier),
            ("redirect_uri", redirect),
        ];
        if let Some(s) = secret {
            builder = builder.header(
                "authorization",
                format!(
                    "Basic {}",
                    BASE64.encode(format!("{client}:{s}").as_bytes())
                ),
            );
        } else {
            params.push(("client_id", client));
        }
        let response = self
            .api
            .clone()
            .oneshot(builder.body(Body::from(form(&params))).unwrap())
            .await
            .unwrap();
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        (
            response.status(),
            serde_json::from_str(&read(response).await).unwrap(),
        )
    }

    async fn info(&self, token: &str) -> (StatusCode, Value) {
        request(&self.replica, "GET", USERINFO, None, Some(token)).await
    }
}

#[tokio::test]
async fn validate_discovery_signatures_rotation_and_session_isolation() {
    let Some(lab) = Lab::new().await else { return };
    let discovery = request(
        &lab.api,
        "GET",
        "/.well-known/openid-configuration",
        None,
        None,
    )
    .await
    .1;
    assert_eq!(discovery["issuer"], ISSUER);
    assert_eq!(
        discovery["code_challenge_methods_supported"],
        json!(["S256"])
    );
    let (client, _) = lab.register(false).await;
    let code = lab.code(&client, "openid email").await;
    let (status, tokens) = lab
        .exchange(&client, &code, &lab.verifier, REDIRECT, None)
        .await;
    assert_eq!(status, 200);
    assert!(tokens.get("refresh_token").is_none());
    let access = tokens["access_token"].as_str().unwrap();
    let id = tokens["id_token"].as_str().unwrap();
    let kid = decode_header(id).unwrap().kid.unwrap();
    let rotation = request(
        &lab.replica,
        "POST",
        "/api/v1/admin/oidc/keys/rotate",
        None,
        Some(&lab.admin),
    )
    .await;
    assert_eq!(rotation.0, 200);
    assert_ne!(rotation.1["kid"], kid);
    let keys = request(&lab.replica, "GET", "/oauth/jwks", None, None)
        .await
        .1;
    let list = keys["keys"].as_array().unwrap();
    assert!(list.iter().any(|k| k["kid"] == rotation.1["kid"]));
    assert!(list
        .iter()
        .all(|k| k.get("d").is_none() && k.get("sealed_key").is_none()));
    let key = list.iter().find(|k| k["kid"] == kid).unwrap();
    let decoder =
        DecodingKey::from_rsa_components(key["n"].as_str().unwrap(), key["e"].as_str().unwrap())
            .unwrap();
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[&client]);
    let claims = decode::<Value>(id, &decoder, &validation).unwrap().claims;
    assert_eq!(claims["sub"], lab.subject.id.to_string());
    assert_eq!(claims["nonce"], "client-nonce");
    assert_eq!(claims["amr"], json!(["pwd"]));
    assert_eq!(
        claims["at_hash"],
        BASE64URL_NOPAD.encode(&Sha256::digest(access.as_bytes())[..16])
    );
    assert!(decode::<Value>(access, &decoder, &validation).is_err());
    validation.set_audience(&[format!("urn:bank:application:{}", lab.app)]);
    let delegated = decode::<Value>(access, &decoder, &validation).unwrap();
    assert_eq!(delegated.header.typ.as_deref(), Some("at+jwt"));
    assert_eq!(delegated.claims["client_id"], client);
    assert_eq!(
        lab.info(access).await.1,
        json!({"sub":lab.subject.id,"email":lab.subject.email})
    );
    for rejected in [id, &lab.bearer] {
        assert_eq!(lab.info(rejected).await.0, 401);
    }
    assert_eq!(
        request(&lab.api, "GET", "/api/v1/me", None, Some(access))
            .await
            .0,
        401
    );
    let disabled = format!("{}/{client}/disable", lab.clients());
    assert_eq!(
        request(&lab.api, "POST", &disabled, None, Some(&lab.admin))
            .await
            .0,
        204
    );
    assert_eq!(lab.info(access).await.0, 401);
}

#[tokio::test]
async fn reject_invalid_registration_consent_and_privileged_login() {
    let Some(lab) = Lab::new().await else { return };
    let registration = json!({"redirect_uri":REDIRECT,"confidential":false,"scopes":["openid"]});
    assert_eq!(
        request(
            &lab.api,
            "POST",
            &lab.clients(),
            Some(registration.clone()),
            Some(&lab.bearer)
        )
        .await
        .0,
        403
    );
    let mut bad = registration;
    bad["redirect_uri"] = json!("http://client.example/callback");
    assert!(request(
        &lab.api,
        "POST",
        &lab.clients(),
        Some(bad),
        Some(&lab.admin)
    )
    .await
    .0
    .is_client_error());
    let (client, _) = lab.register(false).await;
    let path = lab.authorize(&client, "openid");
    for invalid in [
        path.replace("S256", "plain"),
        path.replace("client.example", "other.example"),
        path.replace("&nonce=client-nonce", ""),
        format!("{path}&state=second"),
        path.replace("response_type=code", "response_type=token"),
        lab.authorize(&client, "openid offline_access"),
        lab.authorize(&client, "email"),
    ] {
        let response = lab
            .api
            .clone()
            .oneshot(Request::get(invalid).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), 400);
        assert!(!response.headers().contains_key(header::LOCATION));
    }
    let (cookie, csrf) = lab.start(&client, "openid").await;
    assert_eq!(
        lab.decide("consent=other", &csrf, &lab.subject, "allow")
            .await
            .status(),
        400
    );
    let decline = lab.decide(&cookie, &csrf, &lab.subject, "deny").await;
    assert_eq!(decline.status(), 303);
    assert!(decline.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .contains("error=access_denied"));
    assert_eq!(
        lab.decide(&cookie, &csrf, &lab.subject, "allow")
            .await
            .status(),
        400
    );
    let (cookie, csrf) = lab.start(&client, "openid").await;
    assert_eq!(
        lab.decide(&cookie, &csrf, &lab.owner, "allow")
            .await
            .status(),
        403
    );
    let (cookie, csrf) = lab.start(&client, "payments:approve").await;
    assert_eq!(
        lab.decide(&cookie, &csrf, &lab.subject, "allow")
            .await
            .status(),
        403
    );
}

#[tokio::test]
async fn enforce_confidential_client_pkce_and_revoke_on_racing_replay() {
    let Some(lab) = Lab::new().await else { return };
    let (client, secret) = lab.register(true).await;
    let (other, _) = lab.register(false).await;
    let code = lab.code(&client, "openid").await;
    for creds in [None, Some("wrong")] {
        assert_eq!(
            lab.exchange(&client, &code, &lab.verifier, REDIRECT, creds)
                .await
                .1["error"],
            "invalid_client"
        );
    }
    assert_eq!(
        lab.exchange(&other, &code, &lab.verifier, REDIRECT, None)
            .await
            .1["error"],
        "invalid_grant"
    );
    let secret = secret.as_deref();
    assert_eq!(
        lab.exchange(&client, &code, &random_token(), REDIRECT, secret)
            .await
            .1["error"],
        "invalid_grant"
    );
    assert_eq!(
        lab.exchange(
            &client,
            &code,
            &lab.verifier,
            "https://client.example/wrong",
            secret
        )
        .await
        .1["error"],
        "invalid_grant"
    );
    let exchange = || lab.exchange(&client, &code, &lab.verifier, REDIRECT, secret);
    let (mut a, mut b) = tokio::join!(exchange(), exchange());
    if a.0 != 200 {
        std::mem::swap(&mut a, &mut b);
    }
    assert_eq!(a.0, 200);
    assert_eq!(b.1["error"], "invalid_grant");
    assert_eq!(lab.info(a.1["access_token"].as_str().unwrap()).await.0, 401);
}

#[tokio::test]
async fn intersect_payment_scopes_with_live_team_authority() {
    let Some(lab) = Lab::new().await else { return };
    let (client, _) = lab.register(false).await;
    let code = lab.code(&client, "payments:read").await;
    let tokens = lab
        .exchange(&client, &code, &lab.verifier, REDIRECT, None)
        .await
        .1;
    assert!(tokens.get("id_token").is_none());
    let access = tokens["access_token"].as_str().unwrap();
    assert_eq!(lab.info(access).await.0, 403);
    for (app, team, permission, status) in [
        (lab.app, lab.team, "payments:read", 204),
        (lab.app, lab.team, "payments:approve", 403),
        (Uuid::new_v4(), lab.team, "payments:read", 403),
        (lab.app, Uuid::new_v4(), "payments:read", 403),
    ] {
        let path = format!("/oauth/applications/{app}/teams/{team}/check");
        assert_eq!(
            request(
                &lab.replica,
                "POST",
                &path,
                Some(json!({"permission":permission})),
                Some(access)
            )
            .await
            .0,
            status
        );
    }
    let another = lab.code(&client, "payments:read").await;
    sqlx::query("DELETE FROM team_assignments WHERE team_id=$1")
        .bind(lab.team)
        .execute(&lab.pool)
        .await
        .unwrap();
    assert_eq!(
        lab.exchange(&client, &another, &lab.verifier, REDIRECT, None)
            .await
            .1["error"],
        "invalid_grant"
    );
    let path = format!("/oauth/applications/{}/teams/{}/check", lab.app, lab.team);
    assert_eq!(
        request(
            &lab.replica,
            "POST",
            &path,
            Some(json!({"permission":"payments:read"})),
            Some(access)
        )
        .await
        .0,
        401
    );
}

#[tokio::test]
async fn enforce_email_consent_and_durable_incident_revocation() {
    let Some(lab) = Lab::new().await else { return };
    let (client, _) = lab.register(false).await;
    let code = lab.code(&client, "openid").await;
    let tokens = lab
        .exchange(&client, &code, &lab.verifier, REDIRECT, None)
        .await
        .1;
    let token = tokens["access_token"].as_str().unwrap();
    assert_eq!(lab.info(token).await.1, json!({"sub":lab.subject.id}));
    let pending = lab.code(&client, "openid").await;
    sqlx::query("UPDATE users SET security_epoch=security_epoch+1 WHERE id=$1")
        .bind(lab.subject.id)
        .execute(&lab.pool)
        .await
        .unwrap();
    assert_eq!(lab.info(token).await.0, 401);
    assert_eq!(
        lab.exchange(&client, &pending, &lab.verifier, REDIRECT, None)
            .await
            .1["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn reject_expired_codes_redis_outages_and_global_logout() {
    let Some(lab) = Lab::new().await else { return };
    let (client, _) = lab.register(false).await;
    let code = lab.code(&client, "openid").await;
    let sid = digest(&format!("{client}:{code}:{}", digest(&lab.verifier)));
    let cache = infra::cache::connect(&std::env::var("TEST_REDIS_URL").unwrap()).unwrap();
    let mut conn = cache.get_multiplexed_async_connection().await.unwrap();
    let key = format!("oidc:code:{sid}");
    let seconds: i64 = redis::cmd("TTL")
        .arg(&key)
        .query_async(&mut conn)
        .await
        .unwrap();
    assert!((1..=60).contains(&seconds));
    redis::cmd("EXPIRE")
        .arg(key)
        .arg(0)
        .query_async::<()>(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        lab.exchange(&client, &code, &lab.verifier, REDIRECT, None)
            .await
            .1["error"],
        "invalid_grant"
    );

    let code = lab.code(&client, "openid").await;
    let tokens = lab
        .exchange(&client, &code, &lab.verifier, REDIRECT, None)
        .await
        .1;
    let token = tokens["access_token"].as_str().unwrap();
    assert_eq!(lab.info(token).await.0, 200);
    let offline = build_router(build_state(
        support::test_config(15),
        lab.pool.clone(),
        infra::cache::connect("redis://127.0.0.1:1").unwrap(),
    ));
    assert_eq!(
        request(&offline, "GET", USERINFO, None, Some(token))
            .await
            .0,
        503
    );
    let mut other = support::test_config(15);
    other.oidc_issuer = "https://other.example".into();
    let untrusted = build_router(build_state(other, lab.pool.clone(), cache));
    assert_eq!(
        request(&untrusted, "GET", USERINFO, None, Some(token))
            .await
            .0,
        401
    );
    assert_eq!(
        request(
            &lab.api,
            "POST",
            "/api/v1/auth/logout-all",
            None,
            Some(&lab.bearer)
        )
        .await
        .0,
        204
    );
    // Preserve the OAuth live marker but lose the account mirror.
    redis::cmd("DEL")
        .arg(format!("rev:user:{}", lab.subject.id))
        .query_async::<()>(&mut conn)
        .await
        .unwrap();
    assert_eq!(lab.info(token).await.0, 401);
}
