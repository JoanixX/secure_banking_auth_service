use super::*;

const ACCESS: &str = "reports:access";
const INCIDENTS: &str = "reports:incidents";
const BOTH: &str = "reports:access reports:incidents";

impl Lab {
    fn services(&self) -> String {
        format!("/api/v1/admin/applications/{}/service-clients", self.app)
    }

    async fn service(&self, name: &str, scopes: &[&str]) -> (String, String) {
        let response = self
            .api
            .clone()
            .oneshot(
                Request::post(self.services())
                    .header("authorization", format!("Bearer {}", self.admin))
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"name":name,"scopes":scopes}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 201);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body: Value = serde_json::from_str(&read(response).await).unwrap();
        assert_eq!(body["grant_types"], json!(["client_credentials"]));
        assert_eq!(body["credential_version"], 1);
        assert_eq!(body["audience"], format!("urn:bank:reports:{}", self.app));
        (
            body["client_id"].as_str().unwrap().into(),
            body["client_secret"].as_str().unwrap().into(),
        )
    }
}

async fn issue(api: &Router, id: &str, secret: &str, scope: &str) -> (StatusCode, Value) {
    submit(
        api,
        "/oauth/token",
        id,
        Some(secret),
        &[("grant_type", "client_credentials"), ("scope", scope)],
    )
    .await
}

async fn report(api: &Router, app: Uuid, kind: &str, raw: &str) -> (StatusCode, Value) {
    request(
        api,
        "GET",
        &format!("/oauth/applications/{app}/reports/{kind}"),
        None,
        Some(raw),
    )
    .await
}

fn token(body: &Value) -> &str {
    body["access_token"].as_str().unwrap()
}

#[tokio::test]
async fn machine_tokens_are_short_lived_and_isolated_from_user_flows() {
    let Some(lab) = Lab::new().await else { return };
    let (id, secret) = lab.service("ledger-reader", &[ACCESS, INCIDENTS]).await;
    let (status, body) = issue(&lab.api, &id, &secret, ACCESS).await;
    assert_eq!(status, 200);
    assert_eq!(body["expires_in"], 300);
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["scope"], ACCESS);
    assert!(body.get("id_token").is_none() && body.get("refresh_token").is_none());
    let raw = token(&body);
    let header = decode_header(raw).unwrap();
    assert_eq!(header.typ.as_deref(), Some("at+jwt"));
    let keys = request(&lab.replica, "GET", "/oauth/jwks", None, None)
        .await
        .1;
    let key = keys["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == header.kid.as_deref().unwrap())
        .unwrap();
    let decoder =
        DecodingKey::from_rsa_components(key["n"].as_str().unwrap(), key["e"].as_str().unwrap())
            .unwrap();
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[format!("urn:bank:reports:{}", lab.app)]);
    let claims = decode::<Value>(raw, &decoder, &validation).unwrap().claims;
    assert_eq!(claims["sub"], format!("service:{id}"));
    assert_eq!(claims["client_id"], id);
    assert_eq!(claims["grant_type"], "client_credentials");
    for field in ["role", "email", "sid", "auth_time", "nonce", "team_id"] {
        assert!(claims.get(field).is_none());
    }
    assert_eq!(
        report(&lab.replica, lab.app, "access", raw).await.1,
        json!({"application_id":lab.app,"teams":1,"viewer_grants":1,"approver_grants":0})
    );
    assert_eq!(report(&lab.api, lab.app, "incidents", raw).await.0, 403);
    assert_eq!(report(&lab.api, Uuid::new_v4(), "access", raw).await.0, 401);
    assert_eq!(lab.info(raw).await.0, 401);
    assert_eq!(
        request(&lab.api, "GET", "/api/v1/me", None, Some(raw))
            .await
            .0,
        401
    );
    let check = format!("/oauth/applications/{}/teams/{}/check", lab.app, lab.team);
    assert_eq!(
        request(
            &lab.api,
            "POST",
            &check,
            Some(json!({"permission":"payments:read"})),
            Some(raw)
        )
        .await
        .0,
        401
    );
    sqlx::query(
        "INSERT INTO incidents(id,team_id,subject_id,manager_id,evidence_id)
                 SELECT gen_random_uuid(),team_id,subject_id,manager_id,gen_random_uuid()
                 FROM team_assignments WHERE team_id=$1",
    )
    .bind(lab.team)
    .execute(&lab.pool)
    .await
    .unwrap();
    let both = issue(&lab.replica, &id, &secret, BOTH).await.1;
    assert_eq!(
        report(&lab.api, lab.app, "incidents", token(&both)).await.1,
        json!({"application_id":lab.app,"pending":1,"voting":0,"suspended":0})
    );
    let discovery = request(
        &lab.api,
        "GET",
        "/.well-known/openid-configuration",
        None,
        None,
    )
    .await
    .1;
    assert!(discovery["grant_types_supported"]
        .as_array()
        .unwrap()
        .contains(&json!("client_credentials")));
    assert!(discovery["scopes_supported"]
        .as_array()
        .unwrap()
        .contains(&json!(INCIDENTS)));
}

#[tokio::test]
async fn only_confidential_service_registrations_can_request_report_scopes() {
    let Some(lab) = Lab::new().await else { return };
    let (id, secret) = lab.service("metrics", &[ACCESS]).await;
    let (human, human_secret) = lab.register(true).await;
    let fields = [("grant_type", "client_credentials"), ("scope", ACCESS)];
    assert_eq!(
        submit(&lab.api, "/oauth/token", &id, None, &fields).await.0,
        401
    );
    assert_eq!(issue(&lab.api, &id, "wrong", ACCESS).await.0, 401);
    assert_eq!(
        issue(&lab.api, &human, &human_secret.unwrap(), ACCESS)
            .await
            .0,
        401
    );
    for scope in [
        "",
        INCIDENTS,
        BOTH,
        "openid",
        "offline_access",
        "payments:approve",
        "reports:access reports:access",
    ] {
        assert_eq!(
            issue(&lab.api, &id, &secret, scope).await.1["error"],
            "invalid_scope"
        );
    }
    for extra in [
        ("code", "other"),
        ("redirect_uri", REDIRECT),
        ("refresh_token", "mixed"),
        ("client_secret", "forbidden"),
    ] {
        assert_eq!(
            submit(
                &lab.api,
                "/oauth/token",
                &id,
                Some(&secret),
                &[fields[0], fields[1], extra]
            )
            .await
            .1["error"],
            "invalid_request"
        );
    }
    assert_eq!(
        submit(
            &lab.api,
            "/oauth/token",
            &id,
            Some(&secret),
            &[fields[0], fields[1], ("client_id", &human)]
        )
        .await
        .0,
        401
    );
    assert_eq!(
        request(&lab.api, "GET", &lab.authorize(&id, "openid"), None, None)
            .await
            .0,
        400
    );
    assert_eq!(
        submit(
            &lab.api,
            "/oauth/token",
            &id,
            Some(&secret),
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", "foreign")
            ]
        )
        .await
        .0,
        401
    );
    let code = lab.code(&human, "openid").await;
    // A confidential browser client also has a Basic credential.
    assert_eq!(
        lab.exchange(&id, &code, &lab.verifier, REDIRECT, Some(&secret))
            .await
            .0,
        401
    );
    let (public, _) = lab.register(false).await;
    let code = lab.code(&public, "openid").await;
    let delegated = lab
        .exchange(&public, &code, &lab.verifier, REDIRECT, None)
        .await
        .1;
    for raw in [
        &lab.admin[..],
        token(&delegated),
        delegated["id_token"].as_str().unwrap(),
    ] {
        assert_eq!(report(&lab.api, lab.app, "access", raw).await.0, 401);
    }
}

#[tokio::test]
async fn only_owners_can_manage_app_scoped_service_credentials() {
    let Some(lab) = Lab::new().await else { return };
    let path = lab.services();
    let registration = json!({"name":"reader","scopes":[ACCESS]});
    for (method, body) in [("GET", None), ("POST", Some(registration.clone()))] {
        assert_eq!(
            request(&lab.replica, method, &path, body, Some(&lab.bearer))
                .await
                .0,
            403
        );
    }
    for invalid in [
        json!({"name":" ","scopes":[ACCESS]}),
        json!({"name":"reader","scopes":[]}),
        json!({"name":"reader","scopes":[ACCESS,ACCESS]}),
        json!({"name":"reader","scopes":["openid"]}),
        json!({"name":"reader","scopes":["payments:read"]}),
    ] {
        assert_eq!(
            request(&lab.api, "POST", &path, Some(invalid), Some(&lab.admin))
                .await
                .0,
            422
        );
    }
    let (id, secret) = lab.service("reader", &[ACCESS]).await;
    let stored: Vec<u8> = sqlx::query_scalar("SELECT secret_hash FROM service_clients WHERE id=$1")
        .bind(Uuid::parse_str(&id).unwrap())
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!(stored, Sha256::digest(&secret).to_vec());
    assert_eq!(
        request(
            &lab.api,
            "POST",
            &path,
            Some(registration),
            Some(&lab.admin)
        )
        .await
        .0,
        422
    );
    let list = request(&lab.replica, "GET", &path, None, Some(&lab.admin))
        .await
        .1;
    assert_eq!(
        list,
        json!([{"name":"reader","client_id":id,"scopes":[ACCESS],"credential_version":1,"disabled":false}])
    );
    for (action, body) in [
        ("rotate", Some(json!({"credential_version":1}))),
        ("disable", None),
    ] {
        let url = format!("{path}/{id}/{action}");
        assert_eq!(
            request(&lab.api, "POST", &url, body.clone(), Some(&lab.bearer))
                .await
                .0,
            403
        );
        let foreign = url.replace(&lab.app.to_string(), &Uuid::new_v4().to_string());
        assert_eq!(
            request(&lab.api, "POST", &foreign, body, Some(&lab.admin))
                .await
                .0,
            422
        );
    }
    assert_eq!(issue(&lab.api, &id, &secret, ACCESS).await.0, 200);
}

#[tokio::test]
async fn competing_rotations_replace_one_secret_and_retire_old_bearers() {
    let Some(lab) = Lab::new().await else { return };
    let (id, old) = lab.service("exporter", &[ACCESS]).await;
    let first = issue(&lab.api, &id, &old, ACCESS).await.1;
    let base = format!("{}/{id}", lab.services());
    let url = format!("{base}/rotate");
    let body = json!({"credential_version":1});
    let (mut a, mut b) = tokio::join!(
        request(&lab.api, "POST", &url, Some(body.clone()), Some(&lab.admin)),
        request(
            &lab.replica,
            "POST",
            &url,
            Some(body.clone()),
            Some(&lab.admin)
        )
    );
    if a.0 != 200 {
        std::mem::swap(&mut a, &mut b);
    }
    assert_eq!(a.0, 200);
    assert_eq!(a.1["credential_version"], 2);
    assert_eq!(b.0, 422);
    let new = a.1["client_secret"].as_str().unwrap();
    assert_ne!(old, new);
    assert_eq!(issue(&lab.replica, &id, &old, ACCESS).await.0, 401);
    assert_eq!(
        report(&lab.replica, lab.app, "access", token(&first))
            .await
            .0,
        401
    );
    let second = issue(&lab.api, &id, new, ACCESS).await.1;
    assert_eq!(
        report(&lab.replica, lab.app, "access", token(&second))
            .await
            .0,
        200
    );
    assert_eq!(
        request(
            &lab.api,
            "POST",
            &format!("{base}/disable"),
            None,
            Some(&lab.admin)
        )
        .await
        .0,
        204
    );
    assert_eq!(
        report(&lab.replica, lab.app, "access", token(&second))
            .await
            .0,
        401
    );
    assert_eq!(issue(&lab.api, &id, new, ACCESS).await.0, 401);
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM service_client_audit WHERE client_id=$1 ORDER BY sequence",
    )
    .bind(Uuid::parse_str(&id).unwrap())
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert_eq!(
        actions,
        ["registered", "issued", "rotated", "issued", "disabled"]
    );
}

#[tokio::test]
async fn revocation_only_affects_the_authenticating_services_own_token() {
    let Some(lab) = Lab::new().await else { return };
    let (id, secret) = lab.service("reporter", &[ACCESS]).await;
    let (other, other_secret) = lab.service("scheduler", &[ACCESS]).await;
    let first = issue(&lab.api, &id, &secret, ACCESS).await.1;
    let second = issue(&lab.api, &id, &secret, ACCESS).await.1;
    let fields = [
        ("token", token(&first)),
        ("token_type_hint", "access_token"),
    ];
    assert_eq!(
        submit(
            &lab.replica,
            "/oauth/revoke",
            &other,
            Some(&other_secret),
            &fields
        )
        .await
        .0,
        200
    );
    assert_eq!(
        submit(
            &lab.replica,
            "/oauth/revoke",
            &id,
            Some("incorrect"),
            &fields
        )
        .await
        .0,
        401
    );
    assert_eq!(
        report(&lab.api, lab.app, "access", token(&first)).await.0,
        200
    );
    for _ in 0..2 {
        assert_eq!(
            submit(&lab.api, "/oauth/revoke", &id, Some(&secret), &fields).await,
            (StatusCode::OK, Value::Null)
        );
    }
    assert_eq!(
        report(&lab.replica, lab.app, "access", token(&first))
            .await
            .0,
        401
    );
    assert_eq!(
        report(&lab.replica, lab.app, "access", token(&second))
            .await
            .0,
        200
    );
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM service_client_audit WHERE client_id=$1 AND action='revoked'",
    )
    .bind(Uuid::parse_str(&id).unwrap())
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(events, 1);
}

#[tokio::test]
async fn redis_outages_block_issuance_and_reports_and_budgets_span_replicas() {
    let Some(lab) = Lab::new().await else { return };
    let (id, secret) = lab.service("observer", &[INCIDENTS]).await;
    let first = issue(&lab.replica, &id, &secret, INCIDENTS).await.1;
    let offline = build_router(build_state(
        support::test_config(15),
        lab.pool.clone(),
        infra::cache::connect("redis://127.0.0.1:1").unwrap(),
    ));
    assert_eq!(issue(&offline, &id, &secret, INCIDENTS).await.0, 503);
    assert_eq!(
        report(&offline, lab.app, "incidents", token(&first))
            .await
            .0,
        503
    );
    for _ in 1..30 {
        assert_eq!(issue(&lab.api, &id, "incorrect", INCIDENTS).await.0, 401);
    }
    assert_eq!(issue(&lab.replica, &id, &secret, INCIDENTS).await.0, 429);
    // The issuance limit must not prevent an emergency token withdrawal.
    assert_eq!(
        submit(
            &lab.replica,
            "/oauth/revoke",
            &id,
            Some(&secret),
            &[("token", token(&first))]
        )
        .await
        .0,
        200
    );
    assert_eq!(
        report(&lab.api, lab.app, "incidents", token(&first))
            .await
            .0,
        401
    );
}

#[tokio::test]
async fn reject_untrusted_issuers_missing_liveness_and_exhausted_peers() {
    let Some(lab) = Lab::new().await else { return };
    let (id, secret) = lab.service("auditor", &[ACCESS]).await;
    let first = issue(&lab.api, &id, &secret, ACCESS).await.1;
    let cache = infra::cache::connect(&std::env::var("TEST_REDIS_URL").unwrap()).unwrap();
    let mut config = support::test_config(15);
    config.oidc_issuer = "https://other.example".into();
    let untrusted = build_router(build_state(config, lab.pool.clone(), cache.clone()));
    assert_eq!(
        report(&untrusted, lab.app, "access", token(&first)).await.0,
        401
    );
    let client = Uuid::parse_str(&id).unwrap();
    let jti: Uuid = sqlx::query_scalar(
        "SELECT jti FROM service_client_audit WHERE client_id=$1 AND action='issued'",
    )
    .bind(client)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    let mut conn = cache.get_multiplexed_async_connection().await.unwrap();
    redis::cmd("EXPIRE")
        .arg(format!("oidc:service:live:{jti}"))
        .arg(0)
        .query_async::<()>(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        report(&lab.replica, lab.app, "access", token(&first))
            .await
            .0,
        401
    );
    let peer = std::net::Ipv6Addr::from(*client.as_bytes());
    redis::cmd("SETEX")
        .arg(format!(
            "oidc:service:budget:peer:{}",
            digest(&peer.to_string())
        ))
        .arg(60)
        .arg(120)
        .query_async::<()>(&mut conn)
        .await
        .unwrap();
    assert_eq!(issue(&lab.replica, &id, &secret, ACCESS).await.0, 429);
}
