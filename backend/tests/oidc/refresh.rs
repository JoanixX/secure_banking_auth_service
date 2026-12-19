use super::*;

const OFFLINE: &str = "openid offline_access";

impl Lab {
    async fn offline(&self, client: &str, secret: Option<&str>, scope: &str) -> Value {
        let code = self.code(client, scope).await;
        let (status, tokens) = self
            .exchange(client, &code, &self.verifier, REDIRECT, secret)
            .await;
        assert_eq!(status, 200);
        assert!(tokens["refresh_token"].is_string());
        tokens
    }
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

async fn renew(
    router: &Router,
    client: &str,
    secret: Option<&str>,
    raw: &str,
) -> (StatusCode, Value) {
    submit(
        router,
        "/oauth/token",
        client,
        secret,
        &[("grant_type", "refresh_token"), ("refresh_token", raw)],
    )
    .await
}

fn refresh(tokens: &Value) -> &str {
    tokens["refresh_token"].as_str().unwrap()
}
fn access(tokens: &Value) -> &str {
    tokens["access_token"].as_str().unwrap()
}

#[tokio::test]
async fn offline_consent_binds_rotation_to_one_confidential_client() {
    let Some(lab) = Lab::new().await else { return };
    let (client, secret) = lab.registration(true, true).await;
    let (other, _) = lab.registration(false, true).await;
    let secret = secret.as_deref();
    let without_prompt = lab
        .authorize(&client, OFFLINE)
        .replace("&prompt=consent", "");
    assert_eq!(
        request(&lab.api, "GET", &without_prompt, None, None)
            .await
            .0,
        400
    );
    let code = lab.code(&client, "openid").await;
    let plain = lab
        .exchange(&client, &code, &lab.verifier, REDIRECT, secret)
        .await
        .1;
    assert!(plain.get("refresh_token").is_none());
    let original = lab.offline(&client, secret, OFFLINE).await;
    let raw = refresh(&original);
    assert_eq!(renew(&lab.api, &client, None, raw).await.0, 401);
    assert_eq!(renew(&lab.api, &client, Some("wrong"), raw).await.0, 401);
    assert_eq!(
        renew(&lab.api, &other, None, raw).await.1["error"],
        "invalid_grant"
    );
    let escalation = submit(
        &lab.api,
        "/oauth/token",
        &client,
        secret,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", raw),
            ("scope", "openid offline_access email"),
        ],
    )
    .await;
    assert_eq!(escalation.1["error"], "invalid_scope");
    assert_eq!(
        request(
            &lab.api,
            "POST",
            "/api/v1/auth/refresh",
            Some(json!({"refresh_token":raw})),
            None
        )
        .await
        .0,
        401
    );
    let (status, rotated) = renew(&lab.replica, &client, secret, raw).await;
    assert_eq!(status, 200);
    assert_ne!(refresh(&rotated), raw);
    assert_ne!(access(&rotated), access(&original));
    assert_eq!(rotated["scope"], OFFLINE);
    assert!(rotated.get("id_token").is_none());
    assert_eq!(
        lab.info(access(&rotated)).await.1,
        json!({"sub":lab.subject.id})
    );
    let hashes:Vec<String>=sqlx::query_scalar("SELECT token_hash FROM oauth_refresh_tokens r JOIN oauth_sessions s ON s.id=r.session_id WHERE s.user_id=$1")
        .bind(lab.subject.id).fetch_all(&lab.pool).await.unwrap();
    assert_eq!(hashes.len(), 2);
    assert!(hashes.contains(&digest(raw)) && hashes.contains(&digest(refresh(&rotated))));
}

#[tokio::test]
async fn concurrent_rotation_burns_only_one_family_and_requests_review_once() {
    let Some(lab) = Lab::new().await else { return };
    let (client, _) = lab.registration(false, true).await;
    let tokens = lab.offline(&client, None, OFFLINE).await;
    let separate = lab.offline(&client, None, OFFLINE).await;
    let raw = refresh(&tokens);
    let (mut a, mut b) = tokio::join!(
        renew(&lab.api, &client, None, raw),
        renew(&lab.replica, &client, None, raw)
    );
    if a.0 != 200 {
        std::mem::swap(&mut a, &mut b);
    }
    assert_eq!(a.0, 200);
    assert_eq!(b.1["error"], "invalid_grant");
    for token in [access(&tokens), access(&a.1)] {
        assert_eq!(lab.info(token).await.0, 401);
    }
    for token in [raw, refresh(&a.1)] {
        assert_eq!(
            renew(&lab.api, &client, None, token).await.1["error"],
            "invalid_grant"
        );
    }
    assert_eq!(lab.info(access(&separate)).await.0, 200);
    assert_eq!(
        renew(&lab.replica, &client, None, refresh(&separate))
            .await
            .0,
        200
    );
    let notices:i64=sqlx::query_scalar("SELECT count(*) FROM incidents i JOIN incident_outbox o ON i.id=o.incident_id
        JOIN security_audit a ON a.evidence_id=i.evidence_id
        WHERE i.team_id=$1 AND i.subject_id=$2 AND i.status='pending' AND a.action='oauth.revoked.reuse_detected'
        AND o.kind='manager_review' AND o.recipient=i.manager_id::text")
        .bind(lab.team).bind(lab.subject.id).fetch_one(&lab.pool).await.unwrap();
    assert_eq!(notices, 1);
}

#[tokio::test]
async fn revoke_is_idempotent_and_confined_to_the_authenticated_client() {
    let Some(lab) = Lab::new().await else { return };
    let (client, secret) = lab.registration(true, true).await;
    let (other, _) = lab.registration(false, true).await;
    let secret = secret.as_deref();
    let tokens = lab.offline(&client, secret, OFFLINE).await;
    let fields = [
        ("token", refresh(&tokens)),
        ("token_type_hint", "refresh_token"),
    ];
    assert_eq!(
        submit(&lab.api, "/oauth/revoke", &client, None, &fields)
            .await
            .0,
        401
    );
    assert_eq!(
        submit(&lab.api, "/oauth/revoke", &other, None, &fields)
            .await
            .0,
        200
    );
    assert_eq!(lab.info(access(&tokens)).await.0, 200);
    let rotated = renew(&lab.replica, &client, secret, refresh(&tokens))
        .await
        .1;
    for _ in 0..2 {
        assert_eq!(
            submit(&lab.api, "/oauth/revoke", &client, secret, &fields).await,
            (StatusCode::OK, Value::Null)
        );
    }
    assert_eq!(lab.info(access(&rotated)).await.0, 401);
    assert_eq!(
        renew(&lab.api, &client, secret, refresh(&rotated)).await.1["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn respect_both_expiry_limits_and_bound_the_last_access_token() {
    let Some(lab) = Lab::new().await else { return };
    let (client, _) = lab.registration(false, true).await;
    let idle = lab.offline(&client, None, OFFLINE).await;
    sqlx::query("UPDATE oauth_sessions SET idle_until=now()-interval '1 second' WHERE user_id=$1")
        .bind(lab.subject.id)
        .execute(&lab.pool)
        .await
        .unwrap();
    assert_eq!(
        renew(&lab.api, &client, None, refresh(&idle)).await.1["error"],
        "invalid_grant"
    );
    assert_eq!(lab.info(access(&idle)).await.0, 401);
    let expiring = lab.offline(&client, None, OFFLINE).await;
    sqlx::query("UPDATE oauth_sessions SET idle_until=now()+interval '15 seconds',expires_at=now()+interval '45 seconds'
        WHERE user_id=$1 AND idle_until>now()")
        .bind(lab.subject.id).execute(&lab.pool).await.unwrap();
    let rotated = renew(&lab.api, &client, None, refresh(&expiring)).await.1;
    assert!((1..=45).contains(&rotated["expires_in"].as_i64().unwrap()));
    let bounded: bool = sqlx::query_scalar(
        "SELECT idle_until=expires_at FROM oauth_sessions WHERE user_id=$1 AND idle_until>now()",
    )
    .bind(lab.subject.id)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert!(bounded);
    sqlx::query("UPDATE oauth_sessions SET idle_until=now(),expires_at=now() WHERE user_id=$1")
        .bind(lab.subject.id)
        .execute(&lab.pool)
        .await
        .unwrap();
    assert_eq!(
        renew(&lab.api, &client, None, refresh(&rotated)).await.1["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn regrant_cannot_restore_a_withdrawn_payment_session() {
    let Some(lab) = Lab::new().await else { return };
    let (client, _) = lab.registration(false, true).await;
    let tokens = lab
        .offline(&client, None, "payments:read offline_access")
        .await;
    let identity = lab.offline(&client, None, OFFLINE).await;
    for role in ["none", "viewer"] {
        sqlx::query(
            "UPDATE team_assignments SET access_role=$1 WHERE team_id=$2 AND subject_id=$3",
        )
        .bind(role)
        .bind(lab.team)
        .bind(lab.subject.id)
        .execute(&lab.pool)
        .await
        .unwrap();
    }
    assert_eq!(
        renew(&lab.api, &client, None, refresh(&tokens)).await.1["error"],
        "invalid_grant"
    );
    assert_eq!(
        renew(&lab.api, &client, None, refresh(&identity)).await.0,
        200
    );
}

#[tokio::test]
async fn code_replay_global_logout_and_client_disablement_close_renewal() {
    let Some(lab) = Lab::new().await else { return };
    let (client, _) = lab.registration(false, true).await;
    let code = lab.code(&client, OFFLINE).await;
    let exchange = || lab.exchange(&client, &code, &lab.verifier, REDIRECT, None);
    let first = exchange().await.1;
    assert_eq!(exchange().await.1["error"], "invalid_grant");
    assert_eq!(
        renew(&lab.api, &client, None, refresh(&first)).await.1["error"],
        "invalid_grant"
    );
    let next = lab.offline(&client, None, OFFLINE).await;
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
    assert_eq!(
        renew(&lab.replica, &client, None, refresh(&next)).await.1["error"],
        "invalid_grant"
    );
    let last = lab.offline(&client, None, OFFLINE).await;
    let path = format!("{}/{client}/disable", lab.clients());
    assert_eq!(
        request(&lab.api, "POST", &path, None, Some(&lab.admin))
            .await
            .0,
        204
    );
    assert_eq!(
        renew(&lab.api, &client, None, refresh(&last)).await.1["error"],
        "invalid_client"
    );
    let reasons: Vec<String> = sqlx::query_scalar(
        "SELECT revoked_reason FROM oauth_sessions WHERE user_id=$1 ORDER BY revoked_reason",
    )
    .bind(lab.subject.id)
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert_eq!(reasons, ["client_disabled", "code_replay", "logout_all"]);
}

#[tokio::test]
async fn cache_failure_prevents_rotation_without_spending_the_token() {
    let Some(lab) = Lab::new().await else { return };
    let (client, _) = lab.registration(false, true).await;
    let tokens = lab.offline(&client, None, OFFLINE).await;
    let offline = build_router(build_state(
        support::test_config(15),
        lab.pool.clone(),
        infra::cache::connect("redis://127.0.0.1:1").unwrap(),
    ));
    assert_eq!(
        renew(&offline, &client, None, refresh(&tokens)).await.0,
        503
    );
    let rotated = renew(&lab.api, &client, None, refresh(&tokens)).await.1;
    sqlx::query("UPDATE users SET security_epoch=security_epoch+1 WHERE id=$1")
        .bind(lab.subject.id)
        .execute(&lab.pool)
        .await
        .unwrap();
    assert_eq!(
        renew(&lab.replica, &client, None, refresh(&rotated))
            .await
            .1["error"],
        "invalid_grant"
    );
    assert_eq!(lab.info(access(&rotated)).await.0, 401);
}
