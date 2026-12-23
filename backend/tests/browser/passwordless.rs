//! Unauthenticated sign-in requests must remain opaque and bound to the
//! initiating browser, even when a different replica handles the response.
use super::*;
use redis::AsyncCommands;

const START: &str = "/bff/passkeys/login/start";
const FINISH: &str = "/bff/passkeys/login/finish";

async fn begin(api: &Router) -> (String, Value) {
    let response = send(api, post(START), "", 200).await;
    let cookie = response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(cookie.starts_with("__Host-bank-passkey="));
    assert!(cookie.ends_with("; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=120"));
    (
        cookie.split(';').next().unwrap().to_owned(),
        json_body(response).await,
    )
}

fn finish(cookie: &str) -> Builder {
    post(FINISH)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/json")
}

fn state_key(binding: &str, start: &Value) -> String {
    format!(
        "passkey:login:v1:{}:{}:{}",
        digest(ORIGIN),
        digest(binding.split_once('=').unwrap().1),
        start["transaction"].as_str().unwrap()
    )
}

#[tokio::test]
async fn bind_anonymous_challenges_and_consume_once_across_replicas() {
    let Some(lab) = Lab::new().await else { return };
    let mut cache = infra::cache::connect(&std::env::var("TEST_REDIS_URL").unwrap())
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let (first, a) = begin(&lab.api).await;
    let (second, b) = begin(&lab.replica).await;
    assert_ne!(first, second);
    assert_eq!(a.as_object().unwrap().len(), 2);
    let options = &a["publicKey"];
    assert_eq!(options["rpId"], "localhost");
    assert_eq!(options["userVerification"], "required");
    assert_eq!(options["timeout"], 120000);
    assert_ne!(options["challenge"], b["publicKey"]["challenge"]);
    assert!(options
        .get("allowCredentials")
        .is_none_or(|ids| ids == &json!([])));
    assert!(options.get("user").is_none());
    let key = state_key(&first, &a);
    let ttl: i64 = cache.ttl(&key).await.unwrap();
    assert!((1..=120).contains(&ttl));
    let invalid = json!({"transaction":a["transaction"],"credential":{}}).to_string();
    for cookie in ["", &second, &format!("{first}; {first}")] {
        let response = send(&lab.replica, finish(cookie), invalid.clone(), 401).await;
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        assert_eq!(json_body(response).await["error"], "invalid_credentials");
    }
    send(&lab.offline, finish(&first), invalid.clone(), 503).await;
    assert!(cache.exists::<_, bool>(&key).await.unwrap());
    send(&lab.replica, finish(&first), invalid.clone(), 401).await;
    assert!(!cache.exists::<_, bool>(&key).await.unwrap());
    send(&lab.api, finish(&first), invalid, 401).await;
    assert!(cache
        .expire::<_, bool>(state_key(&second, &b), 0)
        .await
        .unwrap());
    let expired = json!({"transaction":b["transaction"],"credential":{}}).to_string();
    send(&lab.api, finish(&second), expired, 401).await;
}

#[tokio::test]
async fn guard_passkey_starts_by_origin_and_distributed_peer_budget() {
    let Some(lab) = Lab::new().await else { return };
    for path in [START, FINISH] {
        send(&lab.api, Request::post(path).header("x-bff", "1"), "", 403).await;
        send(
            &lab.api,
            Request::post(path).header("origin", ORIGIN),
            "",
            403,
        )
        .await;
        send(
            &lab.api,
            post(path).header("authorization", "Bearer mixed"),
            "",
            403,
        )
        .await;
    }
    send(&lab.offline, post(START), "", 503).await;
    for _ in 0..30 {
        send(&lab.api, post(START), "", 200).await;
    }
    let limited = send(
        &lab.replica,
        post(START).header("x-forwarded-for", "192.0.2.4"),
        "",
        429,
    )
    .await;
    assert!(limited.headers().contains_key(header::RETRY_AFTER));
    assert!(!limited.headers().contains_key(header::SET_COOKIE));
}
