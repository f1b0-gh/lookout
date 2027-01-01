//! Network OIDC fixture: scripted accounts with real signed tokens and PKCE.
//! This verifies our browser binding, not a deployed identity provider.
use lookout_auth::{BrowserAuth, Error};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
mod support;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
fn fail(message: &str) -> Box<dyn std::error::Error + Send + Sync> {
    message.into()
}
fn require(condition: bool, message: &str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(fail(message))
    }
}

fn request(method: &str, uri: &str, cookie: &str) -> http::request::Builder {
    http::Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "client.example")
        .header("cookie", cookie)
}
fn cookie(response: &http::Response<Vec<u8>>, name: &str) -> Result<String> {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(name))
        .and_then(|v| v.split(';').next())
        .map(str::to_owned)
        .ok_or_else(|| fail("missing cookie"))
}
#[tokio::test]
async fn handoff_accounts_have_independent_signed_oidc_sessions() -> Result<()> {
    let issuer = support::Issuer::start().await?;
    let auth = BrowserAuth::new(
        support::provider(&issuer.origin).await?,
        Arc::new(|| Ok(1000)),
        8,
    )?;
    let mut sessions = Vec::new();
    for subject in ["bob", "charlie"] {
        let start = auth.begin()?;
        let callback = support::authorize(&start.authorization_url, subject, 1000, 100).await?;
        let session = auth.finish(start.browser.expose(), &callback).await?;
        assert_eq!(session.identity().principal().subject, subject);
        assert_eq!(session.identity().principal().issuer, issuer.origin);
        assert!(auth.authenticate(session.token().expose(), None).is_ok());
        sessions.push(session);
    }
    assert!(sessions[0].token().expose() != sessions[1].token().expose());
    Ok(())
}

#[tokio::test]
async fn http_login_sets_protected_cookies_and_logout_requires_origin_and_csrf() -> Result<()> {
    let issuer = support::Issuer::start().await?;
    let auth = BrowserAuth::new(
        support::provider(&issuer.origin).await?,
        Arc::new(|| Ok(1000)),
        8,
    )?;
    let login =
        lookout_auth::http::handle(&auth, request("GET", "/auth/login", "").body(vec![])?).await;
    assert_eq!(login.status(), 302);
    assert_eq!(login.headers()["cache-control"], "no-store");
    let login_cookie = cookie(&login, "__Host-lookout_login=")?;
    let set = login.headers()["set-cookie"].to_str()?;
    assert!(
        set.contains("HttpOnly")
            && set.contains("SameSite=Lax")
            && set.contains("Secure")
            && set.contains("Path=/")
    );
    let callback =
        support::authorize(login.headers()["location"].to_str()?, "alice", 1000, 100).await?;
    let path = format!("/auth/callback?{callback}");
    let reply =
        lookout_auth::http::handle(&auth, request("GET", &path, &login_cookie).body(vec![])?).await;
    assert_eq!(reply.status(), 303);
    assert_eq!(reply.headers()["location"], "/");
    let session_cookie = cookie(&reply, "__Host-lookout_session=")?;
    let session = lookout_auth::http::handle(
        &auth,
        request("GET", "/auth/session", &session_cookie).body(vec![])?,
    )
    .await;
    assert_eq!(session.status(), 200);
    let value: serde_json::Value = serde_json::from_slice(session.body())?;
    assert_eq!(value["subject"], "alice");
    let csrf = value["csrf"].as_str().ok_or_else(|| fail("missing csrf"))?;
    let incoming = request("GET", "/api/alerts", &session_cookie).body(vec![])?;
    let owner = lookout_auth::http::authenticate_request(&auth, &incoming)?;
    assert_eq!(owner.identity().principal().subject, "alice");
    let incoming = request("POST", "/api/cases", &session_cookie)
        .header("origin", "https://client.example")
        .header("x-csrf-token", csrf)
        .body(b"{}".to_vec())?;
    lookout_auth::http::authenticate_request(&auth, &incoming)?;
    for (origin, token) in [
        ("https://evil.example", csrf),
        ("https://client.example", "wrong"),
    ] {
        let incoming = request("POST", "/api/cases", &session_cookie)
            .header("origin", origin)
            .header("x-csrf-token", token)
            .body(b"{}".to_vec())?;
        assert!(matches!(
            lookout_auth::http::authenticate_request(&auth, &incoming),
            Err(Error::Csrf)
        ));
    }
    let incoming = request("POST", "/api/cases", &session_cookie).body(b"{}".to_vec())?;
    assert!(matches!(
        lookout_auth::http::authenticate_request(&auth, &incoming),
        Err(Error::Csrf)
    ));
    let incoming = request(
        "GET",
        "/api/alerts",
        &format!("{session_cookie}; {session_cookie}"),
    )
    .body(vec![])?;
    assert!(matches!(
        lookout_auth::http::authenticate_request(&auth, &incoming),
        Err(Error::Session)
    ));
    let incoming =
        request("GET", "https://client.example/api/alerts", &session_cookie).body(vec![])?;
    assert!(lookout_auth::http::authenticate_request(&auth, &incoming).is_err());
    let callback = "/_gnap/finish?hash=h&interact_ref=r";
    let incoming = request("GET", callback, &session_cookie).body(vec![])?;
    assert_eq!(
        lookout_auth::http::authenticate_request(&auth, &incoming)?
            .identity()
            .principal()
            .subject,
        "alice"
    );
    for (method, path) in [
        ("POST", callback),
        ("GET", "/_gnap/finish/?hash=h&interact_ref=r"),
        ("GET", "/another/_gnap/finish?hash=h&interact_ref=r"),
        ("GET", "/api/site-grant/finish?hash=h&interact_ref=r"),
    ] {
        let incoming = request(method, path, &session_cookie).body(vec![])?;
        assert!(lookout_auth::http::authenticate_request(&auth, &incoming).is_err());
    }
    let incoming = request("GET", "/api/alerts?actor=bob", &session_cookie).body(vec![])?;
    assert!(lookout_auth::http::authenticate_request(&auth, &incoming).is_err());
    assert!(
        !String::from_utf8_lossy(session.body()).contains(
            session_cookie
                .split_once('=')
                .ok_or_else(|| fail("cookie"))?
                .1
        )
    );
    let denied = lookout_auth::http::handle(
        &auth,
        request("POST", "/auth/logout", &session_cookie)
            .header("origin", "https://evil.example")
            .header("x-csrf-token", csrf)
            .body(vec![])?,
    )
    .await;
    assert_eq!(denied.status(), 403);
    assert!(!denied.headers().contains_key("set-cookie"));
    let duplicate = format!("{session_cookie}; {session_cookie}");
    let denied = lookout_auth::http::handle(
        &auth,
        request("GET", "/auth/session", &duplicate).body(vec![])?,
    )
    .await;
    assert_eq!(denied.status(), 401);
    let logout = lookout_auth::http::handle(
        &auth,
        request("POST", "/auth/logout", &session_cookie)
            .header("origin", "https://client.example")
            .header("x-csrf-token", csrf)
            .body(vec![])?,
    )
    .await;
    assert_eq!(logout.status(), 204);
    assert!(
        logout.headers()["set-cookie"]
            .to_str()?
            .contains("Max-Age=0")
    );
    let expired = lookout_auth::http::handle(
        &auth,
        request("GET", "/auth/session", &session_cookie).body(vec![])?,
    )
    .await;
    assert_eq!(expired.status(), 401);
    Ok(())
}

#[tokio::test]
async fn oidc_session_is_browser_bound_single_use_and_expires() -> Result<()> {
    let issuer = support::Issuer::start().await?;
    let clock = Arc::new(AtomicU64::new(1000));
    let sampled = clock.clone();
    let auth = BrowserAuth::new(
        support::provider(&issuer.origin).await?,
        Arc::new(move || Ok(sampled.load(Ordering::SeqCst))),
        8,
    )?;
    let start = auth.begin()?;
    let callback = support::authorize(&start.authorization_url, "alice", 1000, 100).await?;
    assert!(matches!(
        auth.finish("wrong-browser", &callback).await,
        Err(Error::Callback)
    ));
    let session = auth.finish(start.browser.expose(), &callback).await?;
    assert_eq!(session.identity().principal().subject, "alice");
    assert_ne!(session.token().expose(), start.browser.expose());
    assert!(matches!(
        auth.finish(start.browser.expose(), &callback).await,
        Err(Error::Callback)
    ));
    assert!(matches!(
        auth.authenticate(
            session.token().expose(),
            Some(("https://evil.example", session.csrf().expose()))
        ),
        Err(Error::Csrf)
    ));
    assert!(matches!(
        auth.authenticate(
            session.token().expose(),
            Some(("https://client.example", "wrong"))
        ),
        Err(Error::Csrf)
    ));
    assert!(
        auth.authenticate(
            session.token().expose(),
            Some(("https://client.example", session.csrf().expose()))
        )
        .is_ok()
    );
    clock.store(1100, Ordering::SeqCst);
    assert!(matches!(
        auth.authenticate(session.token().expose(), None),
        Err(Error::Session)
    ));

    let start = auth.begin()?;
    let callback = support::authorize(&start.authorization_url, "reviewer", 1100, 100).await?;
    let second = auth.finish(start.browser.expose(), &callback).await?;
    assert_eq!(second.identity().principal().subject, "reviewer");
    auth.logout(
        second.token().expose(),
        "https://client.example",
        second.csrf().expose(),
    )?;
    assert!(matches!(
        auth.authenticate(second.token().expose(), None),
        Err(Error::Session)
    ));
    Ok(())
}

#[tokio::test]
async fn expired_login_wrong_nonce_and_issuer_never_create_sessions() -> Result<()> {
    let issuer = support::Issuer::start().await?;
    let clock = Arc::new(AtomicU64::new(1000));
    let sampled = clock.clone();
    let auth = BrowserAuth::new(
        support::provider(&issuer.origin).await?,
        Arc::new(move || Ok(sampled.load(Ordering::SeqCst))),
        2,
    )?;
    let start = auth.begin()?;
    let mut tampered = url::Url::parse(&start.authorization_url)?;
    let pairs: Vec<_> = tampered
        .query_pairs()
        .into_owned()
        .filter(|(k, _)| k != "nonce")
        .collect();
    tampered.set_query(None);
    tampered
        .query_pairs_mut()
        .extend_pairs(pairs)
        .append_pair("nonce", "wrong-nonce");
    let callback = support::authorize(tampered.as_str(), "alice", 1000, 100).await?;
    assert!(matches!(
        auth.finish(start.browser.expose(), &callback).await,
        Err(Error::Provider)
    ));
    let start = auth.begin()?;
    let callback = support::authorize(&start.authorization_url, "alice", 1000, 1000).await?;
    clock.store(1300, Ordering::SeqCst);
    assert!(matches!(
        auth.finish(start.browser.expose(), &callback).await,
        Err(Error::Callback)
    ));
    let start = auth.begin()?;
    let callback = support::authorize(&start.authorization_url, "alice", 1300, 100).await?;
    let wrong_issuer = callback.replace(
        &url::form_urlencoded::byte_serialize(issuer.origin.as_bytes()).collect::<String>(),
        "https%3A%2F%2Fevil.example",
    );
    assert_ne!(wrong_issuer, callback);
    assert!(matches!(
        auth.finish(start.browser.expose(), &wrong_issuer).await,
        Err(Error::Callback)
    ));
    Ok(())
}

#[tokio::test]
async fn login_flood_preserves_pending_browsers_and_other_analysts_sessions() -> Result<()> {
    let issuer = support::Issuer::start().await?;
    let auth = BrowserAuth::new(
        support::provider(&issuer.origin).await?,
        Arc::new(|| Ok(1000)),
        2,
    )?;
    let recent = auth.begin()?;
    for _ in 0..512 {
        auth.begin()?;
    }
    let latest = auth.begin()?;
    let callback = support::authorize(&recent.authorization_url, "alice", 1000, 100).await?;
    let alice = auth.finish(recent.browser.expose(), &callback).await?;
    let callback = support::authorize(&latest.authorization_url, "alice", 1000, 100).await?;
    assert!(matches!(
        auth.finish(latest.browser.expose(), &callback).await,
        Err(Error::Capacity)
    ));
    let bob = auth.begin()?;
    let callback = support::authorize(&bob.authorization_url, "bob", 1000, 100).await?;
    auth.finish(bob.browser.expose(), &callback).await?;
    auth.authenticate(alice.token().expose(), None)?;
    Ok(())
}

#[tokio::test]
async fn login_cookie_rejects_tampering_restart_and_parallel_replay() -> Result<()> {
    let issuer = support::Issuer::start().await?;
    let auth = BrowserAuth::new(
        support::provider(&issuer.origin).await?,
        Arc::new(|| Ok(1000)),
        4,
    )?;
    let start = auth.begin()?;
    let callback = support::authorize(&start.authorization_url, "alice", 1000, 100).await?;
    let browser = start.browser.expose();
    let prefix = if browser.starts_with('A') { "B" } else { "A" };
    let tampered = format!("{prefix}{}", &browser[1..]);
    let other = auth.begin()?;
    let restarted = BrowserAuth::new(
        support::provider(&issuer.origin).await?,
        Arc::new(|| Ok(1000)),
        4,
    )?;
    for (instance, cookie) in [
        (&auth, tampered.as_str()),
        (&auth, other.browser.expose()),
        (&restarted, browser),
    ] {
        assert!(matches!(
            instance.finish(cookie, &callback).await,
            Err(Error::Callback)
        ));
    }
    let (a, b) = tokio::join!(
        auth.finish(browser, &callback),
        auth.finish(browser, &callback)
    );
    assert!(matches!(
        (a, b),
        (Ok(_), Err(Error::Callback)) | (Err(Error::Callback), Ok(_))
    ));
    Ok(())
}

#[tokio::test]
async fn restarting_login_replaces_only_that_browsers_pending_state() -> Result<()> {
    let issuer = support::Issuer::start().await?;
    let auth = BrowserAuth::new(
        support::provider(&issuer.origin).await?,
        Arc::new(|| Ok(1000)),
        2,
    )?;
    let other = auth.begin()?;
    let previous = auth.begin()?;
    let login = request(
        "GET",
        "/auth/login",
        &format!("__Host-lookout_login={}", previous.browser.expose()),
    )
    .header("sec-fetch-site", "same-origin")
    .body(vec![])?;
    let response = lookout_auth::http::handle(&auth, login).await;
    assert_eq!(response.status(), 302);
    let old_callback = support::authorize(&previous.authorization_url, "alice", 1000, 100).await?;
    assert!(matches!(
        auth.finish(previous.browser.expose(), &old_callback).await,
        Err(Error::Callback)
    ));
    let callback = support::authorize(&other.authorization_url, "bob", 1000, 100).await?;
    auth.finish(other.browser.expose(), &callback).await?;
    let callback =
        support::authorize(response.headers()["location"].to_str()?, "alice", 1000, 100).await?;
    let login_cookie = cookie(&response, "__Host-lookout_login=")?;
    let path = format!("/auth/callback?{callback}");
    let reply =
        lookout_auth::http::handle(&auth, request("GET", &path, &login_cookie).body(vec![])?).await;
    assert_eq!(reply.status(), 303);
    Ok(())
}

#[tokio::test]
async fn cross_origin_starts_cannot_displace_a_pending_login() -> Result<()> {
    let issuer = support::Issuer::start().await?;
    let auth = BrowserAuth::new(
        support::provider(&issuer.origin).await?,
        Arc::new(|| Ok(1000)),
        1,
    )?;
    let start = auth.begin()?;
    for (name, value) in [
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-site", "same-site"),
        ("origin", "https://other.example"),
    ] {
        let req = request("GET", "/auth/login", "")
            .header(name, value)
            .body(vec![])?;
        assert_eq!(lookout_auth::http::handle(&auth, req).await.status(), 403);
    }
    let callback = support::authorize(&start.authorization_url, "alice", 1000, 100).await?;
    auth.finish(start.browser.expose(), &callback).await?;
    Ok(())
}

#[tokio::test]
async fn expiry_and_logout_recycle_positions_without_reusing_authority() -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    let issuer = support::Issuer::start().await?;
    let clock = Arc::new(AtomicU64::new(1000));
    let now = clock.clone();
    let auth = BrowserAuth::new(
        support::provider(&issuer.origin).await?,
        Arc::new(move || Ok(now.load(Ordering::SeqCst))),
        2,
    )?;
    async fn sign_in(auth: &BrowserAuth, name: &str, now: u64) -> Result<lookout_auth::Session> {
        let start = auth.begin()?;
        let callback = support::authorize(&start.authorization_url, name, now, 100).await?;
        Ok(auth.finish(start.browser.expose(), &callback).await?)
    }
    let alice = sign_in(&auth, "alice", 1000).await?;
    assert!(sign_in(&auth, "alice", 1000).await.is_err());
    let bob = sign_in(&auth, "bob", 1000).await?;
    assert_ne!(alice.cache_slot(), bob.cache_slot());
    auth.logout(
        alice.token().expose(),
        "https://client.example",
        alice.csrf().expose(),
    )?;
    let fresh = sign_in(&auth, "alice", 1000).await?;
    assert_eq!(fresh.cache_slot(), alice.cache_slot());
    assert!(auth.with_session_at(&alice, |_| ()).is_err());
    clock.store(1099, Ordering::SeqCst);
    assert_eq!(auth.with_session_at(&fresh, |now| now)?, 1099);
    clock.store(1100, Ordering::SeqCst);
    assert!(auth.with_session(&bob, || ()).is_err());
    assert!(auth.with_session(&fresh, || ()).is_err());
    let again = sign_in(&auth, "bob", 1100).await?;
    assert!(again.cache_slot() < 2);
    clock.store(1099, Ordering::SeqCst);
    assert!(auth.with_session(&again, || ()).is_err());
    Ok(())
}
