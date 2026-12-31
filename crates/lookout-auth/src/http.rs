//! Same-origin browser authentication endpoints. No investigation authority.
use crate::{BrowserAuth, Error};
use ::http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use serde_json::json;

/// The only browser API GET that carries GNAP interaction-finish parameters.
pub const SITE_GRANT_FINISH: &str = "/_gnap/finish";

/// Authenticate an application request, including origin/CSRF on mutations.
/// Resource authorization and domain membership remain separate checks.
pub fn authenticate_request(
    auth: &BrowserAuth,
    request: &Request<Vec<u8>>,
) -> Result<crate::Session, Error> {
    validate_target(auth, request)?;
    let finish = request.method() == Method::GET && request.uri().path() == SITE_GRANT_FINISH;
    if (request.uri().query().is_some() && !finish)
        || request.body().len() > 65536
        || (!request.uri().path().starts_with("/api/") && !finish)
        || (request.method() == Method::GET && !request.body().is_empty())
        || !matches!(*request.method(), Method::GET | Method::POST)
    {
        return Err(Error::Callback);
    }
    let token = cookie(request.headers(), cookie_name(auth, false))?;
    let mutation = if request.method() == Method::POST {
        Some((
            single(request.headers(), "origin").map_err(|_| Error::Csrf)?,
            single(request.headers(), "x-csrf-token").map_err(|_| Error::Csrf)?,
        ))
    } else {
        None
    };
    auth.authenticate(token, mutation)
}

/// The transport must bound headers/body before allocation. This handler accepts
/// origin-form targets on the configured host; it does not trust forwarding headers.
pub async fn handle(auth: &BrowserAuth, request: Request<Vec<u8>>) -> Response<Vec<u8>> {
    let login = matches!(request.uri().path(), "/auth/login" | "/auth/callback");
    match route(auth, request).await {
        Ok(reply) => reply,
        Err(error) => {
            let (status, code) = match error {
                Error::Callback => (StatusCode::BAD_REQUEST, "invalid_request"),
                Error::Session => (StatusCode::UNAUTHORIZED, "invalid_session"),
                Error::Csrf => (StatusCode::FORBIDDEN, "invalid_csrf"),
                Error::Capacity => (StatusCode::TOO_MANY_REQUESTS, "capacity"),
                Error::Provider => (StatusCode::BAD_GATEWAY, "identity_verification_failed"),
                Error::Clock | Error::Unavailable => {
                    (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
                }
            };
            if login {
                // Bound log traffic under repeated failures. Only local error
                // categories are safe here, never a request URI or credential.
                use std::sync::atomic::{AtomicU64, Ordering};
                static REFUSALS: AtomicU64 = AtomicU64::new(0);
                let count = REFUSALS.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
                if count <= 10 || count.is_multiple_of(100) {
                    eprintln!(
                        "Lookout sign-in refused status={} reason={code} total={count}",
                        status.as_u16()
                    );
                }
            }
            reply(status, json!({"error":code}).to_string().into_bytes())
        }
    }
}

fn validate_target(auth: &BrowserAuth, request: &Request<Vec<u8>>) -> Result<(), Error> {
    let expected_host = auth.origin().split_once("://").ok_or(Error::Unavailable)?.1;
    if request.uri().scheme().is_some()
        || request.uri().authority().is_some()
        || request.uri().to_string().len() > 16384
        || request.headers().len() > 64
        || request
            .headers()
            .iter()
            .map(|(n, v)| n.as_str().len() + v.len())
            .sum::<usize>()
            > 16384
        || single(request.headers(), "host").map_err(|_| Error::Callback)? != expected_host
    {
        return Err(Error::Callback);
    }
    Ok(())
}

async fn route(auth: &BrowserAuth, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, Error> {
    validate_target(auth, &request)?;
    if !request.body().is_empty() {
        return Err(Error::Callback);
    }
    let path = request.uri().path();
    if path != "/auth/callback" && request.uri().query().is_some() {
        return Err(Error::Callback);
    }
    match (request.method(), path) {
        (&Method::GET, "/auth/login") => {
            // Same-site is insufficient: another localhost port is a
            // different origin. Check before allocating any login state.
            let headers = request.headers();
            if (headers.contains_key("sec-fetch-site")
                && !matches!(
                    single(headers, "sec-fetch-site"),
                    Ok("same-origin" | "none")
                ))
                || (headers.contains_key("origin")
                    && single(headers, "origin") != Ok(auth.origin()))
            {
                return Err(Error::Csrf);
            }
            let previous = cookie(headers, cookie_name(auth, true)).ok();
            let start = auth.begin_replacing(previous)?;
            let mut response = reply(StatusCode::FOUND, Vec::new());
            response.headers_mut().insert(
                header::LOCATION,
                HeaderValue::from_str(&start.authorization_url).map_err(|_| Error::Unavailable)?,
            );
            response.headers_mut().append(
                header::SET_COOKIE,
                set_cookie(auth, true, start.browser.expose(), crate::login::LIFETIME)?,
            );
            Ok(response)
        }
        (&Method::GET, "/auth/callback") => {
            let browser =
                cookie(request.headers(), cookie_name(auth, true)).map_err(|_| Error::Callback)?;
            let session = auth
                .finish(browser, request.uri().query().ok_or(Error::Callback)?)
                .await?;
            // Sample current time again before publishing the new cookie.
            auth.authenticate(session.token().expose(), None)?;
            let (_state, now) = auth.current()?;
            let age = session
                .expires_at()
                .checked_sub(now)
                .filter(|age| *age > 0)
                .ok_or(Error::Session)?;
            let mut response = reply(StatusCode::SEE_OTHER, Vec::new());
            response
                .headers_mut()
                .insert(header::LOCATION, HeaderValue::from_static("/"));
            response.headers_mut().append(
                header::SET_COOKIE,
                set_cookie(auth, false, session.token().expose(), age)?,
            );
            response
                .headers_mut()
                .append(header::SET_COOKIE, set_cookie(auth, true, "", 0)?);
            Ok(response)
        }
        (&Method::GET, "/auth/session") => {
            let token = cookie(request.headers(), cookie_name(auth, false))?;
            let session = auth.authenticate(token, None)?;
            let principal = session.identity().principal();
            Ok(reply(
                StatusCode::OK,
                json!({"issuer":principal.issuer,"subject":principal.subject,
                "csrf":session.csrf().expose(),"expires_at":session.expires_at()})
                .to_string()
                .into_bytes(),
            ))
        }
        (&Method::POST, "/auth/logout") => {
            let token = cookie(request.headers(), cookie_name(auth, false))?;
            let origin = single(request.headers(), "origin").map_err(|_| Error::Csrf)?;
            let csrf = single(request.headers(), "x-csrf-token").map_err(|_| Error::Csrf)?;
            auth.logout(token, origin, csrf)?;
            let mut response = reply(StatusCode::NO_CONTENT, Vec::new());
            response
                .headers_mut()
                .append(header::SET_COOKIE, set_cookie(auth, false, "", 0)?);
            Ok(response)
        }
        (_, "/auth/login" | "/auth/callback" | "/auth/session" | "/auth/logout") => {
            Ok(reply(StatusCode::METHOD_NOT_ALLOWED, Vec::new()))
        }
        _ => Ok(reply(StatusCode::NOT_FOUND, Vec::new())),
    }
}

fn reply(status: StatusCode, body: Vec<u8>) -> Response<Vec<u8>> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, Error> {
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .ok_or(Error::Callback)?
        .to_str()
        .map_err(|_| Error::Callback)?;
    if values.next().is_some() {
        return Err(Error::Callback);
    }
    Ok(value)
}
fn cookie_name(auth: &BrowserAuth, login: bool) -> &'static str {
    match (auth.secure_cookie(), login) {
        (true, true) => "__Host-lookout_login",
        (true, false) => "__Host-lookout_session",
        (false, true) => "lookout_login",
        (false, false) => "lookout_session",
    }
}
fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, Error> {
    let mut found = None;
    let mut size = 0;
    for header in headers.get_all(header::COOKIE) {
        let value = header.to_str().map_err(|_| Error::Session)?;
        size += value.len();
        if size > 8192 {
            return Err(Error::Session);
        }
        for piece in value.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            let (key, value) = piece.split_once('=').ok_or(Error::Session)?;
            if key == name {
                // authenticate() checks session token shape. Login cookies
                // are independently decoded and authenticated by finish().
                if found.is_some() || value.is_empty() {
                    return Err(Error::Session);
                }
                found = Some(value);
            }
        }
    }
    found.ok_or(Error::Session)
}
fn set_cookie(
    auth: &BrowserAuth,
    login: bool,
    value: &str,
    age: u64,
) -> Result<HeaderValue, Error> {
    HeaderValue::from_str(&format!(
        "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={age}{}",
        cookie_name(auth, login),
        if auth.secure_cookie() { "; Secure" } else { "" }
    ))
    .map_err(|_| Error::Unavailable)
}
