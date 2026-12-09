use http::Request;
use tokio::net::TcpStream;

/// Origin-form target as received by the HTTP parser, before an optional native mount is stripped.
#[derive(Clone)]
pub(crate) struct ReceivedTarget(pub(crate) http::Uri);

pub(crate) async fn serve(
    service: std::sync::Arc<crate::Service>,
    listener: tokio::net::TcpListener,
    shutdown: impl std::future::Future<Output = ()> + Send,
) -> std::io::Result<()> {
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "HTTP listener must be loopback",
        ));
    }
    tokio::pin!(shutdown);
    let mut requests = tokio::task::JoinSet::new();
    let mut maintenance = tokio::time::interval(std::time::Duration::from_secs(30));
    maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = maintenance.tick() => service.expire_proposals(),
            result = requests.join_next(), if !requests.is_empty() => {
                if let Some(Err(_)) = result { return Err(std::io::Error::other("request task failed")); }
            },
            accepted = listener.accept(), if requests.len() < 64 => {
                let (stream, peer) = accepted?;
                let service = service.clone();
                requests.spawn(async move {
                    let started = std::time::Instant::now();
                    // Includes slow reads, identity exchange and output backpressure.
                    let deadline = service.connection_timeout();
                    let result = tokio::time::timeout(deadline, connection(service, stream)).await;
                    if std::env::var_os("LOOKOUT_TRANSPORT_TIMINGS").is_some() {
                        eprintln!(
                            "Lookout transport: phase=http connection={} elapsed={:?} timed_out={} io_error_kind={:?}",
                            peer.port(), started.elapsed(), result.is_err(),
                            result.as_ref().ok().and_then(|r| r.as_ref().err()).map(std::io::Error::kind),
                        );
                    }
                });
            }
        }
    }
    requests.abort_all();
    while requests.join_next().await.is_some() {}
    Ok(())
}

async fn connection(
    service: std::sync::Arc<crate::Service>,
    mut stream: TcpStream,
) -> std::io::Result<()> {
    let request =
        tokio::time::timeout(std::time::Duration::from_secs(5), read_request(&mut stream)).await;
    if std::env::var_os("LOOKOUT_TRANSPORT_TIMINGS").is_some() {
        eprintln!(
            "Lookout transport: phase=request connection={:?} body_bytes={:?}",
            stream.peer_addr().ok().map(|peer| peer.port()),
            request
                .as_ref()
                .ok()
                .and_then(|r| r.as_ref().ok())
                .map(|r| r.body().len()),
        );
    }
    let hunt_operation = request
        .as_ref()
        .ok()
        .and_then(|r| r.as_ref().ok())
        .and_then(|r| crate::hunts::route(r.method(), r.uri().path()))
        .map(|(_, op)| op);
    let reply = match request {
        Err(_) => crate::error(408, "request_timeout"),
        Ok(Err(_)) => crate::error(400, "invalid_request"),
        Ok(Ok(request)) if request.uri().path().starts_with("/auth/") => {
            let response = tokio::time::timeout(
                std::time::Duration::from_secs(35),
                lookout_auth::http::handle(&service.auth, request),
            )
            .await?;
            let (parts, body) = response.into_parts();
            crate::Reply {
                status: parts.status,
                body,
                lease: None,
                headers: Some(Box::new(parts.headers)),
                _cause: None,
            }
        }
        Ok(Ok(request)) => {
            if let Some(site) = &service.site
                && crate::StaticSite::handles(request.uri().path())
            {
                let expected_host = service
                    .auth
                    .origin()
                    .split_once("://")
                    .ok_or_else(invalid)?
                    .1;
                return tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    site.write_to(request, stream, expected_host),
                )
                .await?;
            }
            service.handle(request).await
        }
    };
    if std::env::var_os("LOOKOUT_TRANSPORT_TIMINGS").is_some() {
        eprintln!(
            "Lookout transport: phase=reply connection={:?} status={} body_bytes={}",
            stream.peer_addr().ok().map(|peer| peer.port()),
            reply.status.as_u16(),
            reply.body.len(),
        );
    }
    let status = reply.status.as_u16();
    let write_deadline = match &reply.lease {
        Some(crate::ReplyLease::Hunt(owner, _, _, _)) => owner.0.work_deadline(),
        _ => tokio::time::Instant::now() + std::time::Duration::from_secs(10),
    };
    let result = tokio::time::timeout_at(write_deadline, reply.write_to(stream)).await;
    if let Some(op) = hunt_operation
        && std::env::var_os("LOOKOUT_TRANSPORT_TIMINGS").is_some()
    {
        let outcome = match (&result, status) {
            (Ok(Ok(())), 200) => "allowed",
            (Ok(Ok(())), 401 | 403 | 404) => "denied",
            (Ok(Ok(())), 400 | 409 | 422) => "rejected",
            _ => "unavailable",
        };
        eprintln!("Lookout hunt operation={op} outcome={outcome} status={status}");
    }
    result?
}

fn invalid() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid HTTP request")
}
// One bounded HTTP/1.1 request per connection; chunked uploads, protocol
// switching and pipelining are outside this JSON application's transport.
pub(crate) async fn read_request(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
) -> std::io::Result<Request<Vec<u8>>> {
    use tokio::io::AsyncReadExt;
    let mut buffer = Vec::with_capacity(4096);
    let end = loop {
        if let Some(i) = buffer.windows(4).position(|v| v == b"\r\n\r\n") {
            break i + 4;
        }
        if buffer.len() >= 16384 {
            return Err(invalid());
        }
        let mut chunk = [0; 1024];
        let remaining = (16384 - buffer.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..remaining]).await?;
        if n == 0 {
            return Err(invalid());
        }
        buffer.extend_from_slice(&chunk[..n]);
    };
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Request::new(&mut headers);
    if !parsed
        .parse(&buffer[..end])
        .map_err(|_| invalid())?
        .is_complete()
        || parsed.version != Some(1)
    {
        return Err(invalid());
    }
    let method = parsed.method.ok_or_else(invalid)?;
    let received: http::Uri = parsed
        .path
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let mut builder = Request::builder()
        .method(method)
        .uri(received.clone())
        .extension(ReceivedTarget(received));
    let mut length = None;
    for header in parsed.headers {
        if header.name.eq_ignore_ascii_case("transfer-encoding")
            || header.name.eq_ignore_ascii_case("expect")
        {
            return Err(invalid());
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            if length.is_some()
                || header.value.is_empty()
                || !header.value.iter().all(u8::is_ascii_digit)
            {
                return Err(invalid());
            }
            let n: usize = std::str::from_utf8(header.value)
                .map_err(|_| invalid())?
                .parse()
                .map_err(|_| invalid())?;
            if n > 65536 {
                return Err(invalid());
            }
            length = Some(n);
        }
        builder = builder.header(header.name, header.value);
    }
    if method == "POST" && length.is_none() {
        return Err(invalid());
    }
    let length = length.unwrap_or(0);
    let mut body = buffer[end..].to_vec();
    if body.len() > length {
        return Err(invalid());
    }
    let received = body.len();
    body.resize(length, 0);
    stream.read_exact(&mut body[received..]).await?;
    builder.body(body).map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    #[tokio::test]
    async fn no_content_response_has_no_payload_framing() -> std::io::Result<()> {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mut client = TcpStream::connect(listener.local_addr()?).await?;
        let (server, _) = listener.accept().await?;
        let reply = crate::Reply {
            status: http::StatusCode::NO_CONTENT,
            body: vec![],
            lease: None,
            headers: None,
            _cause: None,
        };
        reply.write_to(server).await?;
        let mut bytes = vec![];
        client.read_to_end(&mut bytes).await?;
        let text = String::from_utf8(bytes).map_err(std::io::Error::other)?;
        let (headers, body) = text.split_once("\r\n\r\n").ok_or_else(invalid)?;
        assert!(headers.starts_with("HTTP/1.1 204"));
        assert!(!headers.to_ascii_lowercase().contains("content-length"));
        assert!(body.is_empty());
        Ok(())
    }
    async fn parse(bytes: &[u8]) -> std::io::Result<Request<Vec<u8>>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mut client = TcpStream::connect(listener.local_addr()?).await?;
        let (mut server, _) = listener.accept().await?;
        client.write_all(bytes).await?;
        client.shutdown().await?;
        tokio::time::timeout(std::time::Duration::from_secs(2), read_request(&mut server)).await?
    }
    #[tokio::test]
    async fn untrusted_http_is_bounded_and_unambiguous() -> std::io::Result<()> {
        let get = parse(b"GET /api/alerts HTTP/1.1\r\nHost: client.example\r\n\r\n").await?;
        assert_eq!(get.uri(), "/api/alerts");
        assert!(get.body().is_empty());
        let post = parse(
            b"POST /api/cases HTTP/1.1\r\nHost: client.example\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await?;
        assert_eq!(post.body(), b"{}");
        for bytes in [
            &b"GET / HTTP/1.0\r\n\r\n"[..],
            b"POST / HTTP/1.1\r\nHost: client.example\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\n{}",
            b"POST / HTTP/1.1\r\nContent-Length: +2\r\n\r\n{}",
            b"POST / HTTP/1.1\r\nContent-Length: 65537\r\n\r\n",
            b"GET / HTTP/1.1\r\nExpect: 100-continue\r\n\r\n",
        ] {
            assert!(
                parse(bytes).await.is_err(),
                "accepted ambiguous request: {bytes:?}"
            );
        }
        let oversized = format!("GET / HTTP/1.1\r\nX-Large: {}\r\n\r\n", "x".repeat(16384));
        assert!(parse(oversized.as_bytes()).await.is_err());
        Ok(())
    }
}
