//! Dedicated HTTP/1.1 listener. One bounded request, one reply, then close.
use crate::{Engine, MAX_BODY, Outcome, capture::Capture};
use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex, Semaphore},
    time::timeout,
};

const MAX_HEADERS: usize = 4096;
const DEADLINE: Duration = Duration::from_secs(5);
struct Request {
    method: String,
    path: String,
    session: Option<String>,
    body: Vec<u8>,
}
struct Rate {
    start: Instant,
    count: usize,
}
impl Rate {
    fn admit(&mut self, now: Instant) -> bool {
        if now.duration_since(self.start) >= Duration::from_secs(1) {
            self.start = now;
            self.count = 0;
        }
        if self.count >= 100 {
            return false;
        }
        self.count += 1;
        true
    }
}

pub async fn serve(listener: TcpListener, engine: Engine, capture: Capture) -> io::Result<()> {
    let deployment = Arc::new(engine.deployment().to_owned());
    let engine = Arc::new(Mutex::new(engine));
    let permits = Arc::new(Semaphore::new(64));
    let mut rate = Rate {
        start: Instant::now(),
        count: 0,
    };
    loop {
        let permit = permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| io::Error::other("connection admission closed"))?;
        let (mut stream, _) = listener.accept().await?;
        let engine = engine.clone();
        let capture = capture.clone();
        let deployment = deployment.clone();
        let admitted = rate.admit(Instant::now());
        tokio::spawn(async move {
            // Permit covers socket, buffers and response until completion or cancellation.
            let _permit = permit;
            let work = async {
                if !admitted {
                    let _ = capture.transport(&deployment, "rate_limited");
                    return write_response(&mut stream, Outcome::error(429, "rate_limited")).await;
                }
                if !capture.healthy() {
                    return write_response(&mut stream, Outcome::error(503, "service_unavailable"))
                        .await;
                }
                let outcome = match read_request(&mut stream).await {
                    Ok(request) => match engine.lock().await.handle(
                        &request.method,
                        &request.path,
                        request.session.as_deref(),
                        &request.body,
                    ) {
                        Ok(mut outcome) => {
                            for event in outcome.events.drain(..) {
                                capture.record(event);
                            }
                            outcome
                        }
                        Err(_) => {
                            let _ = capture.transport(&deployment, "sensor_unavailable");
                            Outcome::error(503, "service_unavailable")
                        }
                    },
                    Err(status) => {
                        let _ = capture.transport(&deployment, "malformed");
                        Outcome::error(status, "invalid_request")
                    }
                };
                write_response(&mut stream, outcome).await
            };
            match timeout(DEADLINE, work).await {
                Err(_) => {
                    let _ = capture.transport(&deployment, "deadline_exceeded");
                }
                Ok(Err(_)) => {
                    let _ = capture.transport(&deployment, "delivery_unconfirmed");
                }
                Ok(Ok(())) => {}
            }
        });
    }
}

async fn read_request(stream: &mut TcpStream) -> Result<Request, u16> {
    let mut buffer = [0u8; MAX_HEADERS];
    let mut length = 0;
    let header_end = loop {
        if length == MAX_HEADERS {
            return Err(431);
        }
        let read = stream
            .read(&mut buffer[length..])
            .await
            .map_err(|_| 400u16)?;
        if read == 0 {
            return Err(400);
        }
        length += read;
        if let Some(index) = buffer[..length]
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
        {
            break index + 4;
        }
    };
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut parsed = httparse::Request::new(&mut headers);
    if !parsed
        .parse(&buffer[..header_end])
        .map_err(|_| 400u16)?
        .is_complete()
        || parsed.version != Some(1)
    {
        return Err(400);
    }
    let method = parsed.method.ok_or(400u16)?.to_owned();
    let path = parsed.path.ok_or(400u16)?.to_owned();
    let mut size = None;
    let mut session = None;
    let mut host = false;
    let mut json_type = false;
    let mut type_seen = false;
    for header in parsed.headers.iter() {
        if header.name.eq_ignore_ascii_case("transfer-encoding")
            || header.name.eq_ignore_ascii_case("expect")
        {
            return Err(400);
        }
        if header.name.eq_ignore_ascii_case("host") {
            if host {
                return Err(400);
            }
            host = !header.value.is_empty();
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            if size.is_some() {
                return Err(400);
            }
            let value = std::str::from_utf8(header.value).map_err(|_| 400u16)?;
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(400);
            }
            size = Some(value.parse::<usize>().map_err(|_| 413u16)?);
        }
        if header.name.eq_ignore_ascii_case("content-type") {
            if type_seen {
                return Err(400);
            }
            type_seen = true;
            json_type = header.value.eq_ignore_ascii_case(b"application/json");
        }
        if header.name.eq_ignore_ascii_case("x-local-session") {
            if session.is_some()
                || header.value.len() != 64
                || !header
                    .value
                    .iter()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
            {
                return Err(400);
            }
            session = Some(
                std::str::from_utf8(header.value)
                    .map_err(|_| 400u16)?
                    .to_owned(),
            );
        }
        // Authorization, Cookie and every other value are never copied to the engine or capture.
    }
    if !host {
        return Err(400);
    }
    if method == "POST" && path == "/internal/local-auth/session" && !json_type {
        return Err(415);
    }
    let size = size.unwrap_or(0);
    if size > MAX_BODY {
        return Err(413);
    }
    let mut body = vec![0; size];
    let prefix = size.min(length - header_end);
    body[..prefix].copy_from_slice(&buffer[header_end..header_end + prefix]);
    stream
        .read_exact(&mut body[prefix..])
        .await
        .map_err(|_| 400u16)?;
    Ok(Request {
        method,
        path,
        session,
        body,
    })
}

async fn write_response(stream: &mut TcpStream, outcome: Outcome) -> io::Result<()> {
    let body = serde_json::to_vec(&outcome.body)?;
    let reason = match outcome.status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        _ => "Service Unavailable",
    };
    let headers = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        outcome.status,
        reason,
        body.len()
    );
    stream.write_all(headers.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rate_capacity_recovers_at_the_next_window() {
        let now = Instant::now();
        let mut rate = Rate {
            start: now,
            count: 0,
        };
        for _ in 0..100 {
            assert!(rate.admit(now));
        }
        assert!(!rate.admit(now));
        assert!(rate.admit(now + Duration::from_secs(1)));
    }
}
