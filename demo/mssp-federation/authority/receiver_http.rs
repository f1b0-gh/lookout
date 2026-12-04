//! One bounded HTTP/1.1 POST per local connection from the authenticated WIC bridge.
use super::super::Result;
use http::StatusCode;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

pub(super) const MAX_BODY: usize = 65536;
const MAX_HEAD: usize = 16384;

pub(super) async fn request(stream: impl AsyncRead + Unpin) -> Result<Value> {
    let mut reader = BufReader::new(stream);
    let mut head = Vec::new();
    let mut lines = 0;
    while head.len() < MAX_HEAD {
        let start = head.len();
        let limit = if start == 0 { 2048 } else { MAX_HEAD - start };
        let count = (&mut reader)
            .take(limit as u64)
            .read_until(b'\n', &mut head)
            .await?;
        if count == 0 || !head[start..].ends_with(b"\r\n") {
            return Err("invalid HTTP header line".into());
        }
        lines += 1;
        if count == 2 {
            break;
        }
    }
    let mut storage = vec![httparse::EMPTY_HEADER; lines];
    let mut parsed = httparse::Request::new(&mut storage);
    if !parsed.parse(&head)?.is_complete()
        || parsed.method != Some("POST")
        || parsed.version != Some(1)
    {
        return Err("expected HTTP/1.1 POST".into());
    }
    let path = parsed
        .path
        .filter(|p| p.starts_with('/'))
        .ok_or("invalid target")?;
    let mut names = BTreeSet::new();
    let mut length = None;
    let mut fields = Vec::with_capacity(parsed.headers.len());
    for header in parsed.headers {
        let name = header.name.to_ascii_lowercase();
        let value = std::str::from_utf8(header.value)?;
        if !names.insert(name.clone()) || value.bytes().any(|b| !(32..=126).contains(&b)) {
            return Err("invalid or duplicate header".into());
        }
        match name.as_str() {
            "host" if value.is_empty() => return Err("empty Host".into()),
            "transfer-encoding" => return Err("unsupported transfer encoding".into()),
            "content-length" => {
                if value.len() > 5 || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("invalid Content-Length".into());
                }
                length = Some(value.parse::<usize>()?);
            }
            _ => {}
        }
        fields.push((header.name, value));
    }
    let size = length
        .filter(|n| *n <= MAX_BODY)
        .ok_or("missing or excessive Content-Length")?;
    if !names.contains("host") {
        return Err("missing Host".into());
    }
    let mut body = vec![0; size];
    reader.read_exact(&mut body).await?;
    Ok(json!({"method":"POST","path":path,"headers":fields,"body":String::from_utf8(body)?}))
}

pub(super) struct Reply {
    pub status: StatusCode,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json(status: StatusCode, value: &Value) -> Result<Self> {
        let body = serde_json::to_vec(value)?;
        if body.len() > MAX_BODY {
            return Err("response exceeds HTTP budget".into());
        }
        Ok(Self { status, body })
    }

    pub fn denied() -> Result<Self> {
        Self::json(StatusCode::FORBIDDEN, &json!({"status":"denied"}))
    }

    pub async fn write(self, mut stream: impl AsyncWrite + Unpin) -> Result<()> {
        let head = format!(
            "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            self.status,
            self.body.len()
        );
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(&self.body).await?;
        stream.shutdown().await?;
        Ok(())
    }
}
