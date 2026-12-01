use super::send;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::AsyncWrite;

// A stream whose permission can end between actual writes. This exercises the
// real framing routine; native authority itself is covered by the grants tests.
struct Writer {
    bytes: Vec<u8>,
    writes: usize,
    allowed: usize,
    max_write: usize,
    pending: bool,
    shutdown: bool,
    first_length: Option<usize>,
}
impl Writer {
    fn new(allowed: usize, max_write: usize) -> Self {
        Self {
            bytes: Vec::new(),
            writes: 0,
            allowed,
            max_write,
            pending: false,
            shutdown: false,
            first_length: None,
        }
    }
}
impl AsyncWrite for Writer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.first_length.get_or_insert(bytes.len());
        if self.pending {
            self.pending = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if self.writes >= self.allowed {
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        }
        self.writes += 1;
        let n = bytes.len().min(self.max_write);
        self.bytes.extend_from_slice(&bytes[..n]);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shutdown = true;
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn small_reply_delivers_body_in_the_same_authorized_write_as_headers() {
    let header = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";
    let mut writer = Writer::new(1, usize::MAX);
    send(&mut writer, header, b"{}").await.unwrap();
    assert_eq!(writer.bytes, [header.as_slice(), b"{}"].concat());
    assert_eq!(writer.writes, 1);
    assert!(writer.shutdown);
}

#[tokio::test]
async fn partial_write_still_obeys_a_subsequent_permission_refusal() {
    let mut writer = Writer::new(1, 7);
    let error = send(&mut writer, b"head\r\n", b"private-body")
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(writer.bytes, b"head\r\np");
    assert!(!writer.shutdown);
}

#[tokio::test]
async fn pending_and_short_writes_preserve_the_exact_large_reply() {
    let mut writer = Writer::new(usize::MAX, 8191);
    writer.pending = true;
    let header = b"header\r\n\r\n";
    let body: Vec<u8> = (0..200_000).map(|i| (i % 251) as u8).collect();
    send(&mut writer, header, &body).await.unwrap();
    assert_eq!(writer.bytes, [header.as_slice(), &body].concat());
    assert!(writer.first_length.is_some_and(|length| length <= 65536));
    assert!(writer.shutdown);
}

#[tokio::test]
async fn empty_body_and_large_headers_keep_their_wire_bytes() {
    for (header, body) in [
        (b"empty\r\n\r\n".to_vec(), Vec::new()),
        (vec![b'h'; 65537], b"body".to_vec()),
    ] {
        let mut writer = Writer::new(usize::MAX, 8191);
        send(&mut writer, &header, &body).await.unwrap();
        assert_eq!(writer.bytes, [header, body].concat());
        assert!(writer.shutdown);
    }
}

#[tokio::test]
async fn gzip_header_and_payload_stop_at_the_denied_socket_write() {
    use std::io::{Read, Write};
    let mut random = vec![0; 128 * 1024];
    let mut state = 0xe7fb_1911_4528_1521u64;
    for chunk in random.chunks_exact_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        chunk.copy_from_slice(&state.to_le_bytes());
    }
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(&random).unwrap();
    let encoded = encoder.finish().unwrap();
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        encoded.len()
    );
    for permitted in [0, 1] {
        let mut writer = Writer::new(permitted, usize::MAX);
        assert_eq!(
            send(&mut writer, header.as_bytes(), &encoded)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        if permitted == 0 {
            assert!(writer.bytes.is_empty());
        } else {
            assert!(writer.bytes.starts_with(header.as_bytes()));
            let partial = &writer.bytes[header.len()..];
            assert!(partial.len() < encoded.len());
            assert!(
                flate2::read::GzDecoder::new(partial)
                    .read_to_end(&mut Vec::new())
                    .is_err()
            );
        }
    }
}
