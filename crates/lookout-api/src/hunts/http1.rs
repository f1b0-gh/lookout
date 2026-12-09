pub(super) const AUTHORITY_DENIED: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";

pub(super) const AUTHORITY_ALLOWED: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"allowed\":true}";

pub(super) fn worker_request(operation: &str, host: &str, body: &[u8]) -> Vec<u8> {
    let mut request = format!("POST {operation} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    request.extend_from_slice(body);
    request
}
