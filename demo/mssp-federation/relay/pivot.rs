//! Fixed two-read experiment on one mutually admitted WIC stream.
use lo_hop::{channel::WicStream, routing::RoutedIo};
use serde_json::{json, Value};
use std::io;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

const REQUEST: &[u8] = b"{\"op\":\"pivot\",\"tenant\":\"B\",\"ip\":\"203.0.113.7\"}\n";
const MAX_FRAME: u64 = 16 * 1024;

async fn frame(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_FRAME + 1)
        .read_until(b'\n', &mut bytes)
        .await?;
    if bytes.len() as u64 > MAX_FRAME || bytes.last() != Some(&b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete or oversized NDJSON frame",
        ));
    }
    Ok(bytes)
}

pub async fn client(stream: &mut WicStream<RoutedIo>) -> Value {
    let mut channel = BufReader::new(stream);
    let mut requests = Vec::new();
    let mut responses = Vec::new();
    for sequence in 0..2 {
        channel.get_mut().evidence().check().unwrap();
        channel.get_mut().write_all(REQUEST).await.unwrap();
        channel.get_mut().flush().await.unwrap();
        requests.push(serde_json::from_slice::<Value>(REQUEST).unwrap());
        let reply = frame(&mut channel).await.unwrap();
        let response = serde_json::from_slice::<Value>(&reply).unwrap();
        check_response(sequence, &response);
        responses.push(response);
    }
    assert!(channel.buffer().is_empty());
    json!({"same_stream":true, "requests":requests, "responses":responses})
}

pub async fn service(stream: &mut WicStream<RoutedIo>) -> Value {
    let socket = std::env::var_os("MSSP_RELAY_BACKEND").expect("beneficiary Unix socket path");
    let mut backend = BufReader::new(UnixStream::connect(socket).await.unwrap());
    let mut channel = BufReader::new(stream);
    let mut requests = Vec::new();
    let mut responses = Vec::new();
    for _ in 0..2 {
        let request = frame(&mut channel).await.unwrap();
        assert_eq!(request, REQUEST);
        channel.get_mut().evidence().check().unwrap();
        backend.get_mut().write_all(&request).await.unwrap();
        backend.get_mut().flush().await.unwrap();
        requests.push(serde_json::from_slice::<Value>(&request).unwrap());
        let reply = frame(&mut backend).await.unwrap();
        responses.push(serde_json::from_slice::<Value>(&reply).unwrap());
        channel.get_mut().write_all(&reply).await.unwrap();
        channel.get_mut().flush().await.unwrap();
    }
    assert!(channel.buffer().is_empty());
    json!({"same_stream":true, "requests":requests, "responses":responses})
}

pub fn verify(transcript: &Value) {
    let request: Value = serde_json::from_slice(REQUEST).unwrap();
    assert_eq!(transcript["requests"], json!([request, request]));
    assert_eq!(transcript["same_stream"], true);
    let replies = transcript["responses"].as_array().unwrap();
    assert_eq!(replies.len(), 2);
    for (sequence, response) in replies.iter().enumerate() {
        check_response(sequence, response);
    }
}

fn check_response(sequence: usize, response: &Value) {
    if sequence == 1 {
        assert_eq!(response, &json!({"status":"denied"}));
        return;
    }
    assert_eq!(sequence, 0);
    assert_eq!(response["status"], "complete");
    assert_eq!(response["matches"], 2);
    assert_eq!(response["coverage"], "provisional");
    let execution = response["execution"].as_str().unwrap();
    assert_eq!(execution.len(), 36);
    for (index, byte) in execution.bytes().enumerate() {
        if [8, 13, 18, 23].contains(&index) {
            assert_eq!(byte, b'-');
        } else {
            assert!(byte.is_ascii_hexdigit());
        }
    }
    let rows = response["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for (row, expected_id) in rows.iter().zip([201, 202]) {
        assert_eq!(row["id"], expected_id);
        assert_eq!(row["src_ip"], "203.0.113.7");
        assert!(row["ts"].as_str().is_some_and(|ts| !ts.is_empty()));
    }
}

#[tokio::test]
async fn ndjson_frames_are_complete_bounded_and_separate() {
    let mut stream = BufReader::new(&b"one\ntwo\n"[..]);
    assert_eq!(frame(&mut stream).await.unwrap(), b"one\n");
    assert_eq!(frame(&mut stream).await.unwrap(), b"two\n");
    assert!(frame(&mut stream).await.is_err());
    let mut limit = vec![b'a'; MAX_FRAME as usize - 1];
    limit.push(b'\n');
    assert!(frame(&mut BufReader::new(limit.as_slice())).await.is_ok());
    limit.insert(0, b'a');
    assert!(frame(&mut BufReader::new(limit.as_slice())).await.is_err());
    assert!(frame(&mut BufReader::new(&b"partial"[..])).await.is_err());
}
