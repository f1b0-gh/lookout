//! Optional wire encoding after canonical replay hashing. The caller retains
//! the native output gate, case membership lock and delivery lease throughout.
use super::{Reply, unavailable};
use flate2::{Compression, write::GzEncoder};
use std::io::{Cursor, ErrorKind, Write};

const MAX_BYTES: usize = 4 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;

pub(super) fn wants_gzip(headers: &http::HeaderMap) -> bool {
    let mut values = headers.get_all(http::header::ACCEPT_ENCODING).iter();
    values
        .next()
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"gzip"))
        && values.next().is_none()
}

pub(super) async fn gzip(
    canonical: &[u8],
    check: impl Fn() -> Result<(), Reply>,
) -> Result<Option<Vec<u8>>, Reply> {
    check()?;
    if canonical.len() > MAX_BYTES {
        return Ok(None);
    }
    // A fixed slice bounds allocation even for incompressible data. If a valid
    // canonical page fits the protocol but gzip framing does not, send identity.
    let capacity = (canonical.len() + canonical.len() / 16 + 64).min(MAX_BYTES);
    let mut wire = vec![0; capacity];
    let mut encoder = GzEncoder::new(Cursor::new(wire.as_mut_slice()), Compression::fast());
    for block in canonical.chunks(CHUNK) {
        if let Err(e) = encoder.write_all(block) {
            return if e.kind() == ErrorKind::WriteZero {
                Ok(None)
            } else {
                Err(unavailable(false))
            };
        }
        tokio::task::yield_now().await;
        check()?;
    }
    match encoder.finish() {
        Ok(writer) => {
            let length = writer.position() as usize;
            wire.truncate(length);
            check()?;
            Ok(Some(wire))
        }
        Err(e) if e.kind() == ErrorKind::WriteZero => Ok(None),
        Err(_) => Err(unavailable(false)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, io::Read};

    #[test]
    fn only_a_single_explicit_gzip_value_opts_in() {
        let mut headers = http::HeaderMap::new();
        assert!(!wants_gzip(&headers));
        for value in ["identity", "*", "gzip;q=0", "gzip, identity"] {
            headers.insert(http::header::ACCEPT_ENCODING, value.parse().unwrap());
            assert!(!wants_gzip(&headers));
        }
        headers.insert(http::header::ACCEPT_ENCODING, "GZip".parse().unwrap());
        assert!(wants_gzip(&headers));
        headers.append(http::header::ACCEPT_ENCODING, "gzip".parse().unwrap());
        assert!(!wants_gzip(&headers));
    }

    #[tokio::test]
    async fn decoded_bytes_match_and_encoded_output_stays_bounded() {
        for source in [b"{}".to_vec(), vec![b'x'; MAX_BYTES]] {
            let encoded = gzip(&source, || Ok(())).await.ok().flatten().unwrap();
            assert!(encoded.len() <= MAX_BYTES);
            let mut decoded = Vec::new();
            flate2::read::GzDecoder::new(&encoded[..])
                .read_to_end(&mut decoded)
                .unwrap();
            assert_eq!(decoded, source);
        }
        assert!(matches!(
            gzip(&vec![0; MAX_BYTES + 1], || Ok(())).await,
            Ok(None)
        ));
        let mut random = vec![0; MAX_BYTES];
        let mut state = 0x1223_4567_89ab_cdefu64;
        for chunk in random.chunks_exact_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            chunk.copy_from_slice(&state.to_le_bytes());
        }
        assert!(matches!(gzip(&random, || Ok(())).await, Ok(None)));
    }

    #[tokio::test]
    async fn expired_or_revoked_lease_drops_encoded_data() {
        for status in [403, 409] {
            let checks = Cell::new(0);
            let check = || {
                checks.set(checks.get() + 1);
                if checks.get() == 2 {
                    Err(crate::error(status, "unavailable"))
                } else {
                    Ok(())
                }
            };
            let result = gzip(&vec![b'x'; 2 * CHUNK], check).await;
            assert_eq!(result.err().unwrap().status.as_u16(), status);
            assert_eq!(checks.get(), 2);
        }
    }
}
