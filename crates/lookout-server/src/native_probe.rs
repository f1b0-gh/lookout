//! Operator's local qualification observer. Its only inputs are original custody
//! and bounded commands on stdin. It never installs qualifications or releases.
use crate::{Result, config::private_read, native_source};
use lo_control::participants::Source;
use serde_json::{Value, json};
use std::{
    io::{BufRead, Write},
    path::Path,
};
pub(crate) async fn run(path: &Path) -> Result<()> {
    let config: native_source::Config = crate::native::files::decode(&private_read(path)?)?;
    let (source, journal) = config.probe().await?;
    tokio::task::spawn_blocking(move || {
        let mut input = std::io::stdin().lock();
        let mut output = std::io::stdout().lock();
        fn respond(out: &mut impl Write, value: &Value) -> Result<()> {
            serde_json::to_writer(&mut *out, value)?;
            out.write_all(b"\n")?;
            Ok(out.flush()?)
        }
        let candidate = source.qualification_candidate()?.descriptor()?;
        let requirement = source.requirement("remote");
        let fence = source.fence()?;
        let excluded = matches!(journal.try_lock(), Err(std::sync::TryLockError::WouldBlock));
        let initial = fence.current()?;
        drop(fence);
        if !excluded || journal.try_lock().is_err() || source.capabilities().is_ok() {
            return Err(
                "Native qualification observer failed its exclusion or release gate".into(),
            );
        }
        respond(
            &mut output,
            &json!({"candidate":candidate,"requirement":requirement,"observed":initial,
                "writer_excluded_while_fenced":excluded,"unqualified_release_refused":true}),
        )?;
        // One retained observer per process lets an independent campaign check
        // refusal after drift and again after restoration of the same target.
        for _ in 0..16 {
            let mut line = Vec::new();
            let n = std::io::Read::take(&mut input, 9).read_until(b'\n', &mut line)?;
            if n == 0 || line == b"quit\n" {
                return Ok(());
            }
            if line != b"current\n" {
                return Err("Unknown or oversized qualification command".into());
            }
            let current = source.fence().and_then(|fence| fence.current());
            let status = match current {
                Ok(observed) => json!({"current":true,"observed":observed}),
                Err(error) => json!({"current":false,"reason":error.to_string()}),
            };
            respond(&mut output, &status)?;
        }
        Err("Qualification observer command budget exhausted".into())
    })
    .await?
}
