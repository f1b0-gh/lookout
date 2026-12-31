use std::{io, time::Duration};
use tokio::task::JoinSet;

/// Reap completed connections before accepting more work. Callers select
/// this future alongside shutdown and supply a cancellation-safe accept.
pub async fn next_connection<T, F>(
    tasks: &mut JoinSet<()>,
    limit: usize,
    listener: &'static str,
    mut accept: impl FnMut() -> F,
) -> T
where
    F: Future<Output = io::Result<T>>,
{
    let mut delay = Duration::from_millis(100);
    loop {
        tokio::select! {
            biased;
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result {
                    eprintln!("Lookout {listener} connection task failed (panic={})", error.is_panic());
                }
            }
            accepted = async { accept().await }, if tasks.len() < limit => match accepted {
                Ok(connection) => return connection,
                Err(error) => {
                    eprintln!("Lookout {listener} accept failed ({:?}), retry in {delay:?}", error.kind());
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(2));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::next_connection;
    use std::{future::ready, io, time::Duration};
    use tokio::{
        task::JoinSet,
        time::{Instant, timeout},
    };

    #[tokio::test]
    async fn panic_and_accept_failure_do_not_stop_the_next_connection() {
        let mut tasks = JoinSet::new();
        tasks.spawn(async { panic!("failed connection") });
        let mut attempts = 0;
        let start = Instant::now();
        let connection = next_connection(&mut tasks, 1, "test", || {
            attempts += 1;
            ready(if attempts == 1 {
                Err(io::Error::other("no descriptors"))
            } else {
                Ok(7)
            })
        })
        .await;
        assert_eq!(connection, 7);
        assert!(tasks.is_empty());
        assert_eq!(attempts, 2);
        assert!(start.elapsed() >= Duration::from_millis(100));
    }

    #[tokio::test]
    async fn shutdown_can_interrupt_an_unavailable_listener() {
        let mut tasks = JoinSet::new();
        let accept = next_connection(&mut tasks, 1, "test", || {
            ready(Err::<(), _>(io::Error::other("busy")))
        });
        assert!(timeout(Duration::from_millis(20), accept).await.is_err());
    }
}
