//! Serial authority observations and a cooperatively polled provider share one
//! deadline. No check or provider work is detached from the request future.
use std::{future::Future, time::Duration};

pub(super) async fn wait<T, F, C, A, L>(
    operation: F,
    mut check: C,
    mut lifetime: L,
    deadline: tokio::time::Instant,
) -> Result<T, String>
where
    F: Future<Output = Result<T, String>>,
    C: FnMut() -> A,
    A: Future<Output = Result<(), String>>,
    L: FnMut() -> Result<(), String>,
{
    tokio::pin!(operation);
    let mut ticks = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_millis(250),
        Duration::from_millis(250),
    );
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut active: Option<std::pin::Pin<Box<A>>> = None;
    let mut completed = None;
    loop {
        tokio::select! {
            result=&mut operation, if completed.is_none()=>{
                let value=result?;
                if active.is_none() { return Ok(value); }
                completed=Some(value);
            },
            result=async {
                match active.as_mut() {
                    Some(check)=>check.await,
                    None=>std::future::pending().await,
                }
            }, if active.is_some()=>{
                result?;
                active=None;
                if let Some(value)=completed.take() { return Ok(value); }
            },
            _=tokio::time::sleep_until(deadline)=>return Err("generation_timeout".into()),
            _=tokio::time::sleep(Duration::from_millis(20))=>lifetime()?,
            _=ticks.tick(), if active.is_none()=>active=Some(Box::pin(check())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use tokio::sync::Notify;
    #[tokio::test]
    async fn completed_provider_waits_for_current_authority_success() {
        let entered = Notify::new();
        let started = std::time::Instant::now();
        let result = wait(
            async {
                entered.notified().await;
                Ok(7)
            },
            || async {
                entered.notify_one();
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok(())
            },
            || Ok(()),
            tokio::time::Instant::now() + Duration::from_secs(2),
        )
        .await;
        assert_eq!(result, Ok(7));
        assert!(started.elapsed() >= Duration::from_millis(350));
    }
    #[tokio::test]
    async fn pending_authority_keeps_the_original_deadline_and_is_dropped() {
        struct Active(Arc<AtomicUsize>);
        impl Drop for Active {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        let active = Arc::new(AtomicUsize::new(0));
        let entered = Notify::new();
        let start = std::time::Instant::now();
        let result = wait(
            async {
                entered.notified().await;
                Ok(7)
            },
            || async {
                active.fetch_add(1, Ordering::AcqRel);
                let _active = Active(active.clone());
                entered.notify_one();
                std::future::pending::<Result<(), String>>().await
            },
            || Ok(()),
            tokio::time::Instant::now() + Duration::from_millis(400),
        )
        .await;
        assert_eq!(result, Err("generation_timeout".into()));
        assert!(start.elapsed() >= Duration::from_millis(400));
        assert_eq!(active.load(Ordering::Acquire), 0);
    }
    #[tokio::test]
    async fn slow_authority_observation_does_not_starve_provider_or_publish_after_revocation() {
        let entered = Arc::new(Notify::new());
        let progressed = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let checks = Arc::new(AtomicUsize::new(0));
        let revoked = Arc::new(AtomicBool::new(false));
        let job = tokio::spawn({
            let entered = entered.clone();
            let progressed = progressed.clone();
            let release = release.clone();
            let checks = checks.clone();
            let revoked = revoked.clone();
            async move {
                let provider = async {
                    entered.notified().await;
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    progressed.notify_one();
                    Ok(7)
                };
                wait(
                    provider,
                    || async {
                        checks.fetch_add(1, Ordering::AcqRel);
                        entered.notify_one();
                        release.notified().await;
                        if revoked.load(Ordering::Acquire) {
                            Err("authority_revoked".into())
                        } else {
                            Ok(())
                        }
                    },
                    || Ok(()),
                    tokio::time::Instant::now() + Duration::from_secs(3),
                )
                .await
            }
        });
        let progress = tokio::time::timeout(Duration::from_secs(1), progressed.notified()).await;
        assert!(
            !job.is_finished(),
            "provider output must wait for the in-flight authority result"
        );
        revoked.store(true, Ordering::Release);
        release.notify_one();
        let result = job.await.unwrap();
        assert!(
            progress.is_ok(),
            "provider must progress while authority I/O is pending"
        );
        assert_eq!(result, Err("authority_revoked".into()));
        assert_eq!(
            checks.load(Ordering::Acquire),
            1,
            "authority checks must never overlap"
        );
    }
}
