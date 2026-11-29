use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn native_observer_wait_allows_other_api_tasks_to_progress() {
    // Run on the sole scheduler worker, not the outer block_on thread.
    let result = tokio::spawn(async {
        let (sender, requests) = mpsc::sync_channel::<Reply>(1);
        let (progress, progressed) = tokio::sync::oneshot::channel();
        let other_task = tokio::spawn(async move { progress.send(()).unwrap() });
        let observer = std::thread::spawn(move || {
            let reply = requests.recv().unwrap();
            progressed.blocking_recv().unwrap();
            let _ = reply.send(Err("native observer replied".into()));
        });
        let worker = Worker {
            sender,
            failed: AtomicBool::new(false),
        };
        let result = worker.current().err().unwrap().to_string();
        other_task.await.unwrap();
        observer.join().unwrap();
        assert_eq!(
            worker.current().err().unwrap().to_string(),
            "Native observer is closed"
        );
        result
    })
    .await
    .unwrap();
    assert_eq!(
        result, "native observer replied",
        "API scheduler was blocked by the native wait"
    );
}

#[tokio::test]
async fn current_thread_runtime_preserves_native_failure_and_closure() {
    let (sender, requests) = mpsc::sync_channel::<Reply>(1);
    let observer = std::thread::spawn(move || {
        let reply = requests.recv().unwrap();
        assert!(reply.send(Err("native refusal".into())).is_ok());
    });
    let worker = Worker {
        sender,
        failed: AtomicBool::new(false),
    };
    assert_eq!(
        worker.current().err().unwrap().to_string(),
        "native refusal"
    );
    assert_eq!(
        worker.current().err().unwrap().to_string(),
        "Native observer is closed"
    );
    observer.join().unwrap();
}
