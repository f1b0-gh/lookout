#![cfg(target_os = "linux")]
use lo_executor::{
    launch::Binding,
    native_journal::{Authority, Journal, Reader},
};
use std::path::PathBuf;
fn root(name: &str) -> PathBuf {
    let base = std::env::var_os("LO_NATIVE_JOURNAL_TEST_ROOT").expect("owned test root");
    let path = PathBuf::from(base).join(format!("control-{name}-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    path
}
fn binding(task: &str) -> Binding {
    Binding {
        task: task.into(),
        invocation: task.into(),
        attempt: 1,
        generation: 1,
        package: "a".repeat(64),
        action: "compute".into(),
        input_digest: lo_executor::digest(b"{}"),
        context_digest: "b".repeat(64),
        resource_profile: None,
        not_after: u64::MAX / 1000,
    }
}
#[test]
fn reader_observes_committed_state_while_writer_holds_ownership() {
    let root = root("reader");
    let mut j = Journal::open(&root, "agent", "deployment", 1).unwrap();
    let status = j.prepare(binding("first"), "{}".into()).unwrap();
    assert!(Journal::open(&root, "agent", "deployment", 1).is_err());
    let reader = Reader::open(&root, "agent", "deployment").unwrap();
    assert_eq!(reader.status(&status.request).unwrap(), status);
    let terminal = j.recover(&status.request, &root, |_| Ok(())).unwrap();
    assert_eq!(reader.status(&status.request).unwrap(), terminal);
}
#[test]
fn receiver_fence_refuses_self_escalation_stale_owner_and_source_rollback_after_restart() {
    let root = root("fence");
    let a = Authority {
        owner: "coordinator-a".into(),
        epoch: 1,
    };
    let b = Authority {
        owner: "coordinator-b".into(),
        epoch: 2,
    };
    {
        let mut j = Journal::open(&root, "agent", "deployment", 1).unwrap();
        j.authorize(&a, &a).unwrap();
        assert!(j.authorize(&a, &b).is_err());
        j.authorize(&b, &b).unwrap();
        assert!(j.authorize(&b, &a).is_err());
    }
    let mut j = Journal::open(&root, "agent", "deployment", 1).unwrap();
    assert!(j.authorize(&a, &a).is_err());
    assert!(j
        .authorize(
            &Authority {
                owner: a.owner,
                epoch: 2
            },
            &b
        )
        .is_err());
    assert_eq!(j.authorize(&b, &b).unwrap(), b);
}
#[test]
fn archive_requires_exact_terminal_receipt_and_reuses_only_active_capacity() {
    let root = root("archive");
    let mut j = Journal::open(&root, "agent", "deployment", 1).unwrap();
    let prepared = j.prepare(binding("first"), "{}".into()).unwrap();
    assert!(j
        .archive(
            &prepared.request,
            &lo_executor::digest(&serde_json::to_vec(&prepared).unwrap())
        )
        .is_err());
    assert!(j.prepare(binding("second"), "{}".into()).is_err());
    let closed = j.recover(&prepared.request, &root, |_| Ok(())).unwrap();
    assert!(j.archive(&closed.request, &"0".repeat(64)).is_err());
    let pin = lo_executor::digest(&serde_json::to_vec(&closed).unwrap());
    j.archive(&closed.request, &pin).unwrap();
    j.prepare(binding("second"), "{}".into()).unwrap();
    assert_eq!(j.prepare(binding("first"), "{}".into()).unwrap(), closed);
    drop(j);
    let mut j = Journal::open(&root, "agent", "deployment", 1).unwrap();
    assert_eq!(j.status(&closed.request).unwrap(), closed);
    assert_eq!(j.archive(&closed.request, &pin).unwrap(), closed);
    assert!(j.prepare(binding("third"), "{}".into()).is_err());
}
#[test]
fn inventory_is_paginated_and_preserves_incomplete_reservations() {
    let root = root("inventory");
    let mut j = Journal::open(&root, "agent", "deployment", 3).unwrap();
    j.prepare(binding("first"), "{}".into()).unwrap();
    j.prepare(binding("second"), "{}".into()).unwrap();
    let incomplete = "0".repeat(64);
    std::fs::create_dir(root.join(&incomplete)).unwrap();
    let reader = Reader::open(&root, "agent", "deployment").unwrap();
    let first = reader.inventory(None, 1).unwrap();
    assert_eq!(first.entries.len(), 1);
    assert_eq!(first.entries[0].key, incomplete);
    assert!(first.entries[0].error.is_some());
    let second = reader.inventory(first.next.as_deref(), 2).unwrap();
    assert_eq!(second.entries.len(), 2);
    assert!(second.next.is_none());
    assert!(reader.inventory(None, 0).is_err());
    assert!(reader.inventory(Some("../"), 1).is_err());
}
#[test]
fn archive_published_before_partial_compaction_is_readable_and_replay_safe() {
    let root = root("partial-archive");
    let mut journal = Journal::open(&root, "agent", "deployment", 1).unwrap();
    let prepared = journal.prepare(binding("original"), "{}".into()).unwrap();
    let receipt = journal
        .recover(&prepared.request, &root, |_| Ok(()))
        .unwrap();
    let reader = journal.reader().unwrap();
    let entry = reader.inventory(None, 1).unwrap().entries.remove(0);
    let bytes = serde_json::to_vec(&receipt).unwrap();
    std::fs::write(root.join(&entry.key).join("archive.json"), &bytes).unwrap();
    std::fs::remove_file(root.join(&entry.key).join("0000.json")).unwrap();
    std::fs::remove_file(root.join(&entry.key).join("assignment.json")).unwrap();
    assert_eq!(reader.status(&receipt.request).unwrap(), receipt);
    assert_eq!(
        journal.prepare(binding("original"), "{}".into()).unwrap(),
        receipt
    );
    journal
        .archive(&receipt.request, &lo_executor::digest(&bytes))
        .unwrap();
    assert!(!root.join(&entry.key).join("0001.json").exists());
    journal
        .prepare(binding("replacement"), "{}".into())
        .unwrap();
}
#[test]
fn cleaned_outcome_prefix_is_archivable_without_final_summary() {
    use lo_executor::native_journal::{Event, Phase, Receipt};
    let root = root("cleaned-prefix");
    let mut journal = Journal::open(&root, "agent", "deployment", 1).unwrap();
    let prepared = journal.prepare(binding("cleaned"), "{}".into()).unwrap();
    let entry = journal
        .reader()
        .unwrap()
        .inventory(None, 1)
        .unwrap()
        .entries
        .remove(0);
    let mut receipt: Receipt = prepared;
    for phase in [
        Phase::LaunchIntent,
        Phase::ScopeRegistered,
        Phase::ScopeClosed,
        Phase::OutcomeRecorded,
        Phase::Cleaned,
    ] {
        receipt.phase = phase;
        match phase {
            Phase::ScopeRegistered => receipt.snapshot = Some("retained-host-snapshot".into()),
            Phase::ScopeClosed => receipt.closed = true,
            Phase::OutcomeRecorded => receipt.result = Some(Ok("{}".into())),
            Phase::Cleaned => receipt.cleaned = true,
            _ => {}
        }
        receipt.events.push(Event {
            sequence: receipt.events.len() as u64 + 1,
            observed_at: 1,
            phase,
            code: None,
        });
        std::fs::write(
            root.join(&entry.key)
                .join(format!("{:04}.json", receipt.events.len() - 1)),
            serde_json::to_vec(&receipt).unwrap(),
        )
        .unwrap();
    }
    drop(journal);
    let mut journal = Journal::open(&root, "agent", "deployment", 1).unwrap();
    let status = journal.status(&receipt.request).unwrap();
    journal
        .archive(
            &status.request,
            &lo_executor::digest(&serde_json::to_vec(&status).unwrap()),
        )
        .unwrap();
    assert_eq!(journal.status(&receipt.request).unwrap(), receipt);
}
#[test]
fn inventory_and_status_remain_readable_during_compaction() {
    let root = root("concurrent-archive");
    let mut journal = Journal::open(&root, "agent", "deployment", 32).unwrap();
    let mut receipts = Vec::new();
    for n in 0..20 {
        let request = journal
            .prepare(binding(&format!("request-{n}")), "{}".into())
            .unwrap()
            .request;
        receipts.push(journal.recover(&request, &root, |_| Ok(())).unwrap());
    }
    let reader = journal.reader().unwrap();
    let start = std::sync::Arc::new(std::sync::Barrier::new(2));
    let begin = start.clone();
    let requests: Vec<_> = receipts.iter().map(|r| r.request.clone()).collect();
    let reads = std::thread::spawn(move || {
        begin.wait();
        for _ in 0..20 {
            let page = reader.inventory(None, 32).unwrap();
            assert_eq!(page.entries.len(), 20);
            for entry in page.entries {
                assert!(entry.error.is_none(), "{entry:?}");
                assert!(entry.request.is_some());
            }
            for request in &requests {
                assert!(reader.status(request).unwrap().cleaned);
            }
        }
    });
    start.wait();
    for receipt in receipts {
        journal
            .archive(
                &receipt.request,
                &lo_executor::digest(&serde_json::to_vec(&receipt).unwrap()),
            )
            .unwrap();
    }
    reads.join().unwrap();
}
