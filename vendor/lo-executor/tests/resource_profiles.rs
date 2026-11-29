#![cfg(target_os = "linux")]
use lo_executor::{
    resources::{Mapping, Profile},
    supervisor::Supervisor,
};
use lo_promise::execution::Resources;

fn reservation() -> Resources {
    Resources {
        slots: 1,
        cpu: 1,
        memory: 64,
        io: 0,
        staging: 5,
    }
}
fn mapping() -> Mapping {
    Mapping {
        cpu_quota_per_unit_us: 10_000,
        cpu_period_us: 100_000,
        memory_bytes_per_unit: 1024 * 1024,
    }
}

#[test]
fn profile_pins_mapping_and_refuses_unenforced_requirements() {
    let profile = Profile::new("native-small", reservation(), mapping()).unwrap();
    assert_eq!(profile.reserved(), reservation());
    assert_eq!(profile.limits().unwrap().memory_bytes, 64 * 1024 * 1024);
    assert_eq!(profile.limits().unwrap().cpu_quota_us, 10_000);
    let mut different = mapping();
    different.cpu_quota_per_unit_us = 20_000;
    assert_ne!(
        profile.pin().unwrap(),
        Profile::new("native-small", reservation(), different)
            .unwrap()
            .pin()
            .unwrap()
    );
    let mut unsupported = reservation();
    unsupported.io = 1;
    assert!(Profile::new("native-small", unsupported, mapping()).is_err());
    let mut overflow = mapping();
    overflow.memory_bytes_per_unit = u64::MAX;
    assert!(Profile::new("native-small", reservation(), overflow).is_err());
    let mut malformed = serde_json::to_value(&profile).unwrap();
    malformed["mapping"]["cpu_period_us"] = 0.into();
    let malformed: Profile = serde_json::from_value(malformed).unwrap();
    assert!(malformed.limits().is_err());
}

#[test]
#[ignore = "requires delegated cpu and memory controllers"]
fn qualified_resource_limits_apply_before_launch_and_constrain_real_work() {
    use std::{
        path::{Path, PathBuf},
        time::{Duration, Instant},
    };
    let root = PathBuf::from(std::env::var_os("LO_EXECUTOR_CGROUP_ROOT").expect("delegated root"));
    let helper = Path::new(env!("CARGO_BIN_EXE_lo-executor-worker"));
    let profile = Profile::new("native-small", reservation(), mapping()).unwrap();
    let mut cpu = Supervisor::new(&root).unwrap();
    cpu.apply_limits(&profile.limits().unwrap()).unwrap();
    assert_eq!(
        std::fs::read_to_string(cpu.path().join("cpu.max"))
            .unwrap()
            .trim(),
        "10000 100000"
    );
    assert_eq!(
        std::fs::read_to_string(cpu.path().join("memory.max"))
            .unwrap()
            .trim(),
        "67108864"
    );
    cpu.spawn(
        helper,
        Path::new("/usr/bin/python3"),
        &["-c".into(), "while True: pass".into()],
    )
    .unwrap();
    assert!(cpu.apply_limits(&profile.limits().unwrap()).is_err());
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let measured = cpu.resource_usage().unwrap();
        if measured.cpu_throttled_periods > 0 {
            assert!(measured.cpu_usage_us > 0);
            break;
        }
        assert!(
            Instant::now() < until,
            "CPU quota must throttle real computation"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    // Independent leaves retain their own limits while the first remains live.
    let mut memory = Supervisor::new(&root).unwrap();
    memory.apply_limits(&profile.limits().unwrap()).unwrap();
    memory
        .spawn(
            helper,
            Path::new("/usr/bin/python3"),
            &["-c".into(), "x = b'x' * (256 * 1024 * 1024)".into()],
        )
        .unwrap();
    let until = Instant::now() + Duration::from_secs(8);
    loop {
        if memory.resource_usage().unwrap().memory_oom_kills > 0 {
            break;
        }
        assert!(
            Instant::now() < until,
            "memory limit must stop oversized allocation"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    memory.terminate(Duration::from_secs(2)).unwrap();
    cpu.terminate(Duration::from_secs(2)).unwrap();
}

#[test]
#[ignore = "requires delegated cgroup root without resource controllers enabled"]
fn qualified_missing_controllers_refuse_limits_before_spawn() {
    let root = std::path::PathBuf::from(
        std::env::var_os("LO_EXECUTOR_CGROUP_ROOT").expect("delegated root"),
    );
    let mut scope = Supervisor::new(&root).unwrap();
    let profile = Profile::new("native-small", reservation(), mapping()).unwrap();
    assert!(scope.apply_limits(&profile.limits().unwrap()).is_err());
    assert!(
        scope
            .spawn(
                std::path::Path::new(env!("CARGO_BIN_EXE_lo-executor-worker")),
                std::path::Path::new("/bin/true"),
                &[]
            )
            .is_err(),
        "partial configuration must poison launch in this scope"
    );
    assert_eq!(
        std::fs::read_to_string(scope.path().join("cgroup.procs"))
            .unwrap()
            .trim(),
        ""
    );
}

#[test]
fn io_profile_pins_device_and_unit_mapping_without_changing_v1_encoding() {
    use lo_executor::resources::{Device, IoMapping};
    let old = Profile::new("old", reservation(), mapping()).unwrap();
    let old_wire = serde_json::to_value(&old).unwrap();
    assert!(old_wire.get("io").is_none());
    let mut reserved = reservation();
    reserved.io = 2;
    let io = IoMapping {
        device: Device {
            major: 252,
            minor: 1,
        },
        read_bytes_per_unit: 1024,
        write_bytes_per_unit: 2048,
        read_ops_per_unit: 10,
        write_ops_per_unit: 20,
    };
    let profile = Profile::new_with_io("disk", reserved, mapping(), io.clone()).unwrap();
    let limits = profile.limits().unwrap();
    assert_eq!(limits.io.as_ref().unwrap().read_bytes_per_second, 2048);
    assert_eq!(limits.io.as_ref().unwrap().write_ops_per_second, 40);
    let encoded = serde_json::to_vec(&profile).unwrap();
    assert_eq!(
        serde_json::from_slice::<Profile>(&encoded).unwrap(),
        profile
    );
    let mut other = io.clone();
    other.device.minor = 2;
    assert_ne!(
        profile.pin().unwrap(),
        Profile::new_with_io("disk", reserved, mapping(), other)
            .unwrap()
            .pin()
            .unwrap()
    );
    let mut overflow = io.clone();
    overflow.write_bytes_per_unit = u64::MAX;
    assert!(Profile::new_with_io("disk", reserved, mapping(), overflow).is_err());
    assert!(Profile::new_with_io("disk", reservation(), mapping(), io).is_err());
    let mut malformed = serde_json::to_value(&profile).unwrap();
    malformed["format"] = 1.into();
    assert!(serde_json::from_value::<Profile>(malformed)
        .unwrap()
        .limits()
        .is_err());
}

fn disk_profile() -> Profile {
    use lo_executor::resources::{Device, IoMapping};
    use std::os::unix::fs::MetadataExt;
    let dev = std::fs::metadata(std::env::temp_dir()).unwrap().dev();
    let mut reserved = reservation();
    reserved.io = 1;
    let mut cpu = mapping();
    cpu.cpu_quota_per_unit_us = 100_000;
    Profile::new_with_io(
        "disk-qualified",
        reserved,
        cpu,
        IoMapping {
            device: Device {
                major: rustix::fs::major(dev),
                minor: rustix::fs::minor(dev),
            },
            read_bytes_per_unit: 1024 * 1024,
            write_bytes_per_unit: 1024 * 1024,
            read_ops_per_unit: 10000,
            write_ops_per_unit: 10000,
        },
    )
    .unwrap()
}

#[test]
#[ignore = "requires cpu/memory delegation with no io controller enabled"]
fn qualified_missing_io_controller_refuses_launch_after_cpu_memory_configuration() {
    let root = std::path::PathBuf::from(std::env::var_os("LO_EXECUTOR_CGROUP_ROOT").unwrap());
    let mut scope = Supervisor::new(&root).unwrap();
    assert!(!scope.path().join("io.max").exists());
    assert!(scope
        .apply_limits(&disk_profile().limits().unwrap())
        .is_err());
    assert_eq!(
        std::fs::read_to_string(scope.path().join("memory.max"))
            .unwrap()
            .trim(),
        "67108864"
    );
    assert!(scope
        .spawn(
            std::path::Path::new(env!("CARGO_BIN_EXE_lo-executor-worker")),
            std::path::Path::new("/bin/true"),
            &[]
        )
        .is_err());
    assert!(std::fs::read_to_string(scope.path().join("cgroup.procs"))
        .unwrap()
        .trim()
        .is_empty());
}

#[test]
#[ignore = "requires cpu/memory/io delegation and a direct-I/O-capable scratch filesystem"]
fn qualified_direct_io_rates_constrain_reads_and_writes() {
    use std::{
        path::{Path, PathBuf},
        time::{Duration, Instant},
    };
    let root = PathBuf::from(std::env::var_os("LO_EXECUTOR_CGROUP_ROOT").unwrap());
    let scratch = std::env::temp_dir().join(format!("io-qualification-{}", std::process::id()));
    std::fs::create_dir(&scratch).unwrap();
    let file = scratch.join("payload");
    let profile = disk_profile();
    let limits = profile.limits().unwrap();
    let device = limits.io.as_ref().unwrap().device;
    for (limited, reading) in [(false, false), (true, false), (true, true)] {
        let mut scope = Supervisor::new(&root).unwrap();
        if limited {
            scope.apply_limits(&limits).unwrap();
        }
        let args = if reading {
            vec![
                format!("if={}", file.display()),
                "of=/dev/null".into(),
                "iflag=direct".into(),
                "bs=1M".into(),
                "count=4".into(),
                "status=none".into(),
            ]
        } else {
            vec![
                "if=/dev/zero".into(),
                format!("of={}", file.display()),
                "oflag=direct".into(),
                "bs=1M".into(),
                "count=4".into(),
                "status=none".into(),
            ]
        };
        let args: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
        let started = Instant::now();
        let child = scope
            .spawn(
                Path::new(env!("CARGO_BIN_EXE_lo-executor-worker")),
                Path::new("/usr/bin/dd"),
                &args,
            )
            .unwrap();
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "direct I/O did not complete within its test bound"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let elapsed = started.elapsed();
        let usage = scope.io_usage(device).unwrap();
        println!("device={device} limited={limited} reading={reading} elapsed={elapsed:?} usage={usage:?}");
        if limited {
            assert!(
                elapsed >= Duration::from_secs(2),
                "4MiB at 1MiB/s must be throttled despite short bursts"
            );
            assert!(
                if reading {
                    usage.read_bytes
                } else {
                    usage.written_bytes
                } >= 4 * 1024 * 1024
            );
        }
        scope.terminate(Duration::from_secs(2)).unwrap();
    }
    std::fs::remove_file(file).unwrap();
    std::fs::remove_dir(scratch).unwrap();
}

#[test]
fn task_profile_requires_a_pinned_finite_limit() {
    let legacy = Profile::new("tasks", reservation(), mapping()).unwrap();
    let mut wire = serde_json::to_value(&legacy).unwrap();
    wire["format"] = 3.into();
    wire["tasks"] = 3.into();
    let decoded: Result<Profile, _> = serde_json::from_value(wire.clone());
    assert!(
        decoded.is_ok(),
        "version 3 must accept an explicit task limit: {decoded:?}"
    );
    let profile = decoded.unwrap();
    assert!(
        profile.limits().is_ok(),
        "version 3 must validate task limits"
    );
    assert_eq!(serde_json::to_value(&profile).unwrap(), wire);
    assert_ne!(legacy.pin().unwrap(), profile.pin().unwrap());
}

// Exact legacy bytes and pins protect previously persisted profile bindings.
#[test]
fn task_profiles_preserve_legacy_bindings_and_pin_each_finite_count() {
    const V1: &str = r#"{"format":1,"name":"legacy","reserved":{"slots":1,"cpu":1,"memory":64,"io":0,"staging":5},"mapping":{"cpu_quota_per_unit_us":10000,"cpu_period_us":100000,"memory_bytes_per_unit":1048576}}"#;
    const PIN1: &str = "1570a4920dd1a69c7540338f78215ef1429d7672ecabad68c467005b99588ad0";
    const V2: &str = r#"{"format":2,"name":"legacy","reserved":{"slots":1,"cpu":1,"memory":64,"io":2,"staging":5},"mapping":{"cpu_quota_per_unit_us":10000,"cpu_period_us":100000,"memory_bytes_per_unit":1048576},"io":{"device":{"major":252,"minor":1},"read_bytes_per_unit":1024,"write_bytes_per_unit":2048,"read_ops_per_unit":10,"write_ops_per_unit":20}}"#;
    const PIN2: &str = "0f9b80aab5779f9532eefce04aa294f4ab891ac8efa044cf0669591ff077df31";
    for (wire, pin) in [(V1, PIN1), (V2, PIN2)] {
        let old: Profile = serde_json::from_str(wire).unwrap();
        assert_eq!(serde_json::to_string(&old).unwrap(), wire);
        assert_eq!(old.pin().unwrap(), pin);
        assert_eq!(old.limits().unwrap().tasks, None);
        for count in [1, 3, i64::MAX as u64] {
            let bounded = old.clone().with_task_limit(count).unwrap();
            let limits = bounded.limits().unwrap();
            assert_eq!(limits.tasks.unwrap().get(), count);
            assert_eq!(limits.io, old.limits().unwrap().io);
            assert_eq!(bounded.reserved(), old.reserved());
            assert_ne!(bounded.pin().unwrap(), pin);
            let encoded = serde_json::to_value(&bounded).unwrap();
            assert_eq!(encoded["format"], 3);
            assert_eq!(encoded["tasks"], count);
            let decoded: Profile = serde_json::from_value(encoded).unwrap();
            assert_eq!(decoded.pin().unwrap(), bounded.pin().unwrap());
        }
        assert_ne!(
            old.clone().with_task_limit(2).unwrap().pin().unwrap(),
            old.clone().with_task_limit(3).unwrap().pin().unwrap()
        );
        for bad in [0, i64::MAX as u64 + 1, u64::MAX] {
            assert!(old.clone().with_task_limit(bad).is_err());
        }
        let valid = old.with_task_limit(3).unwrap();
        let encoded = serde_json::to_value(&valid).unwrap();
        for (field, value) in [
            ("format", serde_json::json!(1)),
            ("format", serde_json::json!(2)),
            ("format", serde_json::json!(4)),
            ("tasks", serde_json::json!(null)),
            ("tasks", serde_json::json!(0)),
            ("tasks", serde_json::json!(-1)),
            ("tasks", serde_json::json!(i64::MAX as u64 + 1)),
            ("tasks", serde_json::json!("max")),
        ] {
            let mut bad = encoded.clone();
            bad[field] = value;
            if let Ok(parsed) = serde_json::from_value::<Profile>(bad) {
                assert!(parsed.limits().is_err());
                assert!(parsed.pin().is_err());
                assert!(parsed.with_task_limit(3).is_err());
            }
        }
        let mut missing = encoded;
        missing.as_object_mut().unwrap().remove("tasks");
        let missing: Profile = serde_json::from_value(missing).unwrap();
        assert!(missing.limits().is_err());
    }
}

#[test]
fn task_profile_cannot_hide_invalid_io_or_original_mapping() {
    let valid = Profile::new("tasks", reservation(), mapping()).unwrap();
    let mut malformed = serde_json::to_value(&valid).unwrap();
    malformed["mapping"]["cpu_period_us"] = 0.into();
    let malformed: Profile = serde_json::from_value(malformed).unwrap();
    assert!(malformed.with_task_limit(3).is_err());
    let mut malformed = serde_json::to_value(valid.with_task_limit(3).unwrap()).unwrap();
    malformed["reserved"]["io"] = 1.into();
    let malformed: Profile = serde_json::from_value(malformed).unwrap();
    assert!(malformed.limits().is_err());
    assert!(malformed.pin().is_err());
}
