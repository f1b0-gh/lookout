//! Resource selection is explicit and independent of engine deployment.
use lo_executor::{digest, runtime::Profile, ComponentProfile, Descriptor, Package};
use std::time::Duration;

fn descriptor(bytes: &[u8]) -> Descriptor {
    Descriptor {
        format: 1,
        component: digest(bytes),
        actions: [("analyze".into(), "analyze".into())].into(),
    }
}

// The guest returns a selected number of NUL bytes, exercising JSON expansion
// in worker tests without requiring a separately built Rust fixture.
fn component(output: usize, error: bool) -> Vec<u8> {
    format!(
        r#"(component
        (core module $memory (memory (export "memory") 5)
            (func (export "realloc") (param i32 i32 i32 i32) (result i32) i32.const 196608))
        (core instance $memory (instantiate $memory))
        (core func $return (canon task.return (result (result string (error string)))
            (memory (core memory $memory "memory"))))
        (core module $guest
            (import "host" "return" (func $return (param i32 i32 i32)))
            (func (export "analyze") (param i32 i32) (result i32)
                i32.const {} i32.const 0 i32.const {output} call $return i32.const 0)
            (func (export "callback") (param i32 i32 i32) (result i32) i32.const 0))
        (core instance $guest (instantiate $guest
            (with "host" (instance (export "return" (func $return))))))
        (func $analyze async (param "input" string) (result (result string (error string)))
            (canon lift (core func $guest "analyze") async
                (callback (core func $guest "callback"))
                (memory (core memory $memory "memory"))
                (realloc (core func $memory "realloc"))))
        (export "analyze" (func $analyze)))"#,
        u8::from(error)
    )
    .into_bytes()
}

fn admit(bytes: &[u8], profile: ComponentProfile) -> Package {
    let descriptor = descriptor(bytes);
    Package::admit_with_component_profile(
        bytes,
        descriptor.clone(),
        &descriptor.pin().unwrap(),
        Profile::Local,
        profile,
    )
    .unwrap()
}

#[test]
fn profile_names_are_closed_and_defaults_retain_standard_budgets() {
    assert_eq!(ComponentProfile::default(), ComponentProfile::StandardV1);
    for (profile, name, component, input, output, fuel, wire, seconds) in [
        (
            ComponentProfile::StandardV1,
            "standard-v1",
            2_097_152,
            8192,
            4096,
            5_000_000,
            65_536,
            4,
        ),
        (
            ComponentProfile::BoundedAnalysisV1,
            "bounded-analysis-v1",
            4_194_304,
            65_536,
            131_072,
            50_000_000,
            1_048_576,
            30,
        ),
    ] {
        assert_eq!(profile.name(), name);
        assert_eq!(profile.component_bytes(), component);
        assert_eq!(profile.input_bytes(), input);
        assert_eq!(profile.output_bytes(), output);
        assert_eq!(profile.fuel(), fuel);
        assert_eq!(profile.wire_bytes(), wire);
        assert_eq!(profile.timeout(), Duration::from_secs(seconds));
        assert_eq!(serde_json::to_value(profile).unwrap(), name);
        assert_eq!(
            serde_json::from_value::<ComponentProfile>(name.into()).unwrap(),
            profile
        );
    }
    for name in ["analysis", "bounded-analysis-v2", "StandardV1", ""] {
        assert!(serde_json::from_value::<ComponentProfile>(name.into()).is_err());
    }
    let bytes = component(0, false);
    let descriptor = descriptor(&bytes);
    let pin = descriptor.pin().unwrap();
    assert!(Package::admit(&bytes, descriptor.clone(), &pin)
        .unwrap()
        .component_profile()
        .is_standard());
    assert!(
        Package::admit_with_profile(&bytes, descriptor, &pin, Profile::OuterSandbox)
            .unwrap()
            .component_profile()
            .is_standard()
    );
}

#[test]
fn admitted_profile_bounds_inputs_before_guest_execution() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let bytes = component(2, false);
    for (profile, limit) in [
        (ComponentProfile::StandardV1, 8192),
        (ComponentProfile::BoundedAnalysisV1, 65_536),
    ] {
        let package = admit(&bytes, profile);
        assert_eq!(
            runtime.block_on(package.execute("analyze", "x".repeat(limit))),
            Ok("\0\0".into())
        );
        assert_eq!(
            runtime.block_on(package.execute("analyze", "x".repeat(limit + 1))),
            Err("input_budget".into())
        );
    }
}

#[test]
fn success_and_error_outputs_obey_selected_raw_byte_limits() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    for error in [false, true] {
        for size in [4096, 4097, 131_072, 131_073] {
            let bytes = component(size, error);
            for (profile, limit) in [
                (ComponentProfile::StandardV1, 4096),
                (ComponentProfile::BoundedAnalysisV1, 131_072),
            ] {
                let package = admit(&bytes, profile);
                let actual = runtime.block_on(package.execute("analyze", String::new()));
                let expected = if size > limit {
                    Err("output_budget".into())
                } else if error {
                    Err("\0".repeat(size))
                } else {
                    Ok("\0".repeat(size))
                };
                assert_eq!(actual, expected, "{profile:?}, {size}, error={error}");
            }
        }
    }
}

#[test]
fn component_admission_checks_exact_profile_limit_before_compilation() {
    for (profile, limit) in [
        (ComponentProfile::StandardV1, 2_097_152),
        (ComponentProfile::BoundedAnalysisV1, 4_194_304),
    ] {
        for size in [limit, limit + 1] {
            let bytes = vec![0; size];
            let descriptor = descriptor(&bytes);
            let result = Package::admit_with_component_profile(
                &bytes,
                descriptor.clone(),
                &descriptor.pin().unwrap(),
                Profile::Local,
                profile,
            );
            let error = result.err().unwrap();
            assert_eq!(error == "component_budget", size > limit);
        }
    }
}

#[cfg(unix)]
#[test]
fn explicit_process_limits_preserve_wire_cap_and_exchange_deadline() {
    use lo_executor::process::{run_command, run_command_with_limits};
    use std::process::Command;
    let command = || Command::new("/bin/cat");
    let payload = vec![42; 1_048_576];
    assert_eq!(
        run_command(command(), &payload, payload.len()),
        Err("worker_input_budget".into())
    );
    assert_eq!(
        run_command_with_limits(command(), &payload, payload.len(), Duration::from_secs(4))
            .unwrap(),
        payload
    );
    let missing = || Command::new("/lo-executor-missing-component-profile-test");
    for (limit, timeout) in [
        (1_048_577, Duration::from_secs(30)),
        (1024, Duration::from_secs(31)),
        (1024, Duration::ZERO),
    ] {
        assert!(run_command_with_limits(missing(), b"", limit, timeout).is_err());
    }
    let mut command = Command::new("/bin/sleep");
    command.arg("10");
    let start = std::time::Instant::now();
    assert_eq!(
        run_command_with_limits(command, b"", 128, Duration::from_millis(100)),
        Err("worker_deadline".into())
    );
    assert!(start.elapsed() >= Duration::from_millis(100));
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn actual_worker_refuses_unknown_and_mismatched_profile_before_component_read() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let descriptor = descriptor(b"unavailable component");
    let base = serde_json::json!({
        "descriptor": descriptor,
        "approved": descriptor.pin().unwrap(),
        "operation": {"kind": "Inspect"},
    });
    for (selected, requested) in [
        (None, Some("bounded-analysis-v1")),
        (Some("standard-v1"), Some("bounded-analysis-v1")),
        (Some("bounded-analysis-v1"), None),
        (Some("bounded-analysis-v1"), Some("unknown-v1")),
        (Some("unknown-v1"), None),
    ] {
        let mut request = base.clone();
        if let Some(profile) = requested {
            request["component_profile"] = profile.into();
        }
        let mut command = Command::new(env!("CARGO_BIN_EXE_lo-executor-worker"));
        command.args(["compute-external", "/lo-executor-missing-components"]);
        if let Some(profile) = selected {
            command.arg(profile);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let payload = serde_json::to_vec(&request).unwrap();
        // Unknown command-line profiles can exit before the caller writes.
        let _ = child.stdin.take().unwrap().write_all(&payload);
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(
            error.contains("worker_request_binding")
                || error.contains("unknown variant")
                || error.contains("component_profile_unknown"),
            "{error}"
        );
    }
}

#[test]
fn analysis_fuel_admits_more_work_but_still_stops_an_unbounded_guest() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let base = String::from_utf8(component(2, false)).unwrap();
    let finite = base.replace(
        "i32.const 0 i32.const 0 i32.const 2 call $return",
        "(local $remaining i32) i32.const 1000000 local.set $remaining
         (loop $again local.get $remaining i32.const 1 i32.sub local.tee $remaining br_if $again)
         i32.const 0 i32.const 0 i32.const 2 call $return",
    );
    assert_ne!(finite, base);
    let standard = admit(finite.as_bytes(), ComponentProfile::StandardV1);
    assert!(runtime
        .block_on(standard.execute("analyze", String::new()))
        .is_err());
    let analysis = admit(finite.as_bytes(), ComponentProfile::BoundedAnalysisV1);
    assert_eq!(
        runtime.block_on(analysis.execute("analyze", String::new())),
        Ok("\0\0".into())
    );
    let infinite = base.replace(
        "i32.const 0 i32.const 0 i32.const 2 call $return",
        "(loop $forever br $forever) i32.const 0 i32.const 0 i32.const 2 call $return",
    );
    assert_ne!(infinite, base);
    let analysis = admit(infinite.as_bytes(), ComponentProfile::BoundedAnalysisV1);
    assert!(runtime
        .block_on(analysis.execute("analyze", String::new()))
        .is_err());
}

#[cfg(unix)]
#[test]
fn analysis_process_wire_overflow_is_refused() {
    use lo_executor::process::run_command_with_limits;
    let mut command = std::process::Command::new("/bin/sh");
    command.args(["-c", "head -c 1048577 /dev/zero"]);
    assert_eq!(
        run_command_with_limits(command, b"", 1_048_576, Duration::from_secs(4)),
        Err("worker_output_budget".into())
    );
}

#[cfg(target_os = "linux")]
#[test]
fn selected_worker_profile_survives_isolated_ipc_and_large_escaped_output() {
    use std::{
        os::unix::fs::{DirBuilderExt, MetadataExt},
        path::{Path, PathBuf},
    };
    fn check_owned(path: &Path) {
        let metadata = std::fs::symlink_metadata(path).unwrap();
        assert!(
            metadata.file_type().is_dir(),
            "{} must not be a symlink",
            path.display()
        );
        assert_eq!(metadata.uid(), rustix::process::geteuid().as_raw());
    }
    fn create_owned(path: &Path) {
        match std::fs::DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(error) => panic!("{}: {error}", path.display()),
        }
        check_owned(path);
    }
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let parent = if let Some(path) = std::env::var_os("LO_EXECUTOR_COMPONENT_PROFILE_TMP") {
        let parent = PathBuf::from(path);
        check_owned(&parent);
        parent
    } else {
        create_owned(Path::new("/tmp/promise"));
        let parent = PathBuf::from("/tmp/promise/component-profiles");
        create_owned(&parent);
        parent
    };
    let scratch = Scratch(parent.join(format!(
            "executor-worker-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&scratch.0)
        .unwrap();
    check_owned(&scratch.0);
    let bytes = component(131_072, false);
    let descriptor = descriptor(&bytes);
    let approved = descriptor.pin().unwrap();
    std::fs::write(
        scratch.0.join(format!("{}.wasm", descriptor.component)),
        &bytes,
    )
    .unwrap();
    let worker = Path::new(env!("CARGO_BIN_EXE_lo-executor-worker"));
    let standard =
        lo_executor::WorkerPackage::admit(worker, &scratch.0, descriptor.clone(), &approved)
            .unwrap();
    assert_eq!(standard.component_profile(), ComponentProfile::StandardV1);
    assert_eq!(
        standard.execute("analyze", String::new()),
        Err("output_budget".into())
    );
    assert_eq!(
        standard.execute("analyze", "x".repeat(8193)),
        Err("worker_call_contract".into())
    );
    let analysis = lo_executor::WorkerPackage::admit_with_component_profile(
        worker,
        &scratch.0,
        descriptor,
        &approved,
        ComponentProfile::BoundedAnalysisV1,
    )
    .unwrap();
    assert_eq!(
        analysis.component_profile(),
        ComponentProfile::BoundedAnalysisV1
    );
    assert_eq!(
        analysis.execute("analyze", "\0".repeat(65_536)).unwrap(),
        "\0".repeat(131_072)
    );
    assert_eq!(
        analysis.execute("analyze", "x".repeat(65_537)),
        Err("worker_call_contract".into())
    );
}
