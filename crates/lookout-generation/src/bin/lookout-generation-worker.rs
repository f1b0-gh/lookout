//! Maintained deployment entry point for the existing generic LO isolated worker.
#![forbid(unsafe_code)]
fn main() -> Result<(), String> {
    lo_executor::worker::main()
}
