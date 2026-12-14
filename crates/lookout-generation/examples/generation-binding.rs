//! Verify the generated WIT against the maintained binding and print its pin.
#![forbid(unsafe_code)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let binding = lo_mcp_wit::Binding::compile(include_bytes!(
        "../../lookout-generation-component/binding.json"
    ))?;
    let expected = format!(
        "{}\nworld generation {{ import v-generation-propose; export v-generation-propose; }}\n",
        binding.wit()
    );
    if expected != include_str!("../../lookout-generation-component/wit/bridge.wit") {
        return Err("generation_binding_drift".into());
    }
    println!("{}", binding.pin());
    Ok(())
}
