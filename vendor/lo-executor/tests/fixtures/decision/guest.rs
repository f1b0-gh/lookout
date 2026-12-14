//! Test-only computation. No provider, credentials or external capabilities.
#![deny(unsafe_code)]

// The generated canonical ABI glue requires unsafe code, as does the existing
// WASI fixture. Domain logic below uses safe Rust only.
#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod component {
    wit_bindgen::generate!({ inline: "
        package lo:executor-decision;
        world decision {
            export evaluate: async func(input: string) -> result<string, string>;
        }
    " });
    struct Decision;
    impl Guest for Decision {
        async fn evaluate(input: String) -> Result<String, String> {
            if input == r#"{"incident":true}"# {
                Ok(r#"{"decision":"disable"}"#.into())
            } else {
                Err("unexpected_minimized_input".into())
            }
        }
    }
    export!(Decision);
}
