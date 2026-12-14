//! Test-only computation. No provider, credentials or external capabilities.
#![deny(unsafe_code)]

// The generated canonical ABI glue requires unsafe code, as does the existing
// WASI fixture. Domain logic below uses safe Rust only.
#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod component {
    wit_bindgen::generate!({ inline: "
        package lo:executor-append-check;
        world append-check {
            export check: async func(input: string) -> result<string, string>;
        }
    " });
    struct AppendCheck;
    impl Guest for AppendCheck {
        async fn check(input: String) -> Result<String, String> {
            if input == r#"{"text":"committed"}"# {
                Ok(r#"{}"#.into())
            } else {
                Err("unexpected_minimized_input".into())
            }
        }
    }
    export!(AppendCheck);
}
