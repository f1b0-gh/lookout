//! Test-only typed computation. No provider, credentials or networking.
#![deny(unsafe_code)]
#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod component {
    include!("bindings.rs");
    struct Calculator;
    impl api::Guest for Calculator {
        async fn invoke(input: api::VInput) -> Result<api::Response, api::BridgeError> {
            #[cfg(feature = "oversized")]
            if input.v_kind == 0 {
                return Ok(api::Response {
                    content: vec!["x".repeat(1024 * 1024)],
                    structured: 42,
                });
            }
            match input.v_kind {
                0 => Ok(api::Response {
                    content: vec!["computed".into()],
                    structured: input.v_left + input.v_right,
                }),
                1 => Err(api::BridgeError::Tool(api::ToolFailure {
                    content: vec!["tool failed".into()],
                    structured: Some(0),
                })),
                2 => Err(api::BridgeError::Protocol(api::ProtocolFailure {
                    code: -32602,
                    message: "bad call".into(),
                })),
                3 => panic!("fixture trap"),
                4 => Err(api::BridgeError::Cancelled),
                5 => Err(api::BridgeError::Unknown),
                _ => Err(api::BridgeError::UnsupportedResult),
            }
        }
    }
    export!(Calculator);
}
