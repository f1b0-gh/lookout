//! Real MCP tool import fixture. No network or credential capability.
#![deny(unsafe_code)]
#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod component {
    include!("bindings.rs");
    struct Proxy;
    impl api::Guest for Proxy {
        async fn invoke(input: api::VInput) -> Result<api::Response, api::BridgeError> {
            match upstream::invoke(upstream::VInput {
                v_tenant: input.v_tenant, v_record: input.v_record,
                v_text: input.v_text, v_invocationid: input.v_invocationid,
            }).await {
                Ok(v) => Ok(api::Response { content: v.content, structured: api::VOutput{v_index:v.structured.v_index} }),
                Err(upstream::BridgeError::Protocol(v)) => Err(api::BridgeError::Protocol(api::ProtocolFailure { code: v.code, message: v.message })),
                Err(upstream::BridgeError::Tool(v)) => Err(api::BridgeError::Tool(api::ToolFailure { content: v.content, structured: v.structured.map(|v|api::VOutput{v_index:v.v_index}) })),
                Err(upstream::BridgeError::Trap(v)) => Err(api::BridgeError::Trap(v)),
                Err(upstream::BridgeError::Cancelled) => Err(api::BridgeError::Cancelled),
                Err(upstream::BridgeError::Unknown) => Err(api::BridgeError::Unknown),
                Err(upstream::BridgeError::UnsupportedResult) => Err(api::BridgeError::UnsupportedResult),
            }
        }
    }
    export!(Proxy);
}
