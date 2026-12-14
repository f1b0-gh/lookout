//! Test-only real async component import and export.
#![deny(unsafe_code)]
#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod component {
    include!("bindings.rs");
    struct Proxy;
    impl api::Guest for Proxy {
        async fn invoke(input: api::VInput) -> Result<api::Response, api::BridgeError> {
            // Deliberately require constructor, borrow and drop of an unapproved resource.
            let ticket = resource_host::Ticket::new();
            let _ = ticket.read();
            drop(ticket);
            // kind 6 deliberately exhausts the host-call ceiling.
            let count = if input.v_kind == 6 { 33 } else { 1 };
            let mut last = None;
            for _ in 0..count {
                last = Some(upstream::invoke(upstream::VInput {
                    v_kind: input.v_kind,
                    v_left: input.v_left,
                    v_right: input.v_right,
                }).await);
            }
            match last.unwrap() {
                Ok(v) => Ok(api::Response { content: v.content, structured: v.structured }),
                Err(upstream::BridgeError::Protocol(v)) => Err(api::BridgeError::Protocol(api::ProtocolFailure { code: v.code, message: v.message })),
                Err(upstream::BridgeError::Tool(v)) => Err(api::BridgeError::Tool(api::ToolFailure { content: v.content, structured: v.structured })),
                Err(upstream::BridgeError::Trap(v)) => Err(api::BridgeError::Trap(v)),
                Err(upstream::BridgeError::Cancelled) => Err(api::BridgeError::Cancelled),
                Err(upstream::BridgeError::Unknown) => Err(api::BridgeError::Unknown),
                Err(upstream::BridgeError::UnsupportedResult) => Err(api::BridgeError::UnsupportedResult),
            }
        }
    }
    export!(Proxy);
}
