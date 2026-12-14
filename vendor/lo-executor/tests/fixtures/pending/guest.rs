//! Test-only suspended computation for launcher-death qualification.
#![deny(unsafe_code)]

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod component {
    wit_bindgen::generate!({ inline: "
        package lo:executor-pending;
        world pending {
            export evaluate: async func(input: string) -> result<string, string>;
        }
    " });
    struct Pending;
    impl Guest for Pending {
        async fn evaluate(_input: String) -> Result<String, String> {
            std::future::pending().await
        }
    }
    export!(Pending);
}
