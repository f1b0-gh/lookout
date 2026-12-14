//! Prepare public input for lo-hsm wic-keyset-apply from an independent parent and holder point.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use lo_appkey::{Binding, KeySet, Purpose};
use lo_did::Did;
use std::{
    error::Error,
    io::{self, Read},
};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [parent, from, until] = args.as_slice() else {
        return Err("expected DID FROM UNTIL and an uncompressed SEC1 point on stdin".into());
    };
    let parent: Did = parent.parse()?;
    let mut point = Vec::new();
    io::stdin().take(98).read_to_end(&mut point)?;
    let binding = Binding::es384(
        parent.aid(),
        Purpose::Application,
        b"hsig-lo-http-v1:gnap.gnappy.org",
        0,
        from.parse()?,
        until.parse()?,
        point
            .try_into()
            .map_err(|_| "expected a 97-byte uncompressed SEC1 point")?,
    )?;
    let mut keys = KeySet::new(parent.aid());
    keys.grant(binding.clone())?;
    println!(
        "{}",
        serde_json::json!({
            "key_id": lo_sig_appkey::key_id(&binding),
            "binding": URL_SAFE_NO_PAD.encode(binding.encode()),
            "keyset": URL_SAFE_NO_PAD.encode(keys.encode()),
        })
    );
    Ok(())
}
