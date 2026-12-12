//! Private local socket for the independent client holder. The process never
//! accepts a key path or a role selection from its caller.
use super::{Challenge, LIMIT, control, evidence, public_key};
use crate::{
    Result,
    config::{private_directory, private_read},
    native::files,
};
use serde::Deserialize;
use std::{
    fs::{self, File, Permissions},
    io::{self, Read, Write},
    os::unix::{
        fs::{FileTypeExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    time::Duration,
};

#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    PublicKey {},
    Enroll {
        challenge: String,
        #[serde(default)]
        source_event: bool,
    },
    Renew {
        challenge: String,
        dossier: String,
        #[serde(default)]
        source_event: bool,
    },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Inquiry {
    Custody(Request),
    Grant(control::Request),
}

fn command(directory: &Path, request: Request) -> Result<Vec<u8>> {
    let (challenge, dossier, source_event) = match request {
        Request::PublicKey {} => return Ok(public_key(directory)?.into_bytes()),
        Request::Enroll {
            challenge,
            source_event,
        } => (challenge, None, source_event),
        Request::Renew {
            challenge,
            dossier,
            source_event,
        } => (challenge, Some(dossier), source_event),
    };
    let assignment: super::Assignment =
        files::decode(&private_read(&directory.join("assignment.json"))?)?;
    match &assignment.custody {
        super::Custody::Client { scalar_file, .. }
            if scalar_file == &directory.join("appkey.scalar") => {}
        _ => return Err("client agent requires its own appointed private key".into()),
    }
    let assignment = if source_event {
        super::routes::client_source(directory, &assignment)?
    } else {
        if assignment
            .slot
            .validate(&assignment.tenant, super::Role::Client)?
            != super::Route::Alerts
        {
            return Err("alert slot required".into());
        }
        assignment
    };
    let renewal = dossier.is_some();
    evidence(&assignment, Challenge { challenge, dossier }, renewal)
}

fn bounded(mut stream: impl Read) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    stream
        .by_ref()
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > LIMIT {
        return Err("bounded holder request exceeded".into());
    }
    Ok(raw)
}

fn deadline(stream: &UnixStream) -> io::Result<()> {
    let timeout = Some(Duration::from_secs(3));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)
}

pub(super) fn serve(directory: &Path) -> Result<()> {
    private_directory(directory)?;
    let address = directory.join("holder.sock");
    public_key(directory)?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .mode(0o600)
        .write(true)
        .open(directory.join("agent.lock"))?;
    lock.try_lock()?;
    let browser = super::browser::start(directory)?;
    if address.try_exists()? {
        if !fs::symlink_metadata(&address)?.file_type().is_socket() {
            return Err("invalid holder socket path".into());
        }
        fs::remove_file(&address)?;
    }
    let listener = UnixListener::bind(&address)?;
    fs::set_permissions(&address, Permissions::from_mode(0o600))?;
    for connection in listener.incoming() {
        let mut stream = connection?;
        deadline(&stream)?;
        let answer = bounded(&stream).and_then(|bytes| match files::decode(&bytes)? {
            Inquiry::Custody(request) => command(directory, request),
            Inquiry::Grant(request) => control::query(browser.as_ref(), request),
        });
        match answer {
            Ok(bytes) => {
                let _ = stream.write_all(&[0]);
                let _ = stream.write_all(&bytes);
            }
            Err(_) => {
                let _ = stream.write_all(&[1]);
            }
        }
    }
    Ok(())
}

pub(super) fn query(directory: &Path) -> Result<()> {
    private_directory(directory)?;
    let mut stream = UnixStream::connect(directory.join("holder.sock"))?;
    deadline(&stream)?;
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    stream.write_all(&bounded(io::stdin().lock())?)?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let answer = bounded(stream)?;
    let Some((0, public)) = answer.split_first() else {
        return Err("client holder rejected inquiry".into());
    };
    io::stdout().lock().write_all(public)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lookout_api::site_browser::HolderRequest;

    #[test]
    fn grant_management_is_exclusive_to_the_private_holder_socket() {
        for wire in [
            br#"{"method":"grant_receipt","scope":"alerts","session_ref":"s","interaction_ref":"i"}"#.as_slice(),
            br#"{"method":"revoke","scope":"source","session_ref":"s","interaction_ref":"i","expected_grant_ref":"g"}"#,
        ] {
            assert!(matches!(files::decode(wire), Ok(Inquiry::Grant(_))));
            assert!(files::decode::<HolderRequest>(wire).is_err());
        }
        for wire in [
            br#"{"method":"revoke","scope":"source","session_ref":"s","interaction_ref":"i"}"#.as_slice(),
            br#"{"method":"grant_receipt","scope":"other","session_ref":"s","interaction_ref":"i"}"#,
            br#"{"method":"public_key","scope":"alerts"}"#,
            br#"{"session":"s","operation":"revoke"}"#,
        ] {
            assert!(files::decode::<Inquiry>(wire).is_err());
            assert!(files::decode::<HolderRequest>(wire).is_err());
        }
        assert!(matches!(
            files::decode(br#"{"method":"public_key"}"#),
            Ok(Inquiry::Custody(Request::PublicKey {}))
        ));
    }
}
