//! One local operator at a time. Never expose these commands over HTTP.
//! Only the process holding owner.lock may activate an assignment.
use super::*;
use serde_json::{Value, json};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::timeout,
};

const SOCKET: &str = "browser-admin.sock";
const MAX_COMMAND: usize = 32768;
// At most 8192 destinations. Each entry has a small slot and a u64 stream.
const MAX_REPLY: usize = 512 * 1024;
#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
enum Request {
    Plan {},
    #[cfg(feature = "grant-index")]
    ProvisionHome {
        slot: u16,
    },
    Status {
        subject: String,
    },
    Sync {},
    Rotate {
        subject: String,
        expected: String,
    },
    Revoke {
        subject: String,
        expected: String,
    },
    Restore {
        subject: String,
        expected: String,
    },
    Activate {
        ticket: String,
    },
}
fn destinations(homes: impl IntoIterator<Item = lo_gnap_db::SignerHome>) -> Vec<Value> {
    homes
        .into_iter()
        .map(|home| json!({"slot":home.slot(),"stream":home.stream()}))
        .collect()
}

pub(crate) async fn command(config: &Config) -> Result<()> {
    use std::io::Read;
    let mut bytes = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(MAX_COMMAND as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_COMMAND {
        return Err("browser operator command is too large".into());
    }
    let request: Request =
        serde_json::from_slice(&bytes).map_err(|_| "invalid browser operator command")?;
    private_directory(&config.state)?;
    match request {
        Request::Plan {} => {
            if config.capacity.homes.is_none() {
                return Err("no signer homes configured".into());
            }
            let material = Material::load(config)?;
            let roster = Roster::read(config, &material)?;
            roster.groups(config, &material)?;
            println!("{}", json!({"homes":destinations(homes::plan(&roster)?)}));
        }
        #[cfg(feature = "grant-index")]
        Request::ProvisionHome { slot } => {
            let material = Material::load(config)?;
            homes::provision(config, &material, slot).await?;
            println!("{}", json!({"provisioned":slot}));
        }
        _ => {
            let mut socket = UnixStream::connect(config.state.join(SOCKET)).await?;
            if !owned(&socket)? {
                return Err("wrong local operator socket owner".into());
            }
            socket.write_all(&bytes).await?;
            socket.shutdown().await?;
            let mut reply = Vec::new();
            socket
                .take(MAX_REPLY as u64 + 1)
                .read_to_end(&mut reply)
                .await?;
            if reply.len() > MAX_REPLY {
                return Err("oversized operator reply".into());
            }
            let response: Value = serde_json::from_slice(&reply)
                .map_err(|_| "operator outcome unknown, inspect status before any retry")?;
            println!("{response}");
            if response.get("ok").and_then(Value::as_bool) != Some(true) {
                return Err("operator command refused or unconfirmed".into());
            }
        }
    }
    Ok(())
}

fn owned(socket: &UnixStream) -> Result<bool> {
    Ok(socket.peer_cred()?.uid() == fs::metadata("/proc/self")?.uid())
}

pub(crate) struct Admin {
    listener: UnixListener,
    socket: std::path::PathBuf,
    pub(crate) hosts: BrowserHosts,
    auth: Arc<lookout_auth::BrowserAuth>,
    policy: lo_gnap_policy::SharedPolicy,
    roster: Roster,
    pending: Option<(String, Roster)>,
    config: Arc<Config>,
    material: Arc<Material>,
    root: [u8; 32],
    uncertain: bool,
}

fn root_hash(config: &Config) -> Result<[u8; 32]> {
    Ok(Sha256::digest(private_read(&config.state.join(DIRECTORY).join(INDEX))?).into())
}
impl Admin {
    pub(crate) async fn open(
        config: Arc<Config>,
        material: Arc<Material>,
        auth: Arc<lookout_auth::BrowserAuth>,
        policy: lo_gnap_policy::SharedPolicy,
        stores: &mut Stores,
    ) -> Result<Self> {
        let root = root_hash(&config)?;
        let roster = Roster::read(&config, &material)?;
        let groups = roster.groups(&config, &material)?;
        stores.ensure(&roster, &config, &material).await?;
        let users = owners(
            &config,
            &material,
            auth.clone(),
            policy.clone(),
            stores,
            groups,
        )?;
        let hosts = BrowserHosts::configured(
            lookout_access::Config {
                resource_origin: config.origin.clone(),
                resource: config.resource.clone(),
            },
            config.issuer.clone(),
            users,
            config.capacity.openings,
            config.capacity.ready_batch,
        )
        .await?;
        let socket = config.state.join(SOCKET);
        if socket.try_exists()? {
            let meta = fs::symlink_metadata(&socket)?;
            if !meta.file_type().is_socket() || meta.uid() != fs::metadata("/proc/self")?.uid() {
                return Err("invalid browser operator socket".into());
            }
            // Only a prior owner can have created a socket in this private
            // directory. The caller has already acquired the exclusive lock.
            fs::remove_file(&socket)?;
        }
        let listener = UnixListener::bind(&socket)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            listener,
            socket,
            hosts,
            auth,
            policy,
            roster,
            pending: None,
            config,
            material,
            root,
            uncertain: false,
        })
    }

    pub(crate) async fn accept(&self) -> std::io::Result<UnixStream> {
        self.listener.accept().await.map(|pair| pair.0)
    }

    pub(crate) async fn exchange(
        &mut self,
        mut stream: UnixStream,
        stores: &mut Stores,
    ) -> Result<()> {
        if !matches!(owned(&stream), Ok(true)) {
            return Ok(());
        }
        let mut bytes = Vec::new();
        let reply = match timeout(
            Duration::from_secs(5),
            (&mut stream)
                .take(MAX_COMMAND as u64 + 1)
                .read_to_end(&mut bytes),
        )
        .await
        {
            Ok(Ok(n)) if n <= MAX_COMMAND => match serde_json::from_slice(&bytes) {
                Ok(request) => self.apply(request, stores).await,
                Err(_) => Err("invalid browser operator request".into()),
            },
            _ => Err("invalid browser operator input".into()),
        };
        let response = match reply {
            Ok(result) => json!({"ok":true,"result":result}),
            Err(_) => json!({"ok":false,"uncertain":self.uncertain}),
        };
        let _delivery = timeout(
            Duration::from_secs(5),
            stream.write_all(&serde_json::to_vec(&response)?),
        )
        .await;
        if self.uncertain {
            return Err("browser roster activation uncertain, inspect retained state".into());
        }
        Ok(())
    }

    async fn apply(&mut self, request: Request, stores: &mut Stores) -> Result<Value> {
        if root_hash(&self.config).ok() != Some(self.root) {
            self.uncertain = true;
            return Err("browser roster changed outside owner".into());
        }
        if let Request::Status { subject } = &request {
            return Ok(match self.roster.find(subject) {
                None => json!({"assigned":false}),
                Some(entry) => json!({"assigned":true,"key":entry.key,"revoked":entry.revoked}),
            });
        }
        let retire = match &request {
            Request::Revoke { subject, .. } => Some(subject.clone()),
            _ => None,
        };
        let active = if retire.is_some() {
            Vec::new()
        } else {
            active_subjects(&self.config).await?
        };
        let activation = matches!(request, Request::Activate { .. })
            .then(|| active.iter().cloned().collect::<BTreeSet<_>>());
        let (config, material) = (self.config.clone(), self.material.clone());
        let mut next = if let Request::Activate { ticket } = &request {
            let pending = self
                .pending
                .as_ref()
                .filter(|(id, _)| id == ticket)
                .ok_or("unknown pending roster")?;
            pending.1.clone()
        } else {
            self.roster.clone()
        };
        let next = tokio::task::spawn_blocking(move || -> Result<Roster> {
            match request {
                Request::Sync {} => {
                    next.enroll(&config, &material, active)?;
                }
                Request::Revoke { subject, expected } => {
                    next.change(&config, &material, subject, &expected, true, false)?
                }
                Request::Rotate { subject, expected } if active.contains(&subject) => {
                    next.change(&config, &material, subject, &expected, false, false)?
                }
                Request::Restore { subject, expected } if active.contains(&subject) => {
                    next.change(&config, &material, subject, &expected, false, true)?
                }
                Request::Activate { .. } => {}
                _ => return Err("invalid live assignment command".into()),
            }
            Ok(next)
        })
        .await??;
        if next.entries == self.roster.entries {
            return Ok(json!({"changed":false}));
        }
        let changes = Roster {
            entries: next
                .entries
                .iter()
                .filter(|(k, v)| self.roster.entries.get(*k) != Some(*v))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        };
        let missing = stores.missing(&changes)?;
        if !missing.is_empty() {
            let base = self
                .config
                .capacity
                .homes
                .as_ref()
                .ok_or("missing home settings")?;
            if missing.iter().any(|home| {
                !base
                    .join(format!("{:04}/identity.json", home.slot()))
                    .is_file()
            }) {
                let ticket = URL_SAFE_NO_PAD.encode(seed()?);
                self.pending = Some((ticket.clone(), next));
                return Ok(json!({"changed":false,"ticket":ticket,"needed":destinations(missing)}));
            }
        }
        stores
            .ensure(&changes, &self.config, &self.material)
            .await?;
        let (config, material) = (self.config.clone(), self.material.clone());
        let (next, groups) = tokio::task::spawn_blocking(move || -> Result<_> {
            let groups = changes.groups(&config, &material)?;
            if let Some(active) = activation
                && groups
                    .iter()
                    .flat_map(|group| &group.signers)
                    .any(|(name, _)| !active.contains(name))
            {
                return Err("assignment no longer active".into());
            }
            Ok((next, groups))
        })
        .await??;
        let users = owners(
            &self.config,
            &self.material,
            self.auth.clone(),
            self.policy.clone(),
            stores,
            groups,
        )?;
        self.hosts.prepare_stores(&users).await?;
        // An uncertain fsync or failed in-process transition must never
        // acknowledge success or leave the old directory serving indefinitely.
        self.uncertain = true;
        next.commit(&self.config, &self.material)?;
        self.hosts.update(users, retire.as_deref())?;
        self.root = root_hash(&self.config)?;
        self.roster = next;
        self.pending = None;
        self.uncertain = false;
        Ok(json!({"changed":true}))
    }
}
impl Drop for Admin {
    fn drop(&mut self) {
        let _cleanup = fs::remove_file(&self.socket);
    }
}
