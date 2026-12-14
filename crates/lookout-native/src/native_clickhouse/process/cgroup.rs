//! Fresh Linux process topology for a pinned, undelegated Docker cgroup v2 scope.
use super::{Error, Inspection, ProcessEngine, Topology, bounded, hash, select};
use std::{
    collections::BTreeSet,
    fmt::Write,
    fs::File,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
};
use tokio::time::Instant;

fn descriptor(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

// Only the two Docker cgroup layouts supported by the local Engine transport.
fn scope(membership: &str, id: &str) -> Result<Option<PathBuf>, Error> {
    let mut unified = membership
        .lines()
        .filter_map(|line| line.strip_prefix("0::"));
    let Some(path) = unified.next() else {
        return Ok(None);
    };
    if unified.next().is_some() {
        return Err("Ambiguous unified cgroup membership".into());
    }
    let owner = if let Some(name) = path.strip_prefix("/system.slice/docker-") {
        if name.contains(".scope/") {
            return Err("Docker init is in a descendant cgroup".into());
        }
        name.strip_suffix(".scope")
    } else {
        path.strip_prefix("/docker/")
    };
    let Some(owner) = owner else { return Ok(None) };
    if !hash(owner) || owner != id {
        return Err("Docker cgroup differs from the inspected container".into());
    }
    Ok(Some(PathBuf::from(path)))
}

fn leaf(statistics: &str) -> Result<(), Error> {
    for key in ["nr_descendants", "nr_dying_descendants"] {
        let mut values = statistics
            .lines()
            .filter_map(|line| line.split_once(' '))
            .filter_map(|(name, value)| (name == key).then_some(value));
        if values.next() != Some("0") || values.next().is_some() {
            return Err(
                "A leaf Docker cgroup without live or dying descendants is required".into(),
            );
        }
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
struct Member {
    pid: u32,
    parent: u32,
    comm: String,
    start: u64,
}
fn member(stat: &str, pid: u32) -> Result<Member, Error> {
    let (observed, stat) = stat.split_once(" (").ok_or("Missing process ID")?;
    let (comm, rest) = stat.rsplit_once(") ").ok_or("Invalid process stat")?;
    let fields = rest.split_whitespace().collect::<Vec<_>>();
    if observed.parse::<u32>()? != pid
        || pid == 0
        || comm.is_empty()
        || comm.chars().any(|c| c.is_whitespace() || c.is_control())
        || fields.len() < 20
    {
        return Err("Docker cgroup process descriptor differs from membership".into());
    }
    let start = fields[19].parse()?;
    if start == 0 {
        return Err("Missing cgroup process start time".into());
    }
    Ok(Member {
        pid,
        parent: fields[1].parse()?,
        comm: comm.into(),
        start,
    })
}
fn pids(text: &str) -> Result<BTreeSet<u32>, Error> {
    let mut members = BTreeSet::new();
    for line in text.lines() {
        let pid = line.parse::<u32>()?;
        if pid == 0 || members.len() >= 1024 || !members.insert(pid) {
            return Err("Ambiguous or oversized Docker cgroup membership".into());
        }
    }
    Ok(members)
}
fn same_file(file: &File, path: &Path) -> Result<bool, Error> {
    let pinned = file.metadata()?;
    let current = path.metadata()?;
    Ok(pinned.dev() == current.dev() && pinned.ino() == current.ino())
}

pub(super) struct Group {
    container: String,
    pid: u32,
    init: File,
    directory: File,
    path: PathBuf,
    membership: PathBuf,
}
impl Group {
    pub(super) fn open(inspection: &Inspection) -> Result<Option<Self>, Error> {
        let init = File::open(format!("/proc/{}", inspection.pid))?;
        let Some(membership) = scope(&bounded(&descriptor(&init).join("cgroup"))?, &inspection.id)?
        else {
            return Ok(None);
        };
        let path = Path::new("/sys/fs/cgroup").join(membership.strip_prefix("/")?);
        let group = Self {
            container: inspection.id.clone(),
            pid: inspection.pid,
            init,
            directory: File::open(&path)?,
            path,
            membership,
        };
        group.verify(inspection)?;
        Ok(Some(group))
    }
    pub(super) fn verify(&self, inspection: &Inspection) -> Result<(), Error> {
        let init = descriptor(&self.init);
        let group = descriptor(&self.directory);
        let membership = scope(&bounded(&init.join("cgroup"))?, &inspection.id)?;
        if inspection.id != self.container
            || inspection.pid != self.pid
            || membership.as_ref() != Some(&self.membership)
            || !same_file(&self.init, &PathBuf::from(format!("/proc/{}", self.pid)))?
            || !same_file(&self.directory, &self.path)?
            || bounded(&group.join("cgroup.type"))?.trim_end() != "domain"
        {
            return Err("Original Docker cgroup or init process changed".into());
        }
        leaf(&bounded(&group.join("cgroup.stat"))?)
    }
    pub(super) fn snapshot(
        &self,
        inspection: &Inspection,
        deadline: Instant,
    ) -> Result<Snapshot, Error> {
        self.verify(inspection)?;
        let file = descriptor(&self.directory).join("cgroup.procs");
        let ids = pids(&bounded(&file)?)?;
        if !ids.contains(&self.pid) {
            return Err("Docker init process missing from cgroup".into());
        }
        let mut members = Vec::with_capacity(ids.len());
        for pid in &ids {
            if Instant::now() >= deadline {
                return Err("Docker cgroup topology expired".into());
            }
            // Holding the proc directory binds stat and membership to the same
            // process, including when a numeric PID is recycled during capture.
            let process = File::open(format!("/proc/{pid}"))?;
            let proc = descriptor(&process);
            let membership = scope(&bounded(&proc.join("cgroup"))?, &self.container)?;
            if membership.as_ref() != Some(&self.membership) {
                return Err("Process left the inspected Docker cgroup".into());
            }
            members.push(member(&bounded(&proc.join("stat"))?, *pid)?);
        }
        if pids(&bounded(&file)?)? != ids {
            return Err("Docker cgroup membership changed during capture".into());
        }
        self.verify(inspection)?;
        Ok(Snapshot(members))
    }
}
#[derive(PartialEq, Eq)]
pub(super) struct Snapshot(Vec<Member>);
impl Snapshot {
    pub(super) fn select(&self, engine: ProcessEngine) -> Result<Topology, Error> {
        let mut rows = String::from("PID PPID COMMAND\n");
        for m in &self.0 {
            writeln!(rows, "{} {} {}", m.pid, m.parent, m.comm)?;
        }
        select(&rows, engine)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_scope_requires_the_inspected_container_and_no_descendants() {
        let id = "a".repeat(64);
        let path = format!("/system.slice/docker-{id}.scope");
        let membership = format!("0::{path}\n");
        assert_eq!(scope(&membership, &id).unwrap(), Some(PathBuf::from(&path)));
        assert_eq!(
            scope(&format!("0::/docker/{id}\n"), &id).unwrap(),
            Some(PathBuf::from(format!("/docker/{id}")))
        );
        assert!(scope(&membership, &"b".repeat(64)).is_err());
        assert!(scope(&format!("0::{path}/nested\n"), &id).is_err());
        assert!(scope(&membership.repeat(2), &id).is_err());
        for unsupported in ["1:cpu:/legacy\n", "0::/user.slice/service\n"] {
            assert!(scope(unsupported, &id).unwrap().is_none());
        }
        assert!(leaf("nr_descendants 0\nnr_dying_descendants 0\n").is_ok());
        for changed in [
            "nr_descendants 1\nnr_dying_descendants 0\n",
            "nr_descendants 0\nnr_dying_descendants 1\n",
            "nr_descendants 0\n",
            "nr_descendants 0\nnr_dying_descendants 0\nnr_descendants 0\n",
        ] {
            assert!(leaf(changed).is_err());
        }
    }

    #[test]
    fn proc_member_requires_original_pid_and_full_docker_topology() {
        let stat = |pid, name: &str, parent, start| {
            format!("{pid} ({name}) S {parent} {} {start}", "0 ".repeat(17))
        };
        let first = stat(20, "postgres", 1, 100);
        let child = stat(21, "postgres", 20, 101);
        assert!(member(&first, 21).is_err());
        assert!(pids("20\n20\n").is_err());
        assert!(pids("0\n").is_err());
        let snapshot = Snapshot(vec![
            member(&first, 20).unwrap(),
            member(&child, 21).unwrap(),
        ]);
        assert_eq!(snapshot.select(ProcessEngine::Postgres).unwrap().pid, 20);
        let replacement = Snapshot(vec![
            member(&first, 20).unwrap(),
            member(&stat(21, "postgres", 20, 102), 21).unwrap(),
        ]);
        assert!(snapshot != replacement);
        let ambiguous = Snapshot(vec![
            member(&first, 20).unwrap(),
            member(&stat(21, "postgres", 1, 101), 21).unwrap(),
        ]);
        assert!(ambiguous.select(ProcessEngine::Postgres).is_err());
    }
}
