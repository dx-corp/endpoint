//! Whether this computer runs Kubernetes at all. "Absent" is a claim other
//! checks rest on, so it needs every process identified and none of the
//! directories a node keeps. Anything less says nothing.
use std::{
    fs,
    io::{ErrorKind, Read},
    path::Path,
    time::Instant,
};

/// Programs that run a cluster's own work. The distributions after
/// `kube-proxy` run the kubelet inside one binary of their own. etcd is left
/// out: it is also used without Kubernetes.
const PROGRAMS: &[&str] = &[
    "kube-apiserver",
    "kube-controller-manager",
    "kube-scheduler",
    "kubelet",
    "kube-proxy",
    "hyperkube",
    "k0s",
    "k3s",
    "k3s-agent",
    "k3s-server",
    "kubelite",
    "microshift",
    "rke2",
];
/// Where a node keeps its state. One whose kubelet is stopped still has these.
const DIRECTORIES: &[&str] = &[
    "etc/kubernetes",
    "etc/rancher/k3s",
    "etc/rancher/rke2",
    "var/lib/k0s",
    "var/lib/kubelet",
    "var/lib/microshift",
    "var/lib/rancher/k3s",
    "var/lib/rancher/rke2",
    "var/snap/microk8s",
];
/// The kernel's fixed inode for the first process namespace. In any other,
/// the computer's own processes are out of sight.
const FIRST_PROCESS_NAMESPACE: &str = "pid:[4026531836]";
const MAX_PROCESSES: usize = 65536;
const MAX_NAME: u64 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Presence {
    Absent,
    Present,
}
impl Presence {
    pub(super) fn state(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Present => "present",
        }
    }
}

/// `None` when it cannot tell.
pub(super) fn read(root: &Path, deadline: Instant) -> Option<Presence> {
    let proc = root.join("proc");
    let mut unread = fs::read_link(proc.join("self/ns/pid")).map_or(true, |namespace| {
        namespace.as_os_str() != FIRST_PROCESS_NAMESPACE
    });
    let mut first_seen = false;
    for (count, entry) in fs::read_dir(&proc).ok()?.enumerate() {
        if count >= MAX_PROCESSES || Instant::now() >= deadline {
            return None;
        }
        let entry = entry.ok()?;
        let id = entry.file_name();
        if !id.as_encoded_bytes().iter().all(u8::is_ascii_digit) {
            continue;
        }
        match program(&entry.path()) {
            Program::Kubernetes => return Some(Presence::Present),
            Program::Other => first_seen |= id == "1",
            Program::Ended => {}
            Program::Unread => unread = true,
        }
    }
    // A process listing that hides other users' processes leaves out the first.
    if unread || !first_seen {
        return None;
    }
    DIRECTORIES
        .iter()
        .all(|directory| {
            fs::symlink_metadata(root.join(directory))
                .is_err_and(|error| error.kind() == ErrorKind::NotFound)
        })
        .then_some(Presence::Absent)
}

enum Program {
    Kubernetes,
    Other,
    Ended,
    Unread,
}

fn program(process: &Path) -> Program {
    let mut bytes = Vec::new();
    let read = fs::File::open(process.join("cmdline"))
        .and_then(|file| file.take(MAX_NAME).read_to_end(&mut bytes));
    if let Err(error) = read {
        let ended =
            error.kind() == ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH);
        return if ended {
            Program::Ended
        } else {
            Program::Unread
        };
    }
    let name = bytes.split(|byte| *byte == 0).next().unwrap_or_default();
    if name.len() as u64 == MAX_NAME {
        return Program::Unread;
    }
    // k3s rewrites its command line to one string, "/usr/local/bin/k3s server".
    let first_word = name.split(|byte| *byte == b' ').next().unwrap_or_default();
    let is_kubernetes = [name, first_word].into_iter().any(|path| {
        let file = path.rsplit(|byte| *byte == b'/').next().unwrap_or_default();
        PROGRAMS.iter().any(|program| program.as_bytes() == file)
    });
    if is_kubernetes {
        Program::Kubernetes
    } else {
        Program::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::symlink,
        path::PathBuf,
        sync::atomic::{AtomicU32, Ordering},
        time::Duration,
    };

    struct Computer(PathBuf);
    impl Drop for Computer {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    impl Computer {
        fn empty() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let name = format!(
                "merlin-presence-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let root = std::env::temp_dir().join(name);
            fs::create_dir_all(&root).unwrap();
            Self(root)
        }
        /// A computer running only its first process and a kernel thread.
        fn plain() -> Self {
            let computer = Self::empty();
            computer.namespace(FIRST_PROCESS_NAMESPACE);
            computer.process("1", b"/sbin/init\0splash\0");
            computer.process("2", b"");
            fs::create_dir_all(computer.path("proc/sys")).unwrap();
            computer
        }
        fn path(&self, path: &str) -> PathBuf {
            self.0.join(path)
        }
        fn namespace(&self, name: &str) {
            let link = self.path("proc/self/ns/pid");
            fs::create_dir_all(link.parent().unwrap()).unwrap();
            let _ = fs::remove_file(&link);
            symlink(name, link).unwrap();
        }
        fn process(&self, id: &str, command: &[u8]) {
            let process = self.path("proc").join(id);
            fs::create_dir_all(&process).unwrap();
            fs::write(process.join("cmdline"), command).unwrap();
        }
        fn read(&self) -> Option<Presence> {
            read(&self.0, Instant::now() + Duration::from_secs(60))
        }
    }

    #[test]
    fn a_computer_with_every_process_identified_and_no_node_state_has_none() {
        let computer = Computer::plain();
        computer.process("40", b"/usr/bin/etcd\0--name\0a\0");
        computer.process("41", b"/usr/bin/kubectl\0get\0pods\0");
        computer.process("42", b"nginx: master process /usr/sbin/nginx");
        // A process that ended while the list was read.
        fs::create_dir_all(computer.path("proc/43")).unwrap();
        assert_eq!(computer.read(), Some(Presence::Absent));
        assert_eq!(Presence::Absent.state(), "absent");
    }

    #[test]
    fn every_way_of_running_a_node_is_found() {
        for command in [
            &b"/usr/bin/kubelet\0--config=/a\0"[..],
            b"kube-apiserver\0",
            b"/usr/local/bin/k3s server",
            b"/usr/local/bin/k3s\0agent\0",
            b"/opt/rke2/bin/rke2 server\0",
            b"/usr/local/bin/k0s\0worker\0",
            b"/snap/microk8s/1/kubelite\0--x\0",
            b"microshift\0run\0",
        ] {
            let computer = Computer::plain();
            computer.process("77", command);
            assert_eq!(computer.read(), Some(Presence::Present), "{command:?}");
        }
    }

    #[test]
    fn a_node_whose_kubelet_is_stopped_is_not_called_plain() {
        for directory in DIRECTORIES {
            let computer = Computer::plain();
            fs::create_dir_all(computer.path(directory)).unwrap();
            assert_eq!(computer.read(), None, "{directory}");
        }
    }

    #[test]
    fn a_list_it_could_not_read_in_full_says_nothing() {
        // Inside a container, which sees only its own processes.
        let contained = Computer::plain();
        contained.namespace("pid:[4026532201]");
        assert_eq!(contained.read(), None);
        // Other users' processes are hidden, the first one with them.
        let hidden = Computer::plain();
        fs::remove_dir_all(hidden.path("proc/1")).unwrap();
        assert_eq!(hidden.read(), None);
        // One process that could not be read.
        let unread = Computer::plain();
        fs::create_dir_all(unread.path("proc/50/cmdline")).unwrap();
        assert_eq!(unread.read(), None);
        // A name too long to be read whole.
        let long = Computer::plain();
        long.process("51", &vec![b'a'; MAX_NAME as usize + 1]);
        assert_eq!(long.read(), None);
        // Out of time.
        let plain = Computer::plain();
        assert_eq!(read(&plain.0, Instant::now()), None);
        // No process list at all.
        assert_eq!(Computer::empty().read(), None);
    }
}
