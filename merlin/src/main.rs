//! Deixic Endpoint telemetry and policy enforcement for Linux.
//!
//! eBPF tracepoints/kprobe collect exec/exit/connect telemetry into a ring
//! buffer; a fanotify monitor provides synchronous exec blocking; a YAML
//! rules engine drives log/kill/block actions; everything lands in an
//! append-only JSONL spool.
//!
//! The Linux agent is Linux-only (`cfg(target_os = "linux")`); the crate also
//! builds for Windows, where `windows_cli` and `windows_discovery` run.

#[cfg(target_os = "linux")]
mod agent_session;
#[cfg(any(target_os = "linux", windows))]
mod ai_discovery;
#[cfg(target_os = "linux")]
mod alert;
#[cfg(target_os = "linux")]
mod bpfcheck;
#[cfg(target_os = "linux")]
mod check;
#[cfg(target_os = "linux")]
mod contacted_hosts;
#[cfg(target_os = "linux")]
mod credential_files;
#[cfg(target_os = "linux")]
mod desired_state;
#[cfg(target_os = "linux")]
mod dnsmon;
#[cfg(target_os = "linux")]
mod fanotify_mon;
#[cfg(target_os = "linux")]
mod fileless;
#[cfg(target_os = "linux")]
mod filemon;
#[cfg(target_os = "linux")]
mod linux_hardening;
#[cfg(target_os = "linux")]
mod linux_posture;
#[cfg(target_os = "linux")]
mod local_state;
// Windows reads only the AI locations table so far; the rest of the manifest
// serves the Linux agent's `manifest` command, screen and check-in.
#[cfg(any(target_os = "linux", windows))]
#[cfg_attr(
    windows,
    allow(
        dead_code,
        reason = "Windows uses only ai_locations until its check-in moves"
    )
)]
mod manifest;
#[cfg(target_os = "linux")]
mod netifmon;
#[cfg(target_os = "linux")]
mod persistence_mon;
#[cfg(target_os = "linux")]
mod portability;
#[cfg(target_os = "linux")]
mod posture;
#[cfg(any(target_os = "linux", windows))]
mod posture_report;
#[cfg(target_os = "linux")]
mod proctree;
#[cfg(target_os = "linux")]
mod rules;
#[cfg(target_os = "linux")]
mod scripts;
#[cfg(target_os = "linux")]
mod spool;
#[cfg(target_os = "linux")]
mod sync;
#[cfg(target_os = "linux")]
mod taskstats;
#[cfg(target_os = "linux")]
mod telemetry;
#[cfg(target_os = "linux")]
mod tui;
#[cfg(any(windows, test))]
mod windows_checkin;
#[cfg(windows)]
mod windows_cli;
#[cfg(any(windows, test))]
mod windows_discovery;
#[cfg(any(windows, test))]
mod windows_hardening;
#[cfg(windows)]
mod windows_hardening_host;
#[cfg(windows)]
mod windows_host;
#[cfg(any(windows, test))]
mod windows_posture;
#[cfg(any(windows, test))]
mod windows_wsl;

#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};

#[cfg(target_os = "linux")]
use anyhow::{Context, Result};
#[cfg(target_os = "linux")]
use clap::{Parser, Subcommand};

const AGENT_VERSION: &str = match option_env!("MERLIN_RELEASE_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

#[cfg(target_os = "linux")]
#[derive(Parser)]
#[command(
    name = "merlin",
    version = AGENT_VERSION,
    about = "Deixic Endpoint: endpoint telemetry and policy enforcement for Linux"
)]
struct Cli {
    /// Without a command, `sudo merlin` opens the local screen (`screen`).
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[cfg(target_os = "linux")]
#[derive(Subcommand)]
#[expect(
    clippy::large_enum_variant,
    reason = "Clap parses this command once at daemon startup."
)]
enum Cmd {
    /// Load the eBPF collector, start the fanotify enforcement monitor and
    /// stream events to the JSONL spool.
    Run {
        /// YAML rules file (repeatable; multiple files are merged).
        #[arg(long, default_value = "rules/block-demo.yaml")]
        rules: Vec<PathBuf>,
        /// Append-only JSONL event spool.
        #[arg(long, default_value = "./merlin-events.jsonl")]
        spool: PathBuf,
        /// Path to the compiled eBPF object.
        #[arg(long)]
        ebpf: Option<PathBuf>,
        /// Disable the bounded persistence-surface inventory.
        #[arg(long)]
        no_persistence_watch: bool,
        /// Seconds spent hashing one executable at the synchronous
        /// exec-block point before it counts as unhashable. Every exec on
        /// the box queues behind this.
        #[arg(long, default_value_t = fanotify_mon::HashPolicy::default().budget.as_secs_f64())]
        max_hash_seconds: f64,
        /// Allow execs that blow --max-hash-seconds even when a hash-based
        /// block rule would have to be resolved against them. A payload an
        /// attacker can make slow to read then bypasses those rules.
        #[arg(long)]
        allow_unhashable: bool,
        /// Emit a periodic health event with capability and loss counters;
        /// set to 0 to disable the timer.
        #[arg(long, default_value_t = 10)]
        health_interval_seconds: u64,
        /// Extra path for file-state telemetry (repeatable; directories
        /// get dirent + child-write events, files get modify events).
        /// The default persistence locations are always watched.
        #[arg(long)]
        watch: Vec<PathBuf>,
        /// Rotate the spool after this many seconds (0 = off). Quiet
        /// periods never produce empty segments.
        #[arg(long, default_value_t = 0)]
        segment_interval: u64,
        /// Rotate the spool when the live file exceeds this many bytes
        /// (0 = off).
        #[arg(long, default_value_t = 0)]
        segment_bytes: u64,
        /// Cap the `security` syscall event stream at this many events per
        /// second at the spool dispatch point (0 = unlimited). Event
        /// generation is unaffected; excess events are counted and dropped.
        #[arg(long, default_value_t = 50.0)]
        security_rate_limit: f64,
        /// Sync server base URL (e.g. http://host:8443). Enables segment
        /// upload and managed-rules sync. Off by default.
        #[arg(long)]
        sync: Option<String>,
        /// Legacy unmanaged telemetry key (hex or base64; falls back to
        /// MERLIN_LEGACY_SYNC_KEY). Managed devices do not use it.
        #[arg(long)]
        sync_key: Option<String>,
        /// Registered device id (falls back to MERLIN_DEVICE_ID). Enables
        /// authenticated device check-ins and policy update delivery.
        #[arg(long)]
        device_id: Option<String>,
        /// One-time enrollment token for the registered device (falls back
        /// to MERLIN_DEVICE_TOKEN).
        #[arg(long)]
        device_token: Option<String>,
        /// Trusted Ed25519 policy public key, hex or base64 (falls back to
        /// MERLIN_POLICY_PUBLIC_KEY). Required for managed policy delivery.
        #[arg(long)]
        policy_public_key: Option<String>,
        /// Comma-separated trusted Ed25519 public keys for a rotation window
        /// (falls back to MERLIN_POLICY_PUBLIC_KEYS).
        #[arg(long)]
        policy_public_keys: Option<String>,
        /// POST compact JSON alerts (deny/kill/cred-to-root) to this URL.
        /// Fire-and-forget, bounded queue, off by default.
        #[arg(long)]
        alert_webhook: Option<String>,
    },
    /// Verify fanotify support and eBPF attach, print readiness.
    Check {
        /// Path to the compiled eBPF object.
        #[arg(long)]
        ebpf: Option<PathBuf>,
        /// Emit a capability report as one JSON object.
        #[arg(long)]
        json: bool,
    },
    /// Print the sha256 of a file, ready to paste into a rules file.
    GenHash { path: PathBuf },
    /// One-shot posture report: AF_PACKET holders and container-socket peers.
    Posture,
    /// Print bounded, read-only Linux hardening facts as JSON.
    Hardening,
    /// Print what this agent collects, never collects, keeps locally and for
    /// how long the server keeps it: the collection manifest the
    /// transparency page renders from.
    Manifest {
        /// Emit the manifest as one JSON object.
        #[arg(long)]
        json: bool,
    },
    /// Open the local screen: what Deixic sees on this computer, from this
    /// build's collection manifest. Reads nothing remote; collects nothing.
    Screen,
    /// Scan another file system root (a running container's or a WSL
    /// distribution's) for the declared AI locations and print the findings,
    /// tagged with `--location`, as JSON. Chroots into the root first, so its
    /// symlinks cannot reach the host. Run by the agent itself; needs root.
    #[command(hide = true)]
    ScanAiLocations {
        /// The root to scan, such as /proc/<pid>/root.
        #[arg(long)]
        root: PathBuf,
        /// container:<image> or wsl:<distribution>.
        #[arg(long)]
        location: String,
    },
}

#[cfg(target_os = "linux")]
fn default_ebpf_candidates() -> Vec<PathBuf> {
    vec![
        PathBuf::from("./merlin-ebpf.o"),
        PathBuf::from("merlin-ebpf/target/bpfel-unknown-none/release/merlin-ebpf"),
        PathBuf::from("../merlin-ebpf/target/bpfel-unknown-none/release/merlin-ebpf"),
    ]
}

#[cfg(target_os = "linux")]
fn resolve_ebpf_path(arg: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(p) = arg {
        return Ok(p);
    }
    if let Ok(p) = std::env::var("MERLIN_EBPF_PATH") {
        return Ok(PathBuf::from(p));
    }
    default_ebpf_candidates()
        .into_iter()
        .find(|p| p.exists())
        .context("no eBPF object found; pass --ebpf or set MERLIN_EBPF_PATH")
}

/// The Windows collector: check-in, AI-tool discovery, posture and the
/// process snapshot (`windows_cli`).
#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    windows_cli::main()
}

#[cfg(not(any(target_os = "linux", windows)))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("this merlin build has no collector for this platform")
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();
    match cli.cmd.unwrap_or(Cmd::Screen) {
        Cmd::Screen => tui::run(),
        Cmd::Manifest { json } => {
            if json {
                println!("{}", serde_json::to_string_pretty(&manifest::manifest())?);
            } else {
                print!("{}", manifest::render_text());
            }
            Ok(())
        }
        Cmd::ScanAiLocations { root, location } => {
            sync::scan_ai_locations_in_root(&root, &location)
        }
        Cmd::Posture => posture::run(),
        Cmd::Hardening => {
            println!(
                "{}",
                serde_json::to_string_pretty(&linux_hardening::collect())?
            );
            Ok(())
        }
        Cmd::GenHash { path } => {
            let hash = fanotify_mon::sha256_path(&path)?;
            println!("{hash}  {}", path.display());
            Ok(())
        }
        Cmd::Check { ebpf, json } => {
            let path = match ebpf {
                Some(p) => Some(p),
                None => default_ebpf_candidates().into_iter().find(|p| p.exists()),
            };
            let ok = check::run(path, json).await?;
            std::process::exit(if ok { 0 } else { 1 });
        }
        Cmd::Run {
            rules,
            spool,
            ebpf,
            no_persistence_watch,
            max_hash_seconds,
            allow_unhashable,
            health_interval_seconds,
            watch,
            segment_interval,
            segment_bytes,
            security_rate_limit,
            sync,
            sync_key,
            device_id,
            device_token,
            policy_public_key,
            policy_public_keys,
            alert_webhook,
        } => {
            anyhow::ensure!(
                max_hash_seconds.is_finite() && max_hash_seconds > 0.0,
                "--max-hash-seconds must be a positive number of seconds"
            );
            anyhow::ensure!(
                security_rate_limit.is_finite() && security_rate_limit >= 0.0,
                "--security-rate-limit must be a non-negative number (0 = unlimited)"
            );
            let policy = fanotify_mon::HashPolicy {
                budget: std::time::Duration::from_secs_f64(max_hash_seconds),
                allow_unhashable,
            };
            let segmentation = spool::SegmentConfig {
                interval_secs: segment_interval,
                max_bytes: segment_bytes,
            };
            // Before any producer runs: keep this boot's event sequence
            // increasing across sensor restarts.
            spool::resume_sequence(spool.parent().unwrap_or(std::path::Path::new(".")));
            // And the hosts AI agents contacted, kept beside the sequence.
            contacted_hosts::resume(spool.parent().unwrap_or(std::path::Path::new(".")));
            let device_id = device_id
                .or_else(|| std::env::var("MERLIN_DEVICE_ID").ok())
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty());
            let device_token = device_token
                .or_else(|| std::env::var("MERLIN_DEVICE_TOKEN").ok())
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty());
            let policy_public_key = policy_public_key
                .or_else(|| std::env::var("MERLIN_POLICY_PUBLIC_KEY").ok())
                .map(|value| sync::parse_key(&value));
            let policy_public_keys = policy_public_keys
                .or_else(|| std::env::var("MERLIN_POLICY_PUBLIC_KEYS").ok())
                .map(|value| {
                    value
                        .split(',')
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .map(sync::parse_key)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            anyhow::ensure!(
                device_id.is_some() == device_token.is_some(),
                "--device-id and --device-token must be supplied together"
            );
            anyhow::ensure!(
                device_id.is_none()
                    || policy_public_key
                        .as_ref()
                        .is_some_and(|key| key.len() == 32)
                    || !policy_public_keys.is_empty(),
                "managed policy delivery requires --policy-public-key or --policy-public-keys"
            );
            anyhow::ensure!(
                policy_public_keys.iter().all(|key| key.len() == 32),
                "every managed policy public key must be 32 bytes"
            );
            anyhow::ensure!(
                policy_public_key.as_ref().is_none_or(|key| key.len() == 32),
                "the managed policy public key must be 32 bytes"
            );
            let sync_cfg = match sync {
                Some(url) => {
                    let key = sync_key.or_else(|| std::env::var("MERLIN_LEGACY_SYNC_KEY").ok());
                    anyhow::ensure!(
                        device_id.is_some() || key.is_some(),
                        "--sync requires managed device credentials or --sync-key/MERLIN_LEGACY_SYNC_KEY"
                    );
                    Some(sync::SyncConfig {
                        base_url: url.trim_end_matches('/').to_string(),
                        key: key.as_deref().map(sync::parse_key).unwrap_or_default(),
                        device_id,
                        device_token,
                        policy_public_key: policy_public_key.unwrap_or_default(),
                        policy_public_keys,
                        sensor_mode: "sensor_policy".to_string(),
                    })
                }
                None => {
                    anyhow::ensure!(
                        device_id.is_none() && device_token.is_none(),
                        "--device-id and --device-token require --sync"
                    );
                    None
                }
            };
            run(
                rules,
                spool,
                resolve_ebpf_path(ebpf)?,
                no_persistence_watch,
                watch,
                policy,
                segmentation,
                health_interval_seconds,
                security_rate_limit,
                sync_cfg,
                alert_webhook,
            )
            .await
        }
    }
}

#[cfg(target_os = "linux")]
#[expect(
    clippy::too_many_arguments,
    reason = "Daemon startup receives independently configured CLI options."
)]
async fn run(
    rules_paths: Vec<PathBuf>,
    spool_path: PathBuf,
    ebpf_path: PathBuf,
    no_persistence_watch: bool,
    watch: Vec<PathBuf>,
    hash_policy: fanotify_mon::HashPolicy,
    segmentation: spool::SegmentConfig,
    health_interval_seconds: u64,
    security_rate_limit: f64,
    sync_cfg: Option<sync::SyncConfig>,
    alert_webhook: Option<String>,
) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        anyhow::bail!("merlin run needs root (eBPF load + fanotify permission events); use sudo");
    }

    let mut merged = rules::Rules {
        schema_version: 1,
        rules: Vec::new(),
        doh_resolvers: Vec::new(),
    };
    let mut merged_source = Vec::new();
    for path in &rules_paths {
        let (part, source) = rules::Rules::load_with_source(path)
            .with_context(|| format!("loading rules from {}", path.display()))?;
        merged_source.extend_from_slice(&source);
        log::info!("loaded {} rules from {}", part.rules.len(), path.display());
        merged.rules.extend(part.rules);
    }
    let first_rules = rules_paths
        .first()
        .cloned()
        .unwrap_or_else(|| PathBuf::from("rules.yaml"));
    let mut current_rules_sha = sync::sha256_hex(&merged_source);
    if let Some(cfg) = sync_cfg.as_ref() {
        match sync::load_cached_policy(cfg, &first_rules) {
            Ok(Some((cached, sha))) => {
                log::info!(
                    "loaded {} verified cached managed rules (sha256 {})",
                    cached.rules.len(),
                    sha
                );
                merged = cached;
                current_rules_sha = sha;
            }
            Ok(None) => {}
            Err(error) => {
                log::warn!("cached managed policy rejected ({error:#}); using bootstrap rules")
            }
        }
    }
    let rules = rules::RulesHandle::new(merged);
    for rule in &rules.get().rules {
        if let Some(note) = &rule.note {
            log::debug!("rule {}: {}", rule.name, note);
        }
    }

    // Telemetry is intentionally lossy under backpressure, but must not let
    // attacker-driven event volume grow the daemon without a memory bound.
    let (tx, rx) = tokio::sync::mpsc::channel(4096);
    let portability = portability::require_ready()?;
    let mut capabilities = vec![
        "linux-ebpf".into(),
        "fanotify_exec_prevention".into(),
        "persistence_metadata".into(),
        "bounded_telemetry".into(),
    ];
    capabilities.push(format!(
        "tracepoint_layouts:{}",
        portability.tracepoints.len()
    ));
    spool::spawn(
        spool_path.clone(),
        rx,
        segmentation,
        spool::HealthConfig {
            interval: std::time::Duration::from_secs(health_interval_seconds),
            capabilities,
            arch: portability.arch.to_string(),
            syscall_abi: portability.abi_name().to_string(),
            queue_capacity: 4096,
        },
    )
    .await?;

    // Lineage cache shared by the telemetry task (exec/exit events) and
    // the file monitor (pid attribution for file events).
    let table = Arc::new(Mutex::new(proctree::ProcTable::sweep()));
    log::info!(
        "process table seeded with {} pids",
        table.lock().unwrap().len()
    );

    // Enforcement monitor first: if fanotify is broken we fail before
    // attaching the collector.
    let alert = alert_webhook.map(alert::spawn);

    fanotify_mon::spawn(rules.clone(), tx.clone(), hash_policy, alert.clone())?;

    let _persistence = if no_persistence_watch {
        log::info!("persistence watch disabled by --no-persistence-watch");
        None
    } else {
        match persistence_mon::spawn(tx.clone()) {
            Ok(handle) => Some(handle),
            Err(e) => {
                // Inventory is telemetry-only. A watcher startup failure must
                // not turn into an enforcement outage or a fail-closed path.
                log::warn!("persistence watch unavailable: {e:#}");
                None
            }
        }
    };

    // DNS telemetry (AF_PACKET, port 53 both directions).
    dnsmon::spawn(rules.clone(), Arc::clone(&table), tx.clone())?;

    // Network/task/BPF telemetry threads are fail-open: a startup failure
    // is telemetry loss, never a daemon outage.
    if let Err(e) = netifmon::spawn(tx.clone()) {
        log::warn!("netifmon unavailable: {e:#}");
    }
    if let Err(e) = taskstats::spawn(tx.clone()) {
        log::warn!("taskstats unavailable: {e:#}");
    }
    bpfcheck::spawn(tx.clone());

    // File-state telemetry (notification-only fanotify groups).
    filemon::spawn(&watch, rules.clone(), Arc::clone(&table), tx.clone())?;

    // Managed-mode sync (segment upload + rules hot-reload). Fail-open by
    // design; a sync outage never affects collection.
    if let Some(cfg) = sync_cfg {
        let client = sync::SyncClient::new(
            cfg,
            spool_path.clone(),
            &first_rules,
            rules.clone(),
            current_rules_sha,
        );
        sync::spawn(client)?;
    }

    let bpf = aya::Ebpf::load_file(&ebpf_path)
        .with_context(|| format!("loading eBPF object {}", ebpf_path.display()))?;
    telemetry::spawn(bpf, rules, tx, table, security_rate_limit, alert).await?;

    log::info!("merlin is running; ctrl-c to stop");
    tokio::signal::ctrl_c().await?;
    log::info!("shutting down");
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod launcher_tests {
    use super::*;

    #[test]
    fn packaged_linux_launcher_arguments_are_accepted_by_the_sensor() {
        let launcher = include_str!("../../packaging/linux/merlin-launcher.sh");
        let mut args = vec!["merlin", "run"];
        for line in launcher
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("--"))
        {
            let mut fields = line.split_whitespace();
            args.push(fields.next().expect("launcher flag"));
            args.push(
                fields
                    .next()
                    .expect("launcher flag value")
                    .trim_matches('"'),
            );
        }
        Cli::try_parse_from(args).expect("the packaged service must start with the shipped CLI");
    }
}
