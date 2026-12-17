//! Read-only Windows Server settings behind the DISA Windows Server 2022
//! STIG: registry values, audit policy, user rights, account policy and the
//! two built-in accounts, from the fixed list in
//! `windows_hardening_targets.toml`. Rules stay server-owned; this module
//! never decides compliance.
//!
//! A value that could not be read is left out and `unreadable` says why. A
//! registry value that does not exist is its own state, `absent`, because
//! only a rule knows what absence means. Every row carries what kind of
//! server this is, so a domain-controller rule never decides a member server.
//!
//! The reads go through `HardeningSources`, so everything below is tested on
//! any platform; `windows_hardening_host.rs` is the Windows side.

#[cfg(test)]
mod tests;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

/// The longest one collection may take. A read Windows never answers costs
/// this check-in its settings, not the check-in.
#[cfg(windows)]
pub(crate) const COLLECTION_TIMEOUT: Duration = Duration::from_secs(30);
/// The server's limits (`server/device_hardening.go`).
const MAX_TEXT: usize = 1024;
const MAX_PRINCIPALS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Read<T> {
    Found(T),
    /// Windows refused: the collector lacks the right to read it.
    Denied,
    /// Anything else that left no exact value, including a truncated one.
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Workstation,
    /// A server in no domain.
    StandaloneServer,
    MemberServer,
    DomainController,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Workstation => "workstation",
            Self::StandaloneServer => "standalone_server",
            Self::MemberServer => "member_server",
            Self::DomainController => "domain_controller",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct HostFacts {
    pub(crate) role: Option<Role>,
    /// `CurrentBuildNumber`, such as 20348 for Windows Server 2022.
    pub(crate) os_build: Option<String>,
    /// `InstallationType`: `Server`, `Server Core` or `Client`.
    pub(crate) installation_type: Option<String>,
    /// Windows was installed in English, so the built-in accounts' default
    /// names are the English ones.
    pub(crate) english: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RegistryValue {
    Dword(u32),
    Text(String),
    /// The value exists with a type no rule here reads.
    OtherType,
    /// The key or the value does not exist.
    Absent,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct AuditSetting {
    pub(crate) success: bool,
    pub(crate) failure: bool,
}

/// As `NetUserModalsGet` reports them: ages and durations in seconds.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AccountPolicy {
    pub(crate) min_length: u32,
    pub(crate) history: u32,
    pub(crate) max_age: u32,
    pub(crate) min_age: u32,
    pub(crate) lockout_duration: u32,
    pub(crate) lockout_reset: u32,
    pub(crate) lockout_threshold: u32,
}

/// As the LSA reports them: ages in 100-nanosecond units.
#[derive(Clone, Copy, Debug)]
pub(crate) struct KerberosPolicy {
    pub(crate) enforce_logon_restrictions: bool,
    pub(crate) service_ticket: i64,
    pub(crate) user_ticket: i64,
    pub(crate) renewal: i64,
    pub(crate) clock_skew: i64,
}

/// The SIDs that name this domain's and its forest's administrator groups.
#[derive(Clone, Debug)]
pub(crate) struct DomainSids {
    pub(crate) domain: String,
    /// Unknown when the forest's root domain could not be identified.
    pub(crate) forest_root: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct BuiltinAccount {
    pub(crate) enabled: bool,
    /// Compared here and dropped; never reported.
    pub(crate) name: String,
}

pub(crate) trait HardeningSources {
    fn host(&self) -> HostFacts;
    /// An HKLM value from the 64-bit view.
    fn registry(&self, path: &str, value: &str) -> Read<RegistryValue>;
    /// The effective system audit policy of one subcategory.
    fn audit(&self, subcategory: u128) -> Read<AuditSetting>;
    /// Every SID granted a user right, as strings.
    fn right_holders(&self, right: &str) -> Read<Vec<String>>;
    /// `None` on a computer in no domain.
    fn domain(&self) -> Read<Option<DomainSids>>;
    fn account_policy(&self) -> Read<AccountPolicy>;
    /// Asked only on a domain controller.
    fn kerberos_policy(&self) -> Read<KerberosPolicy>;
    /// The built-in account with this relative id.
    fn builtin_account(&self, rid: u32) -> Read<BuiltinAccount>;
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u8,
    registry: Vec<RegistryTarget>,
    audit_policy: Vec<AuditTarget>,
    user_right: Vec<NamedTarget>,
    account_policy: Vec<NamedTarget>,
    builtin_account: Vec<AccountTarget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryTarget {
    path: String,
    value: String,
    #[serde(rename = "type")]
    kind: ValueType,
    #[cfg_attr(not(test), expect(dead_code, reason = "provenance; tests read it"))]
    rules: Vec<String>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ValueType {
    Dword,
    String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditTarget {
    subcategory: String,
    guid: String,
    #[cfg_attr(not(test), expect(dead_code, reason = "provenance; tests read it"))]
    rules: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamedTarget {
    name: String,
    #[cfg_attr(not(test), expect(dead_code, reason = "provenance; tests read it"))]
    rules: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountTarget {
    name: String,
    fields: Vec<String>,
    #[cfg_attr(not(test), expect(dead_code, reason = "provenance; tests read it"))]
    rules: Vec<String>,
}

const TARGETS: &str = include_str!("windows_hardening_targets.toml");

fn manifest() -> Option<Manifest> {
    let manifest: Manifest = toml::from_str(TARGETS).ok()?;
    (manifest.schema_version == 1).then_some(manifest)
}

#[derive(Serialize, Clone, Debug)]
pub(crate) struct HardeningSnapshot {
    schema_version: u8,
    /// When the collection started.
    collected_at: String,
    observations: Vec<Observation>,
}

/// One setting. A field that is missing was not established.
#[derive(Serialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
struct Observation {
    id: String,
    kind: &'static str,
    target: String,
    os_family: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_role: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    os_build: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    installation_type: Option<&'static str>,
    /// `denied` or `failed`: why the value is missing.
    #[serde(skip_serializing_if = "Option::is_none")]
    unreadable: Option<&'static str>,
    /// Registry values: `present` or `absent`.
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<&'static str>,
    /// `dword`, `string` or `other`.
    #[serde(skip_serializing_if = "Option::is_none")]
    value_type: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    number_value: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    audit_success: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    audit_failure: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    principals: Option<Vec<String>>,
    /// Accounts and groups holding the right that `principals` does not name.
    #[serde(skip_serializing_if = "Option::is_none")]
    other_principal_count: Option<usize>,
    /// `enabled` or `disabled`.
    #[serde(skip_serializing_if = "Option::is_none")]
    account_state: Option<&'static str>,
    /// `default` or `renamed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    name_state: Option<&'static str>,
}

impl Observation {
    fn unreadable<T>(&mut self, read: &Read<T>) {
        self.unreadable = match read {
            Read::Found(_) => None,
            Read::Denied => Some("denied"),
            Read::Failed => Some("failed"),
        };
    }
}

pub(crate) fn collect(src: &impl HardeningSources, now: SystemTime) -> HardeningSnapshot {
    let host = src.host();
    let row = |kind: &'static str, target: String| Observation {
        id: format!("{kind}:{target}"),
        kind,
        target,
        os_family: "windows",
        host_role: host.role.map(Role::name),
        os_build: host.os_build.clone().filter(|build| valid_build(build)),
        installation_type: installation_type(host.installation_type.as_deref()),
        ..Default::default()
    };
    let mut observations = vec![row("windows_host", "local".into())];
    // The settings are a server baseline, so a workstation reports none. A
    // computer whose role is unknown reports them all, and no rule decides.
    let targets = match host.role {
        Some(Role::Workstation) => None,
        _ => manifest(),
    };
    if let Some(targets) = targets {
        for target in &targets.registry {
            let mut row = row(
                "windows_registry",
                format!(r"HKLM\{}:{}", target.path, target.value),
            );
            let read = src.registry(&target.path, &target.value);
            registry(&mut row, target.kind, read);
            observations.push(row);
        }
        for target in &targets.audit_policy {
            let mut row = row("windows_audit_policy", target.subcategory.clone());
            let read = guid(&target.guid).map_or(Read::Failed, |guid| src.audit(guid));
            row.unreadable(&read);
            if let Read::Found(setting) = read {
                row.audit_success = Some(on(setting.success));
                row.audit_failure = Some(on(setting.failure));
            }
            observations.push(row);
        }
        let domain = src.domain();
        for target in &targets.user_right {
            let mut row = row("windows_user_right", target.name.clone());
            let read = src.right_holders(&target.name);
            right_holders(&mut row, read, &domain);
            observations.push(row);
        }
        let policy = src.account_policy();
        let kerberos = (host.role == Some(Role::DomainController)).then(|| src.kerberos_policy());
        for target in &targets.account_policy {
            let mut row = row("windows_account_policy", target.name.clone());
            account_policy(&mut row, &policy, kerberos.as_ref());
            observations.push(row);
        }
        for target in &targets.builtin_account {
            let mut row = row("windows_builtin_account", target.name.clone());
            builtin_account(&mut row, target, host.english, src);
            observations.push(row);
        }
    }
    HardeningSnapshot {
        schema_version: 1,
        collected_at: rfc3339(now),
        observations,
    }
}

/// Run one collection on its own thread and wait at most `timeout`. While an
/// earlier collection is still stuck, no second one starts. Without a result
/// the check-in carries no settings and the server keeps the last ones with
/// the time they were read.
pub(crate) fn collect_within(
    timeout: Duration,
    collect: impl FnOnce() -> HardeningSnapshot + Send + 'static,
) -> Option<HardeningSnapshot> {
    static COLLECTING: AtomicBool = AtomicBool::new(false);
    struct Collecting;
    impl Drop for Collecting {
        fn drop(&mut self) {
            COLLECTING.store(false, Ordering::Release);
        }
    }
    if COLLECTING.swap(true, Ordering::AcqRel) {
        return None;
    }
    let collecting = Collecting;
    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("windows-hardening".into())
        .spawn(move || {
            let snapshot = collect();
            drop(collecting);
            let _ = sender.send(snapshot);
        })
        .ok()?;
    receiver.recv_timeout(timeout).ok()
}

fn on(enabled: bool) -> &'static str {
    if enabled { "enabled" } else { "disabled" }
}

fn valid_build(build: &str) -> bool {
    (1..=6).contains(&build.len()) && build.bytes().all(|b| b.is_ascii_digit())
}

fn installation_type(value: Option<&str>) -> Option<&'static str> {
    match value? {
        "Server" => Some("server"),
        "Server Core" => Some("server_core"),
        "Client" => Some("client"),
        _ => None,
    }
}

fn registry(row: &mut Observation, expected: ValueType, read: Read<RegistryValue>) {
    row.unreadable(&read);
    let Read::Found(value) = read else { return };
    row.state = Some("present");
    match value {
        RegistryValue::Absent => row.state = Some("absent"),
        RegistryValue::OtherType => row.value_type = Some("other"),
        RegistryValue::Dword(number) => {
            row.value_type = Some("dword");
            if expected == ValueType::Dword {
                row.number_value = Some(number.into());
            }
        }
        RegistryValue::Text(text) => {
            row.value_type = Some("string");
            if expected == ValueType::String {
                let text = redact_accounts(&text);
                if text.len() <= MAX_TEXT && !text.chars().any(char::is_control) {
                    row.text_value = Some(text);
                } else {
                    row.unreadable = Some("failed");
                }
            }
        }
    }
}

const ACCOUNT_SID: &str = "S-1-5-21-";

/// A security descriptor can name a person's account by SID. Keep its shape
/// and drop the number.
fn redact_accounts(text: &str) -> String {
    let mut parts = text.split(ACCOUNT_SID);
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        out.push_str("S-1-5-21-*");
        out.push_str(part.trim_start_matches(|c: char| c.is_ascii_digit() || c == '-'));
    }
    out
}

/// A GUID in the hyphenated form, as the number `GUID::from_u128` takes.
fn guid(text: &str) -> Option<u128> {
    let hex = text.replace('-', "");
    (text.len() == 36 && hex.len() == 32)
        .then(|| u128::from_str_radix(&hex, 16).ok())
        .flatten()
}

/// A SID's string form from its bytes, or `None` when they are not one SID.
pub(crate) fn sid_string(bytes: &[u8]) -> Option<String> {
    let (&[revision, count, ..], Some(authority)) = (bytes, bytes.get(2..8)) else {
        return None;
    };
    let subauthorities = &bytes[8..];
    if revision != 1 || count > 15 || subauthorities.len() != usize::from(count) * 4 {
        return None;
    }
    let authority = authority.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b));
    let mut sid = format!("S-1-{authority}");
    for part in subauthorities.chunks_exact(4) {
        let part = u32::from_le_bytes([part[0], part[1], part[2], part[3]]);
        sid.push_str(&format!("-{part}"));
    }
    Some(sid)
}

/// SIDs that mean the same thing on every Windows computer, so reporting one
/// names no person, group or application of the customer's.
fn is_well_known(sid: &str) -> bool {
    const EXACT: &[&str] = &[
        "S-1-5-80-0", // All services
        // NT SERVICE\WdiServiceHost
        "S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420",
        "S-1-5-83-0", // Hyper-V virtual machines
        "S-1-5-90-0", // Window Manager group
    ];
    let parts: Vec<&str> = sid.split('-').skip(2).collect();
    matches!(
        parts.as_slice(),
        ["0" | "1" | "2" | "3" | "5", _] | ["5", "32", _]
    ) || EXACT.contains(&sid)
}

const DOMAIN_ADMINS_RID: &str = "512";
const ENTERPRISE_ADMINS_RID: &str = "519";

/// The holders a rule can name, and how many others there are. `None` when a
/// SID may be this domain's administrators and that could not be settled.
fn principals(
    holders: Vec<String>,
    domain: &Read<Option<DomainSids>>,
) -> Option<(Vec<String>, usize)> {
    let mut named = Vec::new();
    let mut others = 0;
    for sid in holders {
        if is_well_known(&sid) {
            named.push(sid);
            continue;
        }
        let group = match sid.rsplit_once('-') {
            Some((of, DOMAIN_ADMINS_RID)) if of.starts_with(ACCOUNT_SID) => match domain {
                Read::Found(Some(sids)) => (sids.domain == of).then_some("domain_admins"),
                Read::Found(None) => None,
                _ => return None,
            },
            Some((of, ENTERPRISE_ADMINS_RID)) if of.starts_with(ACCOUNT_SID) => match domain {
                Read::Found(Some(sids)) => {
                    (sids.forest_root.as_ref()? == of).then_some("enterprise_admins")
                }
                Read::Found(None) => None,
                _ => return None,
            },
            _ => None,
        };
        match group {
            Some(group) => named.push(group.into()),
            None => others += 1,
        }
    }
    named.sort();
    named.dedup();
    (named.len() <= MAX_PRINCIPALS).then_some((named, others))
}

fn right_holders(
    row: &mut Observation,
    read: Read<Vec<String>>,
    domain: &Read<Option<DomainSids>>,
) {
    row.unreadable(&read);
    let Read::Found(holders) = read else { return };
    match principals(holders, domain) {
        Some((named, others)) => {
            row.principals = Some(named);
            row.other_principal_count = Some(others);
        }
        None => row.unreadable = Some("failed"),
    }
}

/// `TIMEQ_FOREVER`.
const FOREVER: u32 = u32::MAX;
const MINUTE: u32 = 60;
const DAY: u32 = 24 * 60 * MINUTE;

/// Ages round towards a finding: a maximum up, a minimum down. A raw value
/// the policy editor cannot produce is left out.
fn account_value(name: &str, policy: &AccountPolicy) -> Option<i64> {
    let value = match name {
        "lockout_duration_minutes" => match policy.lockout_duration {
            FOREVER => 0,
            0 => return None,
            // Never 0, which would read as "until an administrator unlocks".
            seconds => (seconds / MINUTE).max(1),
        },
        "lockout_threshold" => policy.lockout_threshold,
        "lockout_reset_minutes" => match policy.lockout_reset {
            FOREVER => return None,
            seconds => seconds / MINUTE,
        },
        "password_history" => policy.history,
        "maximum_password_age_days" => match policy.max_age {
            FOREVER => 0,
            0 => return None,
            seconds => seconds.div_ceil(DAY),
        },
        "minimum_password_age_days" => match policy.min_age {
            FOREVER => return None,
            seconds => seconds / DAY,
        },
        "minimum_password_length" => policy.min_length,
        _ => return None,
    };
    Some(value.into())
}

fn kerberos_value(name: &str, policy: &KerberosPolicy) -> Option<i64> {
    const TICKS_PER_MINUTE: i64 = 60 * 10_000_000;
    const TICKS_PER_HOUR: i64 = 60 * TICKS_PER_MINUTE;
    const TICKS_PER_DAY: i64 = 24 * TICKS_PER_HOUR;
    // The policy editor stops at 99,999. Anything past it is a sentinel.
    let rounded = |ticks: i64, unit: i64| {
        (0..=99_999 * unit)
            .contains(&ticks)
            .then(|| ticks / unit + i64::from(ticks % unit != 0))
    };
    match name {
        "kerberos_enforce_logon_restrictions" => Some(policy.enforce_logon_restrictions.into()),
        "kerberos_service_ticket_minutes" => rounded(policy.service_ticket, TICKS_PER_MINUTE),
        "kerberos_user_ticket_hours" => rounded(policy.user_ticket, TICKS_PER_HOUR),
        "kerberos_renewal_days" => rounded(policy.renewal, TICKS_PER_DAY),
        "kerberos_clock_skew_minutes" => rounded(policy.clock_skew, TICKS_PER_MINUTE),
        _ => None,
    }
}

fn account_policy(
    row: &mut Observation,
    policy: &Read<AccountPolicy>,
    kerberos: Option<&Read<KerberosPolicy>>,
) {
    if row.target.starts_with("kerberos_") {
        // Not a domain controller, or not known to be one: no value to read.
        let Some(kerberos) = kerberos else { return };
        row.unreadable(kerberos);
        if let Read::Found(kerberos) = kerberos {
            row.number_value = kerberos_value(&row.target, kerberos);
        }
    } else {
        row.unreadable(policy);
        if let Read::Found(policy) = policy {
            row.number_value = account_value(&row.target, policy);
        }
    }
    if row.number_value.is_none() && row.unreadable.is_none() {
        row.unreadable = Some("failed");
    }
}

fn builtin_account(
    row: &mut Observation,
    target: &AccountTarget,
    english: bool,
    src: &impl HardeningSources,
) {
    let (rid, default_name) = match target.name.as_str() {
        "administrator" => (500, "Administrator"),
        "guest" => (501, "Guest"),
        _ => return,
    };
    let read = src.builtin_account(rid);
    row.unreadable(&read);
    let Read::Found(account) = read else { return };
    let wants = |field: &str| target.fields.iter().any(|wanted| wanted == field);
    if wants("account_state") {
        row.account_state = Some(on(account.enabled));
    }
    if wants("name_state") {
        row.name_state = if account.name.eq_ignore_ascii_case(default_name) {
            Some("default")
        } else {
            // Another language has its own default names, so a different name
            // there does not show that anyone renamed the account.
            english.then_some("renamed")
        };
    }
}

/// UTC with whole seconds. `civil_from_days` is Howard Hinnant's.
fn rfc3339(at: SystemTime) -> String {
    let seconds = at
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}
