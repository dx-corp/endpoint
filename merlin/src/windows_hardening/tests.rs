use super::*;
use std::collections::{BTreeSet, HashMap};

const DOMAIN: &str = "S-1-5-21-10-20-30";
const ROOT: &str = "S-1-5-21-7-8-9";

/// A server whose every read answers, so a test changes one thing.
#[derive(Clone)]
struct FakeServer {
    host: HostFacts,
    registry: HashMap<String, Read<RegistryValue>>,
    audit: Read<AuditSetting>,
    holders: Read<Vec<String>>,
    domain: Read<Option<DomainSids>>,
    policy: Read<AccountPolicy>,
    kerberos: Read<KerberosPolicy>,
    account: Read<BuiltinAccount>,
}

impl HardeningSources for FakeServer {
    fn host(&self) -> HostFacts {
        self.host.clone()
    }
    fn registry(&self, path: &str, value: &str) -> Read<RegistryValue> {
        self.registry
            .get(&format!(r"{path}:{value}"))
            .cloned()
            .unwrap_or(Read::Found(RegistryValue::Absent))
    }
    fn audit(&self, _: u128) -> Read<AuditSetting> {
        self.audit.clone()
    }
    fn right_holders(&self, _: &str) -> Read<Vec<String>> {
        self.holders.clone()
    }
    fn domain(&self) -> Read<Option<DomainSids>> {
        self.domain.clone()
    }
    fn account_policy(&self) -> Read<AccountPolicy> {
        self.policy.clone()
    }
    fn kerberos_policy(&self) -> Read<KerberosPolicy> {
        assert_eq!(
            self.host.role,
            Some(Role::DomainController),
            "Kerberos policy is read only on a domain controller"
        );
        self.kerberos.clone()
    }
    fn builtin_account(&self, _: u32) -> Read<BuiltinAccount> {
        self.account.clone()
    }
}

fn policy() -> AccountPolicy {
    AccountPolicy {
        min_length: 14,
        history: 24,
        max_age: 60 * DAY,
        min_age: DAY,
        lockout_duration: 15 * MINUTE,
        lockout_reset: 15 * MINUTE,
        lockout_threshold: 3,
    }
}

const TICKS_PER_HOUR: i64 = 3600 * 10_000_000;

fn kerberos() -> KerberosPolicy {
    KerberosPolicy {
        enforce_logon_restrictions: true,
        service_ticket: 10 * TICKS_PER_HOUR,
        user_ticket: 10 * TICKS_PER_HOUR,
        renewal: 7 * 24 * TICKS_PER_HOUR,
        clock_skew: TICKS_PER_HOUR / 12,
    }
}

fn server(role: Role) -> FakeServer {
    FakeServer {
        host: HostFacts {
            role: Some(role),
            os_build: Some("20348".into()),
            installation_type: Some("Server Core".into()),
            english: true,
        },
        registry: HashMap::new(),
        audit: Read::Found(AuditSetting {
            success: true,
            failure: false,
        }),
        holders: Read::Found(vec!["S-1-5-32-544".into()]),
        domain: Read::Found(Some(DomainSids {
            domain: DOMAIN.into(),
            forest_root: Some(ROOT.into()),
        })),
        policy: Read::Found(policy()),
        kerberos: Read::Found(kerberos()),
        account: Read::Found(BuiltinAccount {
            enabled: false,
            name: "Guest".into(),
        }),
    }
}

fn rows(server: &FakeServer) -> Vec<Observation> {
    collect(server, SystemTime::UNIX_EPOCH).observations
}

fn row(server: &FakeServer, id: &str) -> Observation {
    rows(server)
        .into_iter()
        .find(|row| row.id == id)
        .unwrap_or_else(|| panic!("no row {id}"))
}

const LSA: &str = r"SYSTEM\CurrentControlSet\Control\Lsa";

fn with_registry(value: &str, read: Read<RegistryValue>) -> Observation {
    let mut server = server(Role::MemberServer);
    server.registry.insert(format!("{LSA}:{value}"), read);
    row(&server, &format!(r"windows_registry:HKLM\{LSA}:{value}"))
}

/// Whether a row holds any fact a rule could decide on.
fn decides(row: &Observation) -> bool {
    row.state.is_some()
        || row.value_type.is_some()
        || row.number_value.is_some()
        || row.text_value.is_some()
        || row.audit_success.is_some()
        || row.audit_failure.is_some()
        || row.principals.is_some()
        || row.other_principal_count.is_some()
        || row.account_state.is_some()
        || row.name_state.is_some()
}

#[test]
fn every_target_is_read_by_this_collector_and_names_its_stig_rule() {
    let manifest = manifest().expect("the packaged target list parses");
    let mut rules = Vec::new();
    for target in &manifest.registry {
        assert!(!target.path.starts_with('\\') && !target.path.ends_with('\\'));
        assert!(!target.path.contains(':') && !target.value.contains(':'));
        rules.extend(&target.rules);
    }
    for target in &manifest.audit_policy {
        assert!(guid(&target.guid).is_some(), "{}", target.subcategory);
        rules.extend(&target.rules);
    }
    for target in &manifest.user_right {
        assert!(target.name.starts_with("Se"), "{}", target.name);
        rules.extend(&target.rules);
    }
    for target in &manifest.account_policy {
        assert!(
            account_value(&target.name, &policy()).is_some()
                || kerberos_value(&target.name, &kerberos()).is_some(),
            "{} is not read",
            target.name
        );
        rules.extend(&target.rules);
    }
    for target in &manifest.builtin_account {
        assert!(!target.fields.is_empty());
        rules.extend(&target.rules);
    }
    assert!(rules.iter().all(|rule| rule.starts_with("WN22-")));
    let server = server(Role::DomainController);
    let ids: Vec<String> = rows(&server).into_iter().map(|row| row.id).collect();
    assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), ids.len());
}

#[test]
fn a_fully_readable_domain_controller_has_a_value_for_every_row() {
    for row in rows(&server(Role::DomainController)).iter().skip(1) {
        assert!(decides(row), "{row:?}");
        assert_eq!(row.unreadable, None, "{row:?}");
        assert_eq!(row.host_role, Some("domain_controller"));
        assert_eq!(row.os_build.as_deref(), Some("20348"));
        assert_eq!(row.installation_type, Some("server_core"));
    }
}

#[test]
fn a_read_windows_refused_or_could_not_finish_carries_no_fact() {
    fn unread<T>(denied: bool) -> Read<T> {
        if denied { Read::Denied } else { Read::Failed }
    }
    for denied in [true, false] {
        let mut server = server(Role::DomainController);
        for target in manifest().unwrap().registry {
            server
                .registry
                .insert(format!(r"{}:{}", target.path, target.value), unread(denied));
        }
        server.audit = unread(denied);
        server.holders = unread(denied);
        server.policy = unread(denied);
        server.kerberos = unread(denied);
        server.account = unread(denied);
        for row in rows(&server).iter().skip(1) {
            assert!(!decides(row), "{row:?}");
            let why = if denied { "denied" } else { "failed" };
            assert_eq!(row.unreadable, Some(why), "{row:?}");
        }
    }
}

#[test]
fn a_workstation_reports_only_what_kind_of_computer_it_is() {
    let rows = rows(&server(Role::Workstation));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "windows_host:local");
    assert_eq!(rows[0].host_role, Some("workstation"));
}

#[test]
fn a_server_of_unknown_role_says_so_on_every_row() {
    let mut server = server(Role::MemberServer);
    server.host.role = None;
    let rows = rows(&server);
    assert!(rows.len() > 1);
    assert!(rows.iter().all(|row| row.host_role.is_none()));
}

#[test]
fn every_server_reports_the_same_rows_whatever_its_role() {
    let ids = |role| -> Vec<String> { rows(&server(role)).into_iter().map(|row| row.id).collect() };
    assert_eq!(ids(Role::MemberServer), ids(Role::DomainController));
    assert_eq!(ids(Role::StandaloneServer), ids(Role::DomainController));
    // The domain-controller rows are there on a member server, without a value.
    let row = row(
        &server(Role::MemberServer),
        "windows_account_policy:kerberos_renewal_days",
    );
    assert!(!decides(&row));
}

#[test]
fn an_absent_registry_value_is_its_own_state() {
    let row = with_registry("NoLMHash", Read::Found(RegistryValue::Absent));
    assert_eq!((row.state, row.value_type), (Some("absent"), None));
    assert_eq!(row.number_value, None);
}

#[test]
fn a_registry_value_of_the_wrong_type_is_present_without_its_content() {
    for (value, kind) in [
        (RegistryValue::Text("1".into()), "string"),
        (RegistryValue::OtherType, "other"),
    ] {
        let row = with_registry("NoLMHash", Read::Found(value));
        assert_eq!((row.state, row.value_type), (Some("present"), Some(kind)));
        assert_eq!((row.number_value, row.text_value), (None, None));
    }
    let row = with_registry("RestrictRemoteSAM", Read::Found(RegistryValue::Dword(1)));
    assert_eq!((row.value_type, row.number_value), (Some("dword"), None));
}

#[test]
fn registry_text_never_names_an_account_and_never_breaks_the_check_in() {
    let text = |text: &str| {
        with_registry(
            "RestrictRemoteSAM",
            Read::Found(RegistryValue::Text(text.into())),
        )
    };
    let row = text("O:BAG:BAD:(A;;RC;;;BA)");
    assert_eq!(row.text_value.as_deref(), Some("O:BAG:BAD:(A;;RC;;;BA)"));
    let row = text("O:BAD:(A;;RC;;;S-1-5-21-1-2-3-1105)(A;;RC;;;BA)");
    assert_eq!(
        row.text_value.as_deref(),
        Some("O:BAD:(A;;RC;;;S-1-5-21-*)(A;;RC;;;BA)")
    );
    for unusable in ["two\r\nlines".to_string(), "x".repeat(MAX_TEXT + 1)] {
        let row = text(&unusable);
        assert_eq!(row.text_value, None);
        assert_eq!(row.unreadable, Some("failed"));
    }
}

fn holders(sids: &[&str], domain: Read<Option<DomainSids>>) -> Observation {
    let mut server = server(Role::MemberServer);
    server.holders = Read::Found(sids.iter().map(ToString::to_string).collect());
    server.domain = domain;
    row(&server, "windows_user_right:SeDenyNetworkLogonRight")
}

fn joined(forest_root: Option<&str>) -> Read<Option<DomainSids>> {
    Read::Found(Some(DomainSids {
        domain: DOMAIN.into(),
        forest_root: forest_root.map(Into::into),
    }))
}

#[test]
fn holders_are_fixed_windows_groups_this_domains_administrators_or_a_count() {
    let row = holders(
        &[
            "S-1-5-32-546",
            "S-1-5-21-10-20-30-512",
            "S-1-5-21-7-8-9-519",
            "S-1-5-114",
            // Another domain's administrators, a person, a service and an
            // application pool.
            "S-1-5-21-99-99-99-512",
            "S-1-5-21-10-20-30-1105",
            "S-1-5-80-1-2-3-4-5",
            "S-1-5-82-1-2-3-4-5",
        ],
        joined(Some(ROOT)),
    );
    assert_eq!(
        row.principals.as_deref().unwrap(),
        [
            "S-1-5-114",
            "S-1-5-32-546",
            "domain_admins",
            "enterprise_admins"
        ]
    );
    assert_eq!(row.other_principal_count, Some(4));
}

#[test]
fn nobody_holding_a_right_is_an_answer() {
    let row = holders(&[], joined(Some(ROOT)));
    assert_eq!(row.principals, Some(Vec::new()));
    assert_eq!(row.other_principal_count, Some(0));
}

#[test]
fn administrators_that_cannot_be_placed_leave_the_right_unread() {
    for (sid, domain) in [
        ("S-1-5-21-7-8-9-519", joined(None)),
        ("S-1-5-21-7-8-9-519", Read::Denied),
        ("S-1-5-21-10-20-30-512", Read::Failed),
    ] {
        let row = holders(&["S-1-5-32-546", sid], domain);
        assert!(!decides(&row), "{row:?}");
        assert_eq!(row.unreadable, Some("failed"));
    }
    // Outside a domain no such group exists, so it is someone else's.
    let row = holders(&["S-1-5-21-7-8-9-519"], Read::Found(None));
    assert_eq!(row.other_principal_count, Some(1));
}

#[test]
fn account_policy_keeps_the_meaning_of_zero_and_rounds_towards_a_finding() {
    let value = |name: &str, change: fn(&mut AccountPolicy)| {
        let mut policy = policy();
        change(&mut policy);
        account_value(name, &policy)
    };
    let duration = "lockout_duration_minutes";
    assert_eq!(value(duration, |_| ()), Some(15));
    assert_eq!(value(duration, |p| p.lockout_duration = FOREVER), Some(0));
    assert_eq!(value(duration, |p| p.lockout_duration = 30), Some(1));
    assert_eq!(value(duration, |p| p.lockout_duration = 0), None);
    let reset = "lockout_reset_minutes";
    assert_eq!(value(reset, |p| p.lockout_reset = 899), Some(14));
    assert_eq!(value(reset, |p| p.lockout_reset = FOREVER), None);
    let maximum = "maximum_password_age_days";
    assert_eq!(value(maximum, |p| p.max_age = 180 * DAY + 1), Some(181));
    assert_eq!(value(maximum, |p| p.max_age = FOREVER), Some(0));
    assert_eq!(value(maximum, |p| p.max_age = 0), None);
    let minimum = "minimum_password_age_days";
    assert_eq!(value(minimum, |p| p.min_age = DAY - 1), Some(0));
    assert_eq!(value("another_setting", |_| ()), None);
}

#[test]
fn kerberos_ages_round_up_and_a_sentinel_is_not_an_age() {
    let hours = |ticks| {
        let mut policy = kerberos();
        policy.user_ticket = ticks;
        kerberos_value("kerberos_user_ticket_hours", &policy)
    };
    assert_eq!(hours(10 * TICKS_PER_HOUR), Some(10));
    assert_eq!(hours(10 * TICKS_PER_HOUR + 1), Some(11));
    assert_eq!(hours(0), Some(0));
    assert_eq!(hours(i64::MAX), None);
    assert_eq!(hours(i64::MIN), None);
    let mut server = server(Role::DomainController);
    server.kerberos = Read::Found(KerberosPolicy {
        renewal: i64::MAX,
        ..kerberos()
    });
    let row = row(&server, "windows_account_policy:kerberos_renewal_days");
    assert_eq!((row.number_value, row.unreadable), (None, Some("failed")));
}

#[test]
fn a_builtin_account_is_renamed_only_where_its_default_name_is_known() {
    let name_state = |name: &str, english: bool| {
        let mut server = server(Role::MemberServer);
        server.host.english = english;
        server.account = Read::Found(BuiltinAccount {
            enabled: true,
            name: name.into(),
        });
        let row = row(&server, "windows_builtin_account:guest");
        assert_eq!(row.account_state, Some("enabled"));
        row.name_state
    };
    assert_eq!(name_state("guest", true), Some("default"));
    assert_eq!(name_state("visitor", true), Some("renamed"));
    assert_eq!(name_state("Guest", false), Some("default"));
    assert_eq!(name_state("Invité", false), None);
}

#[test]
fn nothing_reported_carries_an_account_name_or_an_account_sid() {
    let mut server = server(Role::MemberServer);
    server.holders = Read::Found(vec![format!("{DOMAIN}-1105"), format!("{DOMAIN}-512")]);
    server.account = Read::Found(BuiltinAccount {
        enabled: true,
        name: "jane.admin".into(),
    });
    let body = serde_json::to_string(&collect(&server, SystemTime::now())).unwrap();
    assert!(!body.contains("jane.admin"));
    assert!(!body.contains(ACCOUNT_SID));
}

/// The server's test (`server/device_windows_hardening_test.go`) accepts this
/// same file, so the two ends cannot drift apart unnoticed.
#[test]
fn the_server_accepts_the_rows_this_collector_sends() {
    let mut server = server(Role::DomainController);
    for (value, read) in [
        ("NoLMHash", Read::Found(RegistryValue::Dword(1))),
        (
            "RestrictRemoteSAM",
            Read::Found(RegistryValue::Text(
                "O:BAG:BAD:(A;;RC;;;BA)(A;;RC;;;S-1-5-21-1-2-3-1105)".into(),
            )),
        ),
        ("RestrictAnonymous", Read::Denied),
    ] {
        server.registry.insert(format!("{LSA}:{value}"), read);
    }
    server.holders = Read::Found(vec![
        "S-1-5-32-546".into(),
        format!("{DOMAIN}-512"),
        format!("{ROOT}-519"),
        format!("{DOMAIN}-1105"),
    ]);
    let sent = serde_json::to_value(collect(&server, SystemTime::UNIX_EPOCH)).unwrap();
    let accepted: serde_json::Value = serde_json::from_str(include_str!(
        "../../../server/testdata/windows-hardening.json"
    ))
    .unwrap();
    assert_eq!(sent["schema_version"], accepted["schema_version"]);
    assert_eq!(sent["collected_at"], accepted["collected_at"]);
    let sent = sent["observations"].as_array().unwrap();
    for row in accepted["observations"].as_array().unwrap() {
        let matching = sent.iter().find(|sent| sent["id"] == row["id"]);
        assert_eq!(matching, Some(row));
    }
}

#[test]
fn sids_parse_exactly_or_not_at_all() {
    let administrators = [1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 2, 0, 0];
    assert_eq!(sid_string(&administrators).as_deref(), Some("S-1-5-32-544"));
    assert_eq!(sid_string(&administrators[..15]), None);
    assert_eq!(sid_string(&[]), None);
    let mut wrong_revision = administrators;
    wrong_revision[0] = 2;
    assert_eq!(sid_string(&wrong_revision), None);
}

#[test]
fn collection_time_is_utc_rfc3339() {
    let at = |seconds| rfc3339(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds));
    assert_eq!(at(0), "1970-01-01T00:00:00Z");
    assert_eq!(at(951_827_696), "2000-02-29T12:34:56Z");
    assert_eq!(at(1_798_761_599), "2026-12-31T23:59:59Z");
}

/// One test, because only one collection runs at a time in a process.
#[test]
fn a_stuck_collection_costs_the_settings_and_starts_no_second_one() {
    let snapshot = || collect(&server(Role::MemberServer), SystemTime::UNIX_EPOCH);
    let wait = Duration::from_secs(30);
    assert!(collect_within(wait, snapshot).is_some());
    let (release, held) = mpsc::channel::<()>();
    let (finished, done) = mpsc::channel::<()>();
    let stuck = move || {
        let _ = held.recv();
        let snapshot = snapshot();
        let _ = finished.send(());
        snapshot
    };
    assert!(collect_within(Duration::from_millis(20), stuck).is_none());
    assert!(collect_within(wait, snapshot).is_none(), "still stuck");
    release.send(()).unwrap();
    done.recv_timeout(wait).unwrap();
    let mut recovered = false;
    for _ in 0..500 {
        recovered = collect_within(wait, snapshot).is_some();
        if recovered {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(recovered, "a finished collection lets the next one start");
}
