pub(super) fn assert_linux_posture(posture: &serde_json::Value) {
    assert_eq!(posture["schema_version"].as_u64(), Some(2));
    let checks = posture["checks"].as_object().unwrap();
    for name in [
        "secure_boot",
        "tpm2",
        "measured_boot",
        "kernel_lockdown",
        "disk_encryption",
        "firewall",
        "os_updates",
        "auto_updates",
        "endpoint_protection",
        "remote_access",
        "removable_media",
    ] {
        assert!(checks.get(name).is_some_and(serde_json::Value::is_object));
    }
    // A graphical session adds the password-manager check; headless hosts omit
    // it. AI agent checks appear only for clients whose settings files exist.
    let ai_agent_checks = checks
        .keys()
        .filter(|name| name.starts_with("ai_agent_approval_"))
        .count() as u64;
    assert_eq!(
        posture["coverage"]["checks_total"].as_u64(),
        Some(11 + u64::from(checks.contains_key("password_manager")) + ai_agent_checks)
    );
    assert!(
        checks
            .get("password_manager")
            .is_none_or(serde_json::Value::is_object)
    );
}

pub(super) fn assert_linux_hardening(hardening: &serde_json::Value) {
    assert_eq!(hardening["schema_version"].as_u64(), Some(1));
    let timestamp = hardening["collected_at"].as_str().unwrap();
    assert!(timestamp.contains('T') && timestamp.ends_with('Z'));
    let observations = hardening["observations"].as_array().unwrap();
    // Kubernetes rows depend on the computer running the test.
    let manifest_rows = observations
        .iter()
        .filter(|row| !row["kind"].as_str().unwrap().starts_with("kubernetes_"))
        .count();
    assert_eq!(manifest_rows, 161);
    let mut ids = std::collections::BTreeSet::new();
    for row in observations {
        assert_eq!(row["os_family"], "linux");
        assert!(ids.insert(row["id"].as_str().unwrap()));
        assert_eq!(
            row["id"].as_str().unwrap(),
            format!(
                "{}:{}",
                row["kind"].as_str().unwrap(),
                row["target"].as_str().unwrap()
            )
        );
        assert!(row.get("status").is_none());
        assert!(row.get("compliant").is_none());
    }
}
