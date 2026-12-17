//! The Windows reads behind `windows_hardening.rs`: registry values, the
//! effective system audit policy, local user rights and account policy, all
//! through documented read-only calls that return numbers and SIDs rather
//! than text in the server's language. Nothing here writes.

use std::ffi::OsString;
use std::ffi::c_void;
use std::os::windows::ffi::OsStringExt;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_PRIVILEGE_NOT_HELD,
    ERROR_SUCCESS, GetLastError, NTSTATUS, STATUS_ACCESS_DENIED, STATUS_NO_MORE_ENTRIES,
};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NERR_Success, NetApiBufferFree, NetUserGetInfo, NetUserModalsGet, UF_ACCOUNTDISABLE,
    USER_INFO_1, USER_MODALS_INFO_0, USER_MODALS_INFO_3,
};
use windows_sys::Win32::Networking::ActiveDirectory::{
    DS_DOMAIN_IN_FOREST, DS_DOMAIN_TRUSTSW, DSROLE_PRIMARY_DOMAIN_INFO_BASIC,
    DSROLE_UPGRADE_IN_PROGRESS, DsEnumerateDomainTrustsW, DsRole_RoleBackupDomainController,
    DsRole_RoleMemberServer, DsRole_RoleMemberWorkstation, DsRole_RolePrimaryDomainController,
    DsRole_RoleStandaloneServer, DsRole_RoleStandaloneWorkstation, DsRoleFreeMemory,
    DsRoleGetPrimaryDomainInformation, DsRolePrimaryDomainInfoBasic,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    AUDIT_POLICY_INFORMATION, AuditFree, AuditQuerySystemPolicy, LSA_ENUMERATION_INFORMATION,
    LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, LsaClose,
    LsaEnumerateAccountsWithUserRight, LsaFreeMemory, LsaOpenPolicy,
    LsaQueryDomainInformationPolicy, LsaQueryInformationPolicy, POLICY_ACCOUNT_DOMAIN_INFO,
    POLICY_AUDIT_EVENT_FAILURE, POLICY_AUDIT_EVENT_NONE, POLICY_AUDIT_EVENT_SUCCESS,
    POLICY_DNS_DOMAIN_INFO, POLICY_DOMAIN_KERBEROS_TICKET_INFO, POLICY_KERBEROS_VALIDATE_CLIENT,
    POLICY_LOOKUP_NAMES, POLICY_VIEW_LOCAL_INFORMATION, PolicyAccountDomainInformation,
    PolicyDnsDomainInformation, PolicyDomainKerberosTicketInformation,
};
use windows_sys::Win32::Security::{GetLengthSid, IsValidSid, LookupAccountSidW, PSID};
use windows_sys::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, REG_DWORD, REG_SZ, RegQueryValueExW,
};
use windows_sys::core::GUID;

use crate::windows_hardening::{
    AccountPolicy, AuditSetting, BuiltinAccount, DomainSids, HardeningSources, HostFacts,
    KerberosPolicy, Read, RegistryValue, Role, sid_string,
};
use crate::windows_host::{Key, Opened, WindowsHost, open_key, wide};
use crate::windows_posture::PostureSources;

/// No value a rule reads comes near this.
const MAX_REGISTRY_BYTES: usize = 4096;
/// More accounts than this holding one right is read as a failure.
const MAX_RIGHT_HOLDERS: u32 = 4096;
const MAX_FOREST_DOMAINS: u32 = 4096;
const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const INSTALL_LANGUAGE_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Nls\Language";

/// A buffer Windows allocated, given back to the call that frees it.
struct Owned<T> {
    data: *mut T,
    free: unsafe fn(*mut c_void),
}

impl<T> Owned<T> {
    /// The first element, or `None` when Windows returned no buffer.
    fn get(&self) -> Option<&T> {
        // SAFETY: a non-null buffer holds at least one initialized T for
        // every call that fills one, and lives until this is dropped.
        unsafe { self.data.as_ref() }
    }

    /// The first `count` elements, or `None` when Windows reported elements
    /// and returned no buffer.
    fn slice(&self, count: usize) -> Option<&[T]> {
        if self.data.is_null() {
            return (count == 0).then_some(&[]);
        }
        // SAFETY: the call that filled the buffer reported `count` elements.
        Some(unsafe { std::slice::from_raw_parts(self.data, count) })
    }
}

impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        if !self.data.is_null() {
            // SAFETY: the buffer came from the API `free` belongs to and is
            // freed once.
            unsafe { (self.free)(self.data.cast()) };
        }
    }
}

unsafe fn free_lsa(buffer: *mut c_void) {
    // SAFETY: the caller passes a buffer the LSA allocated.
    unsafe { LsaFreeMemory(buffer) };
}

unsafe fn free_audit(buffer: *mut c_void) {
    // SAFETY: the caller passes a buffer AuditQuerySystemPolicy allocated.
    unsafe { AuditFree(buffer) };
}

unsafe fn free_net(buffer: *mut c_void) {
    // SAFETY: the caller passes a buffer a Net* or Ds* call allocated.
    unsafe { NetApiBufferFree(buffer) };
}

unsafe fn free_role(buffer: *mut c_void) {
    // SAFETY: the caller passes a buffer DsRoleGetPrimaryDomainInformation
    // allocated.
    unsafe { DsRoleFreeMemory(buffer) };
}

fn refused<T>(error: u32) -> Read<T> {
    match error {
        ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD => Read::Denied,
        _ => Read::Failed,
    }
}

fn refused_status<T>(status: NTSTATUS) -> Read<T> {
    if status == STATUS_ACCESS_DENIED {
        Read::Denied
    } else {
        Read::Failed
    }
}

/// The text of a NUL-terminated string Windows returned.
fn text(string: *const u16) -> Option<String> {
    const LONGEST: usize = 1024;
    if string.is_null() {
        return None;
    }
    let mut units = Vec::new();
    for at in 0..LONGEST {
        // SAFETY: the string is NUL terminated and reading stops at the NUL.
        match unsafe { *string.add(at) } {
            0 => return OsString::from_wide(&units).into_string().ok(),
            unit => units.push(unit),
        }
    }
    None
}

fn lsa_text(string: &LSA_UNICODE_STRING) -> Option<String> {
    if string.Buffer.is_null() {
        return None;
    }
    // SAFETY: `Length` is the byte length of the initialized buffer.
    let units =
        unsafe { std::slice::from_raw_parts(string.Buffer, usize::from(string.Length) / 2) };
    OsString::from_wide(units).into_string().ok()
}

/// A SID's bytes as its string form.
fn sid_text(sid: PSID) -> Option<String> {
    // SAFETY: `sid` is null or points to a SID in a live Windows buffer;
    // GetLengthSid is called only on a SID Windows calls valid.
    let bytes = unsafe {
        if sid.is_null() || IsValidSid(sid) == 0 {
            return None;
        }
        std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize)
    };
    sid_string(bytes)
}

/// The local security policy, opened to read, closed on drop.
struct Policy(LSA_HANDLE);

impl Policy {
    fn open() -> Result<Self, NTSTATUS> {
        let attributes = LSA_OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<LSA_OBJECT_ATTRIBUTES>() as u32,
            ..Default::default()
        };
        let mut handle: LSA_HANDLE = 0;
        // SAFETY: a null system name means this computer; the other pointers
        // are valid for the call.
        let status = unsafe {
            LsaOpenPolicy(
                std::ptr::null(),
                &attributes,
                (POLICY_LOOKUP_NAMES | POLICY_VIEW_LOCAL_INFORMATION) as u32,
                &mut handle,
            )
        };
        if status == 0 {
            Ok(Self(handle))
        } else {
            Err(status)
        }
    }

    /// `T` must be the structure `class` returns.
    unsafe fn query<T>(&self, class: i32) -> Result<Owned<T>, NTSTATUS> {
        let mut data: *mut c_void = std::ptr::null_mut();
        // SAFETY: the handle is open and `data` is a valid out pointer.
        let status = unsafe { LsaQueryInformationPolicy(self.0, class, &mut data) };
        let data = Owned {
            data: data.cast::<T>(),
            free: free_lsa,
        };
        if status == 0 { Ok(data) } else { Err(status) }
    }
}

impl Drop for Policy {
    fn drop(&mut self) {
        // SAFETY: the handle came from LsaOpenPolicy and is closed once.
        unsafe { LsaClose(self.0) };
    }
}

/// The exact value, whatever its size: too large or malformed is a failure,
/// never a shortened value.
fn registry_value(key: &Key, name: &str) -> Read<RegistryValue> {
    let name = wide(name);
    let mut kind = 0u32;
    let mut buffer = [0u8; MAX_REGISTRY_BYTES];
    let mut size = buffer.len() as u32;
    // SAFETY: the key is open, `name` is NUL terminated and the data pointer
    // addresses `size` writable bytes.
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            std::ptr::null(),
            &mut kind,
            buffer.as_mut_ptr(),
            &mut size,
        )
    };
    match status {
        ERROR_SUCCESS => {}
        ERROR_FILE_NOT_FOUND => return Read::Found(RegistryValue::Absent),
        // A type no rule reads is an answer however long the value is.
        ERROR_MORE_DATA if kind != REG_DWORD && kind != REG_SZ => {
            return Read::Found(RegistryValue::OtherType);
        }
        error => return refused(error),
    }
    let Some(bytes) = buffer.get(..size as usize) else {
        return Read::Failed;
    };
    match kind {
        REG_DWORD => <[u8; 4]>::try_from(bytes).map_or(Read::Failed, |bytes| {
            Read::Found(RegistryValue::Dword(u32::from_le_bytes(bytes)))
        }),
        REG_SZ => {
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
                .collect();
            let end = units
                .iter()
                .rposition(|unit| *unit != 0)
                .map_or(0, |last| last + 1);
            // An odd length or text after a NUL is not one string.
            if bytes.len() % 2 != 0 || units[..end].contains(&0) {
                return Read::Failed;
            }
            OsString::from_wide(&units[..end])
                .into_string()
                .map_or(Read::Failed, |text| Read::Found(RegistryValue::Text(text)))
        }
        _ => Read::Found(RegistryValue::OtherType),
    }
}

fn registry_text(path: &str, value: &str) -> Option<String> {
    match HardeningSources::registry(&WindowsHost, path, value) {
        Read::Found(RegistryValue::Text(text)) => Some(text),
        _ => None,
    }
}

fn role() -> Option<Role> {
    let mut data: *mut u8 = std::ptr::null_mut();
    // SAFETY: a null server name means this computer; `data` is a valid out
    // pointer, freed by `Owned`.
    let status = unsafe {
        DsRoleGetPrimaryDomainInformation(std::ptr::null(), DsRolePrimaryDomainInfoBasic, &mut data)
    };
    let info = Owned {
        data: data.cast::<DSROLE_PRIMARY_DOMAIN_INFO_BASIC>(),
        free: free_role,
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let info = info.get()?;
    // A server being promoted or demoted is neither role yet.
    if info.Flags & DSROLE_UPGRADE_IN_PROGRESS != 0 {
        return None;
    }
    #[expect(
        non_upper_case_globals,
        reason = "the names Windows gives the machine roles"
    )]
    match info.MachineRole {
        DsRole_RoleStandaloneWorkstation | DsRole_RoleMemberWorkstation => Some(Role::Workstation),
        DsRole_RoleStandaloneServer => Some(Role::StandaloneServer),
        DsRole_RoleMemberServer => Some(Role::MemberServer),
        DsRole_RoleBackupDomainController | DsRole_RolePrimaryDomainController => {
            Some(Role::DomainController)
        }
        _ => None,
    }
}

/// The SID of the domain at the root of this forest.
fn forest_root(forest: &str) -> Option<String> {
    let mut data: *mut DS_DOMAIN_TRUSTSW = std::ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: a null server name means this computer; both out pointers are
    // valid, and `Owned` frees the buffer.
    let status = unsafe {
        DsEnumerateDomainTrustsW(std::ptr::null(), DS_DOMAIN_IN_FOREST, &mut data, &mut count)
    };
    let domains = Owned {
        data,
        free: free_net,
    };
    if status != ERROR_SUCCESS || count > MAX_FOREST_DOMAINS {
        return None;
    }
    domains
        .slice(count as usize)?
        .iter()
        .find(|domain| {
            text(domain.DnsDomainName).is_some_and(|name| name.eq_ignore_ascii_case(forest))
        })
        .and_then(|domain| sid_text(domain.DomainSid))
}

/// One level of the account policy; `T` must be the structure of `level`.
unsafe fn modals<T>(level: u32) -> Result<Owned<T>, u32> {
    let mut data: *mut u8 = std::ptr::null_mut();
    // SAFETY: a null server name means this computer; `data` is a valid out
    // pointer.
    let status = unsafe { NetUserModalsGet(std::ptr::null(), level, &mut data) };
    let data = Owned {
        data: data.cast::<T>(),
        free: free_net,
    };
    if status == NERR_Success {
        Ok(data)
    } else {
        Err(status)
    }
}

impl HardeningSources for WindowsHost {
    fn host(&self) -> HostFacts {
        let language = registry_text(INSTALL_LANGUAGE_KEY, "InstallLanguage")
            .and_then(|language| u16::from_str_radix(&language, 16).ok());
        HostFacts {
            role: role(),
            os_build: registry_text(CURRENT_VERSION, "CurrentBuildNumber"),
            installation_type: registry_text(CURRENT_VERSION, "InstallationType"),
            // The low ten bits are the primary language; 9 is English.
            english: language.is_some_and(|language| language & 0x3ff == 9),
        }
    }

    fn registry(&self, path: &str, value: &str) -> Read<RegistryValue> {
        match open_key(HKEY_LOCAL_MACHINE, path) {
            Opened::Key(key) => registry_value(&key, value),
            Opened::Missing => Read::Found(RegistryValue::Absent),
            Opened::Denied => Read::Denied,
            Opened::Failed => Read::Failed,
        }
    }

    fn audit(&self, subcategory: u128) -> Read<AuditSetting> {
        const KNOWN: u32 = (POLICY_AUDIT_EVENT_SUCCESS
            | POLICY_AUDIT_EVENT_FAILURE
            | POLICY_AUDIT_EVENT_NONE) as u32;
        let guid = GUID::from_u128(subcategory);
        let mut data: *mut AUDIT_POLICY_INFORMATION = std::ptr::null_mut();
        // SAFETY: one GUID is passed with a count of one; `data` is a valid
        // out pointer. GetLastError follows the call with nothing between.
        let (ok, error) = unsafe {
            let ok = AuditQuerySystemPolicy(&guid, 1, &mut data);
            (ok, GetLastError())
        };
        let data = Owned {
            data,
            free: free_audit,
        };
        if !ok {
            return refused(error);
        }
        let Some(info) = data.get() else {
            return Read::Failed;
        };
        let bits = info.AuditingInformation;
        let setting = AuditSetting {
            success: bits & POLICY_AUDIT_EVENT_SUCCESS as u32 != 0,
            failure: bits & POLICY_AUDIT_EVENT_FAILURE as u32 != 0,
        };
        let none = bits & POLICY_AUDIT_EVENT_NONE as u32 != 0;
        if bits & !KNOWN != 0 || (none && (setting.success || setting.failure)) {
            return Read::Failed;
        }
        Read::Found(setting)
    }

    fn right_holders(&self, right: &str) -> Read<Vec<String>> {
        let policy = match Policy::open() {
            Ok(policy) => policy,
            Err(status) => return refused_status(status),
        };
        let mut name = wide(right);
        // `wide` adds a NUL the counted string leaves out.
        let bytes = ((name.len() - 1) * 2) as u16;
        let name = LSA_UNICODE_STRING {
            Length: bytes,
            MaximumLength: bytes + 2,
            Buffer: name.as_mut_ptr(),
        };
        let mut data: *mut c_void = std::ptr::null_mut();
        let mut count = 0u32;
        // SAFETY: the policy is open, `name` points into a live buffer and
        // both out pointers are valid.
        let status =
            unsafe { LsaEnumerateAccountsWithUserRight(policy.0, &name, &mut data, &mut count) };
        let holders = Owned {
            data: data.cast::<LSA_ENUMERATION_INFORMATION>(),
            free: free_lsa,
        };
        let holders = match status {
            0 if count <= MAX_RIGHT_HOLDERS => holders
                .slice(count as usize)
                .and_then(|holders| holders.iter().map(|h| sid_text(h.Sid)).collect()),
            0 => None,
            STATUS_NO_MORE_ENTRIES => Some(Vec::new()),
            status => return refused_status(status),
        };
        match holders {
            // "Nobody holds it" satisfies some rules, so it is believed only
            // from a collector that can read all of the policy.
            Some(holders) if holders.is_empty() && !self.elevated() => Read::Denied,
            Some(holders) => Read::Found(holders),
            None => Read::Failed,
        }
    }

    fn domain(&self) -> Read<Option<DomainSids>> {
        // SAFETY: this class returns a POLICY_DNS_DOMAIN_INFO.
        let info = match Policy::open().and_then(|policy| unsafe {
            policy.query::<POLICY_DNS_DOMAIN_INFO>(PolicyDnsDomainInformation)
        }) {
            Ok(info) => info,
            Err(status) => return refused_status(status),
        };
        let Some(info) = info.get() else {
            return Read::Failed;
        };
        // Windows leaves the SID null on a computer in no domain.
        if info.Sid.is_null() {
            return Read::Found(None);
        }
        let Some(domain) = sid_text(info.Sid) else {
            return Read::Failed;
        };
        let forest = lsa_text(&info.DnsForestName).filter(|name| !name.is_empty());
        let own = lsa_text(&info.DnsDomainName);
        let forest_root = forest.and_then(|forest| {
            if own.is_some_and(|own| own.eq_ignore_ascii_case(&forest)) {
                Some(domain.clone())
            } else {
                forest_root(&forest)
            }
        });
        Read::Found(Some(DomainSids {
            domain,
            forest_root,
        }))
    }

    fn account_policy(&self) -> Read<AccountPolicy> {
        // SAFETY: level 0 returns USER_MODALS_INFO_0, level 3 USER_MODALS_INFO_3.
        let levels = unsafe {
            modals::<USER_MODALS_INFO_0>(0)
                .and_then(|passwords| Ok((passwords, modals::<USER_MODALS_INFO_3>(3)?)))
        };
        let (passwords, lockout) = match levels {
            Ok(levels) => levels,
            Err(error) => return refused(error),
        };
        let (Some(passwords), Some(lockout)) = (passwords.get(), lockout.get()) else {
            return Read::Failed;
        };
        Read::Found(AccountPolicy {
            min_length: passwords.usrmod0_min_passwd_len,
            history: passwords.usrmod0_password_hist_len,
            max_age: passwords.usrmod0_max_passwd_age,
            min_age: passwords.usrmod0_min_passwd_age,
            lockout_duration: lockout.usrmod3_lockout_duration,
            lockout_reset: lockout.usrmod3_lockout_observation_window,
            lockout_threshold: lockout.usrmod3_lockout_threshold,
        })
    }

    fn kerberos_policy(&self) -> Read<KerberosPolicy> {
        let policy = match Policy::open() {
            Ok(policy) => policy,
            Err(status) => return refused_status(status),
        };
        let mut data: *mut c_void = std::ptr::null_mut();
        // SAFETY: the policy is open and `data` is a valid out pointer.
        let status = unsafe {
            LsaQueryDomainInformationPolicy(
                policy.0,
                PolicyDomainKerberosTicketInformation,
                &mut data,
            )
        };
        let data = Owned {
            data: data.cast::<POLICY_DOMAIN_KERBEROS_TICKET_INFO>(),
            free: free_lsa,
        };
        if status != 0 {
            return refused_status(status);
        }
        data.get().map_or(Read::Failed, |info| {
            Read::Found(KerberosPolicy {
                enforce_logon_restrictions: info.AuthenticationOptions
                    & POLICY_KERBEROS_VALIDATE_CLIENT
                    != 0,
                service_ticket: info.MaxServiceTicketAge,
                user_ticket: info.MaxTicketAge,
                renewal: info.MaxRenewAge,
                clock_skew: info.MaxClockSkew,
            })
        })
    }

    /// Finds the account by its relative id, which a rename does not change.
    fn builtin_account(&self, rid: u32) -> Read<BuiltinAccount> {
        // SAFETY: this class returns a POLICY_ACCOUNT_DOMAIN_INFO.
        let accounts = match Policy::open().and_then(|policy| unsafe {
            policy.query::<POLICY_ACCOUNT_DOMAIN_INFO>(PolicyAccountDomainInformation)
        }) {
            Ok(accounts) => accounts,
            Err(status) => return refused_status(status),
        };
        let Some(accounts) = accounts.get() else {
            return Read::Failed;
        };
        let Some(mut sid) = account_sid(accounts.DomainSid, rid) else {
            return Read::Failed;
        };
        let mut name = [0u16; 256];
        let mut name_len = name.len() as u32;
        let mut domain = [0u16; 256];
        let mut domain_len = domain.len() as u32;
        let mut kind = 0;
        // SAFETY: `sid` holds a whole SID, both buffers hold the lengths
        // passed, and a null system name means this computer.
        let (found, error) = unsafe {
            let found = LookupAccountSidW(
                std::ptr::null(),
                sid.as_mut_ptr().cast(),
                name.as_mut_ptr(),
                &mut name_len,
                domain.as_mut_ptr(),
                &mut domain_len,
                &mut kind,
            );
            (found, GetLastError())
        };
        if found == 0 {
            return refused(error);
        }
        let mut data: *mut u8 = std::ptr::null_mut();
        // SAFETY: `name` is NUL terminated by the lookup above; a null server
        // name means this computer; `data` is a valid out pointer.
        let status = unsafe { NetUserGetInfo(std::ptr::null(), name.as_ptr(), 1, &mut data) };
        let user = Owned {
            data: data.cast::<USER_INFO_1>(),
            free: free_net,
        };
        if status != NERR_Success {
            return refused(status);
        }
        let (Some(user), Some(name)) = (user.get(), text(name.as_ptr())) else {
            return Read::Failed;
        };
        Read::Found(BuiltinAccount {
            enabled: user.usri1_flags & UF_ACCOUNTDISABLE == 0,
            name,
        })
    }
}

/// `domain` with `rid` added, as 32-bit words so the SID is aligned.
fn account_sid(domain: PSID, rid: u32) -> Option<Vec<u32>> {
    // SAFETY: `domain` is null or points to a SID in a live Windows buffer.
    let bytes = unsafe {
        if domain.is_null() || IsValidSid(domain) == 0 {
            return None;
        }
        std::slice::from_raw_parts(domain.cast::<u8>(), GetLengthSid(domain) as usize)
    };
    let mut bytes = bytes.to_vec();
    // The second byte counts the 32-bit parts; Windows allows 15.
    let count = bytes.get_mut(1).filter(|count| **count < 15)?;
    *count += 1;
    bytes.extend_from_slice(&rid.to_le_bytes());
    Some(
        bytes
            .chunks_exact(4)
            .map(|word| u32::from_ne_bytes([word[0], word[1], word[2], word[3]]))
            .collect(),
    )
}
