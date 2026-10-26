//! Owned WFP sessions. No live API is exercised by unit tests.
//! Persistent sessions accept only exact-application denies; they never install
//! a persistent global default deny. Replacements are one WFP transaction.
use super::wfp::{validate_app_path, Guid, WfpAction, WfpCondition, WfpFilterSpec};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleLifetime {
    Dynamic,
    Persistent,
}

#[derive(Debug, Clone)]
struct Owner {
    tag: Vec<u8>,
    provider: Guid,
    sublayer: Guid,
}

fn scoped_guid(tag: &[u8], kind: &[u8]) -> Guid {
    let mut hash = Sha256::new();
    hash.update(b"dlp-agent/wfp-owned/v1\0");
    hash.update(tag);
    hash.update([0]);
    hash.update(kind);
    let bytes: [u8; 32] = hash.finalize().into();
    Guid(u128::from_be_bytes(bytes[..16].try_into().unwrap()))
}

impl Owner {
    fn new(scope: &str, lifetime: RuleLifetime) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !scope.is_empty()
                && scope.len() <= 128
                && scope
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
            "WFP scope must be 1..128 ASCII letters, digits, '.', '_' or '-'"
        );
        let mut tag = format!("dlp-agent/wfp-owned/v1/{scope}").into_bytes();
        // Each dynamic owner is independent, even when two manual monitors run.
        // Persistent scopes deliberately survive process death and reconnect.
        if lifetime == RuleLifetime::Dynamic {
            tag.extend_from_slice(&rand::random::<u128>().to_be_bytes());
        }
        Ok(Self {
            provider: scoped_guid(&tag, b"provider"),
            sublayer: scoped_guid(&tag, b"sublayer"),
            tag,
        })
    }
    fn filter_key(&self, spec: &WfpFilterSpec, position: usize) -> Guid {
        scoped_guid(&self.tag, format!("filter/{position}/{spec:?}").as_bytes())
    }
}

fn plan_keys_match(owner: &Owner, specs: &[WfpFilterSpec], actual: &[Guid]) -> bool {
    let expected: std::collections::BTreeSet<_> = specs
        .iter()
        .enumerate()
        .map(|(i, spec)| owner.filter_key(spec, i).0)
        .collect();
    actual.len() == specs.len()
        && actual
            .iter()
            .map(|key| key.0)
            .collect::<std::collections::BTreeSet<_>>()
            == expected
}

fn validate(specs: &[WfpFilterSpec], lifetime: RuleLifetime) -> anyhow::Result<()> {
    anyhow::ensure!(specs.len() <= 262_144, "too many WFP filters");
    for spec in specs {
        let mut apps = 0;
        for condition in &spec.conditions {
            if let WfpCondition::AppId(path) = condition {
                validate_app_path(path)?;
                apps += 1;
            }
            if let WfpCondition::RemoteAddress(cidr) = condition {
                anyhow::ensure!(
                    cidr.prefix <= if cidr.is_v4() { 32 } else { 128 },
                    "invalid WFP address prefix"
                );
            }
        }
        anyhow::ensure!(
            apps <= 1,
            "a WFP filter must not have multiple application identities"
        );
        if lifetime == RuleLifetime::Persistent {
            anyhow::ensure!(
                spec.action == WfpAction::Block && apps == 1 && spec.conditions.len() == 1,
                "persistent WFP policies permit only exact-application denies"
            );
        }
    }
    Ok(())
}

/// Keep this owner alive for dynamic enforcement. Persistent filters survive
/// Drop, service termination and reboot; removal is explicit via `clear`.
/// The scope is an ownership boundary, not an authorization boundary: callers
/// must authenticate policy and serialize writers for a persistent scope.
pub struct RuleSession {
    #[cfg(windows)]
    inner: native::Session,
}

impl RuleSession {
    pub fn open(scope: &str, lifetime: RuleLifetime) -> anyhow::Result<Self> {
        let owner = Owner::new(scope, lifetime)?;
        #[cfg(windows)]
        {
            Ok(Self {
                inner: native::Session::open(owner, lifetime)?,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = owner;
            anyhow::bail!("live WFP requires Windows")
        }
    }
    /// Atomically replace just this scope's filters. On failure the prior
    /// committed filter set stays installed; no partial policy is exposed.
    pub fn replace(&mut self, specs: &[WfpFilterSpec]) -> anyhow::Result<usize> {
        #[cfg(windows)]
        {
            self.inner.replace(specs)
        }
        #[cfg(not(windows))]
        {
            let _ = specs;
            anyhow::bail!("live WFP requires Windows")
        }
    }
    pub fn clear(&mut self) -> anyhow::Result<()> {
        self.replace(&[]).map(|_| ())
    }
    /// Read the currently installed, ownership-verified filters from WFP.
    pub fn installed_count(&self) -> anyhow::Result<usize> {
        #[cfg(windows)]
        {
            self.inner.installed_count()
        }
        #[cfg(not(windows))]
        {
            anyhow::bail!("live WFP requires Windows")
        }
    }
    /// Verify the currently installed scope-owned filter identities against the
    /// complete desired plan. Keys bind the path, direction, action and weight.
    /// This checks BFE state, not protection against a privileged policy editor.
    pub fn verify(&self, specs: &[WfpFilterSpec]) -> anyhow::Result<bool> {
        #[cfg(windows)]
        {
            self.inner.verify(specs)
        }
        #[cfg(not(windows))]
        {
            let _ = specs;
            anyhow::bail!("live WFP requires Windows")
        }
    }
}

/// Read-only recovery probe. Opens the WFP engine but creates/changes no object.
pub fn persistent_installed_count(scope: &str) -> anyhow::Result<usize> {
    let owner = Owner::new(scope, RuleLifetime::Persistent)?;
    #[cfg(windows)]
    {
        native::probe(&owner)
    }
    #[cfg(not(windows))]
    {
        let _ = owner;
        anyhow::bail!("live WFP requires Windows")
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
    use windows::Win32::Security::PSECURITY_DESCRIPTOR;

    fn check(rc: u32, operation: &str) -> anyhow::Result<()> {
        anyhow::ensure!(rc == 0, "{operation} failed: {rc:#x}");
        Ok(())
    }
    struct Engine(HANDLE);
    impl Drop for Engine {
        fn drop(&mut self) {
            unsafe {
                let _ = FwpmEngineClose0(self.0);
            }
        }
    }
    impl Engine {
        fn open(dynamic: bool) -> anyhow::Result<Self> {
            let mut session = FWPM_SESSION0::default();
            if dynamic {
                session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            }
            session.txnWaitTimeoutInMSec = 1000;
            let mut handle = HANDLE::default();
            unsafe {
                check(
                    FwpmEngineOpen0(PCWSTR::null(), 10, None, Some(&session), &mut handle),
                    "FwpmEngineOpen0",
                )?;
            }
            Ok(Self(handle))
        }
    }
    struct Transaction(HANDLE, bool);
    impl Transaction {
        fn begin(engine: HANDLE) -> anyhow::Result<Self> {
            unsafe {
                check(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0")?;
            }
            Ok(Self(engine, false))
        }
        fn commit(mut self) -> anyhow::Result<()> {
            unsafe {
                check(FwpmTransactionCommit0(self.0), "FwpmTransactionCommit0")?;
            }
            self.1 = true;
            Ok(())
        }
    }
    impl Drop for Transaction {
        fn drop(&mut self) {
            if !self.1 {
                unsafe {
                    let _ = FwpmTransactionAbort0(self.0);
                }
            }
        }
    }
    struct WfpMemory<T>(*mut T);
    impl<T> Drop for WfpMemory<T> {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let mut p = self.0.cast();
                    FwpmFreeMemory0(&mut p);
                }
            }
        }
    }
    fn blob(tag: &[u8]) -> FWP_BYTE_BLOB {
        FWP_BYTE_BLOB {
            size: tag.len() as u32,
            data: tag.as_ptr() as *mut u8,
        }
    }
    unsafe fn has_tag(data: &FWP_BYTE_BLOB, tag: &[u8]) -> bool {
        data.size as usize == tag.len()
            && !data.data.is_null()
            && std::slice::from_raw_parts(data.data, data.size as usize) == tag
    }
    fn ensure_objects(engine: HANDLE, owner: &Owner, lifetime: RuleLifetime) -> anyhow::Result<()> {
        const ALREADY_EXISTS: u32 = 0x8032_0009;
        let mut name: Vec<u16> = "DLP scoped network policy"
            .encode_utf16()
            .chain([0])
            .collect();
        let mut provider_key = GUID::from_u128(owner.provider.0);
        let mut provider = FWPM_PROVIDER0::default();
        provider.providerKey = provider_key;
        provider.displayData.name = PWSTR(name.as_mut_ptr());
        provider.providerData = blob(&owner.tag);
        if lifetime == RuleLifetime::Persistent {
            provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        }
        unsafe {
            let rc = FwpmProviderAdd0(engine, &provider, PSECURITY_DESCRIPTOR::default());
            if rc == ALREADY_EXISTS {
                let mut p = std::ptr::null_mut();
                check(
                    FwpmProviderGetByKey0(engine, &provider_key, &mut p),
                    "FwpmProviderGetByKey0",
                )?;
                let mem = WfpMemory(p);
                anyhow::ensure!(
                    !mem.0.is_null()
                        && has_tag(&(*mem.0).providerData, &owner.tag)
                        && ((*mem.0).flags & FWPM_PROVIDER_FLAG_PERSISTENT) == provider.flags,
                    "refusing foreign/mismatched WFP provider"
                );
            } else {
                check(rc, "FwpmProviderAdd0")?;
            }
            let mut sub = FWPM_SUBLAYER0::default();
            sub.subLayerKey = GUID::from_u128(owner.sublayer.0);
            sub.displayData.name = PWSTR(name.as_mut_ptr());
            sub.providerKey = &mut provider_key;
            sub.providerData = blob(&owner.tag);
            sub.weight = 0x8000;
            if lifetime == RuleLifetime::Persistent {
                sub.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
            }
            let rc = FwpmSubLayerAdd0(engine, &sub, PSECURITY_DESCRIPTOR::default());
            if rc == ALREADY_EXISTS {
                let mut p = std::ptr::null_mut();
                check(
                    FwpmSubLayerGetByKey0(engine, &sub.subLayerKey, &mut p),
                    "FwpmSubLayerGetByKey0",
                )?;
                let mem = WfpMemory(p);
                anyhow::ensure!(
                    !mem.0.is_null()
                        && !(*mem.0).providerKey.is_null()
                        && *(*mem.0).providerKey == provider_key
                        && has_tag(&(*mem.0).providerData, &owner.tag)
                        && ((*mem.0).flags & FWPM_SUBLAYER_FLAG_PERSISTENT) == sub.flags,
                    "refusing foreign/mismatched WFP sublayer"
                );
            } else {
                check(rc, "FwpmSubLayerAdd0")?;
            }
        }
        Ok(())
    }
    struct Enumeration(HANDLE, HANDLE);
    impl Drop for Enumeration {
        fn drop(&mut self) {
            unsafe {
                let _ = FwpmFilterDestroyEnumHandle0(self.0, self.1);
            }
        }
    }
    fn owned_entries(engine: HANDLE, owner: &Owner) -> anyhow::Result<Vec<(u64, Guid)>> {
        let mut handle = HANDLE::default();
        unsafe {
            check(
                FwpmFilterCreateEnumHandle0(engine, None, &mut handle),
                "FwpmFilterCreateEnumHandle0",
            )?;
        }
        let enumeration = Enumeration(engine, handle);
        let mut ids = Vec::new();
        let mut total = 0usize;
        loop {
            let mut entries = std::ptr::null_mut();
            let mut count = 0;
            unsafe {
                check(
                    FwpmFilterEnum0(engine, enumeration.1, 256, &mut entries, &mut count),
                    "FwpmFilterEnum0",
                )?;
                let mem = WfpMemory(entries);
                if count == 0 {
                    break;
                }
                anyhow::ensure!(!mem.0.is_null(), "WFP returned a null enumeration");
                total += count as usize;
                anyhow::ensure!(total <= 500_000, "WFP enumeration limit exceeded");
                for &p in std::slice::from_raw_parts(mem.0, count as usize) {
                    if !p.is_null() {
                        let f = &*p;
                        if !f.providerKey.is_null()
                            && *f.providerKey == GUID::from_u128(owner.provider.0)
                            && f.subLayerKey == GUID::from_u128(owner.sublayer.0)
                            && has_tag(&f.providerData, &owner.tag)
                        {
                            ids.push((f.filterId, Guid(f.filterKey.to_u128())));
                        }
                    }
                }
            }
        }
        Ok(ids)
    }
    pub(super) struct Session {
        engine: Engine,
        owner: Owner,
        lifetime: RuleLifetime,
    }
    impl Session {
        pub(super) fn open(owner: Owner, lifetime: RuleLifetime) -> anyhow::Result<Self> {
            let engine = Engine::open(lifetime == RuleLifetime::Dynamic)?;
            let transaction = Transaction::begin(engine.0)?;
            ensure_objects(engine.0, &owner, lifetime)?;
            transaction.commit()?;
            Ok(Self {
                engine,
                owner,
                lifetime,
            })
        }
        pub(super) fn installed_count(&self) -> anyhow::Result<usize> {
            Ok(owned_entries(self.engine.0, &self.owner)?.len())
        }
        pub(super) fn verify(&self, specs: &[WfpFilterSpec]) -> anyhow::Result<bool> {
            validate(specs, self.lifetime)?;
            let actual: Vec<_> = owned_entries(self.engine.0, &self.owner)?
                .into_iter()
                .map(|(_, key)| key)
                .collect();
            Ok(plan_keys_match(&self.owner, specs, &actual))
        }
        pub(super) fn replace(&mut self, specs: &[WfpFilterSpec]) -> anyhow::Result<usize> {
            validate(specs, self.lifetime)?;
            // Resolve all app ids before beginning a write transaction. Resolution
            // failure never disturbs the current committed policy.
            let prepared: Vec<_> = specs
                .iter()
                .map(Prepared::new)
                .collect::<anyhow::Result<_>>()?;
            let transaction = Transaction::begin(self.engine.0)?;
            for (id, _) in owned_entries(self.engine.0, &self.owner)? {
                unsafe {
                    check(
                        FwpmFilterDeleteById0(self.engine.0, id),
                        "FwpmFilterDeleteById0",
                    )?;
                }
            }
            for (position, (spec, prepared)) in specs.iter().zip(&prepared).enumerate() {
                add(
                    self.engine.0,
                    &self.owner,
                    self.lifetime,
                    position,
                    spec,
                    prepared,
                )?;
            }
            transaction.commit()?;
            Ok(specs.len())
        }
    }
    pub(super) fn probe(owner: &Owner) -> anyhow::Result<usize> {
        let engine = Engine::open(false)?;
        Ok(owned_entries(engine.0, owner)?.len())
    }
    struct Prepared {
        app: Option<WfpMemory<FWP_BYTE_BLOB>>,
    }
    impl Prepared {
        fn new(spec: &WfpFilterSpec) -> anyhow::Result<Self> {
            let mut app = None;
            for c in &spec.conditions {
                if let WfpCondition::AppId(path) = c {
                    let path: Vec<u16> =
                        path.replace('/', "\\").encode_utf16().chain([0]).collect();
                    let mut raw = std::ptr::null_mut();
                    unsafe {
                        check(
                            FwpmGetAppIdFromFileName0(PCWSTR(path.as_ptr()), &mut raw),
                            "FwpmGetAppIdFromFileName0",
                        )?;
                    }
                    anyhow::ensure!(!raw.is_null(), "WFP returned a null app identity");
                    app = Some(WfpMemory(raw));
                }
            }
            Ok(Self { app })
        }
    }
    fn add(
        engine: HANDLE,
        owner: &Owner,
        lifetime: RuleLifetime,
        position: usize,
        spec: &WfpFilterSpec,
        prepared: &Prepared,
    ) -> anyhow::Result<()> {
        let mut conditions = Vec::new();
        let mut v4: Vec<Box<FWP_V4_ADDR_AND_MASK>> = Vec::new();
        let mut v6: Vec<Box<FWP_V6_ADDR_AND_MASK>> = Vec::new();
        for c in &spec.conditions {
            let mut fc = FWPM_FILTER_CONDITION0::default();
            fc.matchType = FWP_MATCH_EQUAL;
            match c {
                WfpCondition::AppId(_) => {
                    fc.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                    fc.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                    fc.conditionValue.Anonymous.byteBlob =
                        prepared.app.as_ref().expect("validated app id").0;
                }
                WfpCondition::RemoteAddress(cidr) => {
                    fc.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                    match cidr.base {
                        std::net::IpAddr::V4(ip) => {
                            let mut value = Box::new(FWP_V4_ADDR_AND_MASK {
                                addr: u32::from(ip),
                                mask: if cidr.prefix == 0 {
                                    0
                                } else {
                                    u32::MAX << (32 - cidr.prefix)
                                },
                            });
                            fc.conditionValue.r#type = FWP_V4_ADDR_MASK;
                            fc.conditionValue.Anonymous.v4AddrMask = value.as_mut();
                            v4.push(value);
                        }
                        std::net::IpAddr::V6(ip) => {
                            let mut value = Box::new(FWP_V6_ADDR_AND_MASK {
                                addr: ip.octets(),
                                prefixLength: cidr.prefix,
                            });
                            fc.conditionValue.r#type = FWP_V6_ADDR_MASK;
                            fc.conditionValue.Anonymous.v6AddrMask = value.as_mut();
                            v6.push(value);
                        }
                    }
                }
                WfpCondition::RemotePort(port) => {
                    fc.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                    fc.conditionValue.r#type = FWP_UINT16;
                    fc.conditionValue.Anonymous.uint16 = *port;
                }
            }
            conditions.push(fc);
        }
        let mut filter = FWPM_FILTER0::default();
        let mut name: Vec<u16> = spec.name.encode_utf16().chain([0]).collect();
        let mut provider = GUID::from_u128(owner.provider.0);
        let mut weight = spec.weight;
        filter.filterKey = GUID::from_u128(owner.filter_key(spec, position).0);
        filter.displayData.name = PWSTR(name.as_mut_ptr());
        filter.providerKey = &mut provider;
        filter.providerData = blob(&owner.tag);
        filter.layerKey = GUID::from_u128(super::super::wfp::layer_guid(spec.layer));
        filter.subLayerKey = GUID::from_u128(owner.sublayer.0);
        filter.weight.r#type = FWP_UINT64;
        filter.weight.Anonymous.uint64 = &mut weight;
        if lifetime == RuleLifetime::Persistent {
            filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
        }
        filter.numFilterConditions = conditions.len() as u32;
        filter.filterCondition = if conditions.is_empty() {
            std::ptr::null_mut()
        } else {
            conditions.as_mut_ptr()
        };
        // Ordinary (soft) permits do not override another security product's
        // blocks. No CLEAR_ACTION_RIGHT or permit-if-callout-unregistered flags.
        filter.action.r#type = match spec.action {
            WfpAction::Permit => FWP_ACTION_PERMIT,
            WfpAction::Block => FWP_ACTION_BLOCK,
        };
        unsafe {
            check(
                FwpmFilterAdd0(engine, &filter, PSECURITY_DESCRIPTOR::default(), None),
                "FwpmFilterAdd0",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netfilter::wfp::{plan_tool_block, DEFAULT_WEIGHT};
    #[test]
    fn persistent_scope_and_filters_have_stable_distinct_identity() {
        let a = Owner::new("remote-guard", RuleLifetime::Persistent).unwrap();
        let b = Owner::new("remote-guard", RuleLifetime::Persistent).unwrap();
        let other = Owner::new("manual-monitor", RuleLifetime::Persistent).unwrap();
        assert_eq!(a.provider, b.provider);
        assert_eq!(a.sublayer, b.sublayer);
        assert_ne!(a.provider, other.provider);
        let specs = plan_tool_block(r"C:\Program Files\Tool\tool.exe", DEFAULT_WEIGHT);
        assert_eq!(a.filter_key(&specs[0], 0), b.filter_key(&specs[0], 0));
        assert_ne!(a.filter_key(&specs[0], 0), a.filter_key(&specs[1], 1));
        assert_ne!(
            Owner::new("monitor", RuleLifetime::Dynamic)
                .unwrap()
                .provider,
            Owner::new("monitor", RuleLifetime::Dynamic)
                .unwrap()
                .provider
        );
    }
    #[test]
    fn persistent_rules_cannot_become_global_or_permit_rules() {
        let mut specs = plan_tool_block(r"C:\Tool\tool.exe", DEFAULT_WEIGHT);
        assert!(validate(&specs, RuleLifetime::Persistent).is_ok());
        specs[0].action = WfpAction::Permit;
        assert!(validate(&specs, RuleLifetime::Persistent).is_err());
        specs[0].action = WfpAction::Block;
        specs[0].conditions.clear();
        assert!(validate(&specs, RuleLifetime::Persistent).is_err());
        assert!(validate(&specs, RuleLifetime::Dynamic).is_ok());
        assert!(validate(&[], RuleLifetime::Persistent).is_ok());
    }
    #[test]
    fn verify_rejects_missing_filters_and_same_count_wrong_path_or_direction() {
        let owner = Owner::new("remote-guard", RuleLifetime::Persistent).unwrap();
        let specs = plan_tool_block(r"C:\Tool\tool.exe", DEFAULT_WEIGHT);
        let mut keys: Vec<_> = specs
            .iter()
            .enumerate()
            .map(|(i, s)| owner.filter_key(s, i))
            .collect();
        assert!(plan_keys_match(&owner, &specs, &keys));
        assert!(!plan_keys_match(&owner, &specs, &keys[..3]));
        keys[0] = owner.filter_key(&plan_tool_block(r"C:\Other\tool.exe", DEFAULT_WEIGHT)[0], 0);
        assert!(!plan_keys_match(&owner, &specs, &keys));
        keys[0] = owner.filter_key(&specs[1], 0);
        assert!(!plan_keys_match(&owner, &specs, &keys));
    }
}
