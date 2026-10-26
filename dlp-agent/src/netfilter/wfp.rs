//! Pure WFP policy compilation and explicit owned-session enforcement.
//!
//! Legacy configured rules are outbound-only; remote-tool app denies cover both
//! directions and address families. The compiler preserves ordered rule priority
//! using exact 64-bit weights and emits the allowlist's egress default block.
//! Other firewall providers may independently block a permitted flow.
//!
//! Live callers must hold a RuleSession. Ordinary permits do not override other
//! security products. ALE filter updates can reauthorize existing flows on their
//! next packet; they cannot retract bytes or screen frames already transmitted.

use super::remote_tools::ToolAction;
use super::rules::{Cidr, NetMode, NetPolicy, NetRule, RuleAction};
pub use super::session::{persistent_installed_count, RuleLifetime, RuleSession};

/// Our WFP provider + sublayer identity (stable, product-specific GUIDs). Teardown
/// targets only these so we never disturb Windows' own or third-party filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guid(pub u128);

pub const DLP_PROVIDER_GUID: Guid = Guid(0x7b2e_6f10_9c3a_4d21_b8e4_5f1a2c3d4e5f);
pub const DLP_SUBLAYER_GUID: Guid = Guid(0x7b2e_6f11_9c3a_4d21_b8e4_5f1a2c3d4e60);

/// Default filter weight (mid-range; higher = evaluated earlier within a sublayer).
pub const DEFAULT_WEIGHT: u64 = 10;

/// The two ALE outbound-connect layers we install at (v4 + v6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpLayer {
    AleAuthConnectV4,
    AleAuthConnectV6,
    AleAuthRecvAcceptV4,
    AleAuthRecvAcceptV6,
}

/// BLOCK or PERMIT (the only two actions in this user-mode build — no callout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpAction {
    Permit,
    Block,
}

/// One filter condition (the subset of `FWPM_CONDITION_*` we use).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WfpCondition {
    /// `FWPM_CONDITION_ALE_APP_ID` — the initiating process image path.
    AppId(String),
    /// `FWPM_CONDITION_IP_REMOTE_ADDRESS` — a remote address/prefix.
    RemoteAddress(Cidr),
    /// `FWPM_CONDITION_IP_REMOTE_PORT` — a remote port.
    RemotePort(u16),
}

/// The pure description of an `FWPM_FILTER0` we would add. Asserted by tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpFilterSpec {
    pub name: String,
    pub layer: WfpLayer,
    pub action: WfpAction,
    pub conditions: Vec<WfpCondition>,
    pub weight: u64,
    pub provider: Guid,
    pub sublayer: Guid,
}

fn action_of(a: RuleAction) -> WfpAction {
    match a {
        RuleAction::Permit => WfpAction::Permit,
        RuleAction::Block => WfpAction::Block,
    }
}

fn conditions_of(rule: &NetRule) -> Vec<WfpCondition> {
    let mut c = Vec::new();
    if let Some(app) = &rule.match_app {
        c.push(WfpCondition::AppId(app.clone()));
    }
    if let Some(cidr) = &rule.match_cidr {
        c.push(WfpCondition::RemoteAddress(cidr.clone()));
    }
    if let Some(port) = rule.match_port {
        c.push(WfpCondition::RemotePort(port));
    }
    c
}

/// Which layers a rule installs at. A v4 CIDR → V4 only; a v6 CIDR → V6 only; an
/// app/port-only rule (no address) → BOTH layers (so it covers v4 and v6 egress).
pub fn layers_for(rule: &NetRule) -> Vec<WfpLayer> {
    match &rule.match_cidr {
        Some(c) if c.is_v4() => vec![WfpLayer::AleAuthConnectV4],
        Some(_) => vec![WfpLayer::AleAuthConnectV6],
        None => vec![WfpLayer::AleAuthConnectV4, WfpLayer::AleAuthConnectV6],
    }
}

/// Build one filter spec for a rule at a given layer. Pure — no I/O.
pub fn plan_filter(rule: &NetRule, layer: WfpLayer, weight: u64) -> WfpFilterSpec {
    WfpFilterSpec {
        name: rule.note.clone().unwrap_or_else(|| "dlp-net-rule".into()),
        layer,
        action: action_of(rule.action),
        conditions: conditions_of(rule),
        weight,
        provider: DLP_PROVIDER_GUID,
        sublayer: DLP_SUBLAYER_GUID,
    }
}

/// Build the full filter set for a rule (both layers when address-agnostic).
pub fn plan_filters(rule: &NetRule) -> Vec<WfpFilterSpec> {
    layers_for(rule)
        .into_iter()
        .map(|layer| plan_filter(rule, layer, DEFAULT_WEIGHT))
        .collect()
}

/// Build the BLOCK filter set for a remote-access tool identified by image path
/// (both layers; app-id condition only — ports are unreliable, plan §2.2).
pub fn plan_tool_block(app_path: &str, weight: u64) -> Vec<WfpFilterSpec> {
    [
        WfpLayer::AleAuthConnectV4,
        WfpLayer::AleAuthConnectV6,
        WfpLayer::AleAuthRecvAcceptV4,
        WfpLayer::AleAuthRecvAcceptV6,
    ]
    .into_iter()
    .map(|layer| WfpFilterSpec {
        name: format!("dlp-block-tool:{}", basename(app_path)),
        layer,
        action: WfpAction::Block,
        conditions: vec![WfpCondition::AppId(app_path.to_string())],
        weight,
        provider: DLP_PROVIDER_GUID,
        sublayer: DLP_SUBLAYER_GUID,
    })
    .collect()
}

fn basename(path: &str) -> String {
    path.replace('/', "\\")
        .rsplit('\\')
        .next()
        .unwrap_or(path)
        .to_string()
}

/// Live app-id filters require a fully qualified, unambiguous image path.
/// A basename cannot be resolved to every possible installation by WFP.
pub fn validate_app_path(path: &str) -> anyhow::Result<()> {
    let p = path.replace('/', "\\");
    let b = p.as_bytes();
    let drive = b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    let unc = p.starts_with("\\\\")
        && !p.starts_with("\\\\?\\")
        && !p.starts_with("\\\\.\\")
        && p[2..].split('\\').filter(|v| !v.is_empty()).count() >= 3;
    anyhow::ensure!(
        drive || unc,
        "network app rule requires a full Windows image path: {path}"
    );
    let tail = if drive { &p[3..] } else { &p[2..] };
    anyhow::ensure!(
        !tail.is_empty()
            && !tail.ends_with('\\')
            && !tail
                .chars()
                .any(|c| matches!(c, '\0' | '*' | '?' | '"' | '%' | ':'))
            && tail.split('\\').all(|c| !c.is_empty()
                && c != "."
                && c != ".."
                && !c.ends_with('.')
                && !c.ends_with(' ')),
        "network app rule contains an ambiguous path: {path}"
    );
    Ok(())
}

/// Compile the ordered decision engine into filters in a single owned sublayer.
/// Earlier explicit rules have greater exact 64-bit weights, then tool denies,
/// then the egress default. Tool names must first be resolved to concrete paths.
/// This does not discover unknown programs or grant a universal remote-access boundary.
pub fn compile_policy(
    policy: &NetPolicy,
    tool_paths: &[String],
) -> anyhow::Result<Vec<WfpFilterSpec>> {
    if policy.mode == NetMode::Monitor {
        return Ok(Vec::new());
    }
    anyhow::ensure!(policy.rules.len() <= 65536, "too many network rules");
    let mut specs = Vec::new();
    for (i, rule) in policy.rules.iter().enumerate() {
        anyhow::ensure!(
            rule.match_app.is_some() || rule.match_cidr.is_some() || rule.match_port.is_some(),
            "network rule {i} has no matcher"
        );
        if let Some(path) = &rule.match_app {
            validate_app_path(path)?;
        }
        if let Some(cidr) = &rule.match_cidr {
            anyhow::ensure!(
                cidr.prefix <= if cidr.is_v4() { 32 } else { 128 },
                "network rule {i} has an invalid prefix"
            );
        }
        for layer in layers_for(rule) {
            specs.push(plan_filter(rule, layer, u64::MAX - i as u64));
        }
    }
    let paths: std::collections::BTreeSet<_> = tool_paths
        .iter()
        .map(|p| p.replace('/', "\\").to_lowercase())
        .collect();
    for path in paths {
        validate_app_path(&path)?;
        if policy
            .remote_tools
            .match_app(&path)
            .is_some_and(|m| matches!(m.action, ToolAction::BlockNetwork | ToolAction::Kill))
        {
            specs.extend(plan_tool_block(&path, DEFAULT_WEIGHT));
        }
    }
    if policy.mode == NetMode::Allowlist {
        for layer in [WfpLayer::AleAuthConnectV4, WfpLayer::AleAuthConnectV6] {
            specs.push(WfpFilterSpec {
                name: "dlp-egress-default-deny".into(),
                layer,
                action: WfpAction::Block,
                conditions: Vec::new(),
                weight: 1,
                provider: DLP_PROVIDER_GUID,
                sublayer: DLP_SUBLAYER_GUID,
            });
        }
    }
    Ok(specs)
}

/// Whether `apply()` is allowed to touch the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpMode {
    DryRun,
    Live,
}

/// Outcome of applying a filter set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WfpApplyOutcome {
    /// Dry-run: the specs that WOULD be installed. Nothing was touched.
    Planned(Vec<WfpFilterSpec>),
    /// Live: number of filters actually added to the engine.
    Executed(usize),
}

/// Pure preview compatibility API. Live use is rejected because a returned
/// count cannot own the lifetime of installed filters; use `RuleSession`.
pub fn apply(specs: &[WfpFilterSpec], mode: WfpMode) -> anyhow::Result<WfpApplyOutcome> {
    match mode {
        WfpMode::DryRun => Ok(WfpApplyOutcome::Planned(specs.to_vec())),
        WfpMode::Live => {
            anyhow::bail!("live filters require an owned RuleSession; use RuleSession::open(...).replace(...)")
        }
    }
}

pub(super) fn layer_guid(layer: WfpLayer) -> u128 {
    match layer {
        // FWPM_LAYER_ALE_AUTH_CONNECT_V4 / _V6 (from the WFP headers).
        WfpLayer::AleAuthConnectV4 => 0xc38d57d1_05a7_4c33_904f_7fbceee60e82,
        WfpLayer::AleAuthConnectV6 => 0x4a72393b_319f_44bc_84c3_ba54dcb3b6b4,
        WfpLayer::AleAuthRecvAcceptV4 => 0xe1cd9fe7_f4b5_4273_96c0_592e487b8650,
        WfpLayer::AleAuthRecvAcceptV6 => 0xa3b42c97_9f04_4672_b87e_cee9c483257f,
    }
}

// ---------------------------------------------------------------------------
// Live execution (Windows only). NEVER reached by tests. Opens a DYNAMIC WFP
// session so all our provider/sublayer/filters are auto-removed when this
// process exits (plan §2.1 hygiene). On non-Windows this is a bail! stub so the
// library builds cross-platform, exactly like usb::enforce::execute_live.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netfilter::rules::{Cidr, NetRule, RuleAction};

    fn rule(
        app: Option<&str>,
        cidr: Option<&str>,
        port: Option<u16>,
        action: RuleAction,
        note: &str,
    ) -> NetRule {
        NetRule {
            match_app: app.map(|s| s.to_string()),
            match_cidr: cidr.map(|s| Cidr::parse(s).unwrap()),
            match_port: port,
            action,
            note: Some(note.to_string()),
        }
    }

    #[test]
    fn permit_rule_builds_permit_action() {
        let r = rule(
            Some("curl.exe"),
            None,
            Some(443),
            RuleAction::Permit,
            "allow curl 443",
        );
        let specs = plan_filters(&r);
        // app/port-only rule → both v4 and v6 layers.
        assert_eq!(specs.len(), 2);
        assert!(specs.iter().any(|s| s.layer == WfpLayer::AleAuthConnectV4));
        assert!(specs.iter().any(|s| s.layer == WfpLayer::AleAuthConnectV6));
        for s in &specs {
            assert_eq!(s.action, WfpAction::Permit);
            assert_eq!(s.provider, DLP_PROVIDER_GUID);
            assert_eq!(s.sublayer, DLP_SUBLAYER_GUID);
            assert_eq!(s.name, "allow curl 443");
            assert!(s
                .conditions
                .contains(&WfpCondition::AppId("curl.exe".into())));
            assert!(s.conditions.contains(&WfpCondition::RemotePort(443)));
        }
    }

    #[test]
    fn v4_cidr_rule_is_v4_layer_only_with_address_condition() {
        let r = rule(
            None,
            Some("10.0.0.0/8"),
            None,
            RuleAction::Block,
            "block 10/8",
        );
        let specs = plan_filters(&r);
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].layer, WfpLayer::AleAuthConnectV4);
        assert_eq!(specs[0].action, WfpAction::Block);
        assert_eq!(
            specs[0].conditions,
            vec![WfpCondition::RemoteAddress(
                Cidr::parse("10.0.0.0/8").unwrap()
            )]
        );
    }

    #[test]
    fn v6_cidr_rule_is_v6_layer_only() {
        let r = rule(
            None,
            Some("2001:db8::/32"),
            None,
            RuleAction::Block,
            "block v6",
        );
        let specs = plan_filters(&r);
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].layer, WfpLayer::AleAuthConnectV6);
    }

    #[test]
    fn tool_block_spec_has_app_id_and_both_layers() {
        let specs = plan_tool_block(r"C:\AnyDesk\AnyDesk.exe", DEFAULT_WEIGHT);
        assert_eq!(specs.len(), 4);
        for s in &specs {
            assert_eq!(s.action, WfpAction::Block);
            assert_eq!(s.conditions.len(), 1);
            assert!(
                matches!(&s.conditions[0], WfpCondition::AppId(p) if p.ends_with("AnyDesk.exe"))
            );
        }
    }

    #[test]
    fn dry_run_apply_executes_nothing_and_returns_the_plan() {
        // The core safety property: dry-run must NOT call FwpmFilterAdd0.
        let r = rule(Some("ftp.exe"), None, None, RuleAction::Block, "block ftp");
        let specs = plan_filters(&r);
        let outcome = apply(&specs, WfpMode::DryRun).expect("dry-run never fails");
        assert_eq!(outcome, WfpApplyOutcome::Planned(specs));
    }

    #[test]
    fn dry_run_of_empty_set_is_empty_plan() {
        let outcome = apply(&[], WfpMode::DryRun).unwrap();
        assert_eq!(outcome, WfpApplyOutcome::Planned(vec![]));
    }

    fn compiled_action(
        specs: &[WfpFilterSpec],
        c: &crate::netfilter::rules::Connection,
    ) -> WfpAction {
        use crate::netfilter::rules::Direction;
        let layer = match (c.direction, c.remote_ip.is_ipv4()) {
            (Direction::Outbound, true) => WfpLayer::AleAuthConnectV4,
            (Direction::Outbound, false) => WfpLayer::AleAuthConnectV6,
            (Direction::Inbound, true) => WfpLayer::AleAuthRecvAcceptV4,
            (Direction::Inbound, false) => WfpLayer::AleAuthRecvAcceptV6,
        };
        specs
            .iter()
            .filter(|s| {
                s.layer == layer
                    && s.conditions.iter().all(|condition| match condition {
                        WfpCondition::AppId(p) => {
                            c.app_path.replace('/', "\\").eq_ignore_ascii_case(p)
                        }
                        WfpCondition::RemoteAddress(cidr) => cidr.contains(&c.remote_ip),
                        WfpCondition::RemotePort(port) => *port == c.remote_port,
                    })
            })
            .max_by_key(|s| s.weight)
            .map_or(WfpAction::Permit, |s| s.action)
    }

    #[test]
    fn compiled_policy_matches_ordered_decisions_across_directions_and_address_families() {
        use crate::netfilter::rules::{decide, Connection, Direction};
        let paths = vec![
            r"C:\Tools\AnyDesk.exe".to_string(),
            r"C:\Apps\worker.exe".into(),
        ];
        for mode in [NetMode::Allowlist, NetMode::Blocklist] {
            for reversed in [false, true] {
                let mut policy = NetPolicy::monitor();
                policy.mode = mode;
                policy.remote_tools.default_action = ToolAction::BlockNetwork;
                policy.rules = vec![
                    rule(
                        Some(&paths[0]),
                        None,
                        Some(443),
                        RuleAction::Permit,
                        "specific permit",
                    ),
                    rule(
                        None,
                        Some("0.0.0.0/0"),
                        Some(443),
                        RuleAction::Block,
                        "later overlap",
                    ),
                    rule(
                        None,
                        Some("2001:db8::/32"),
                        None,
                        RuleAction::Permit,
                        "v6 range",
                    ),
                ];
                if reversed {
                    policy.rules.reverse();
                }
                let compiled = compile_policy(&policy, &paths).unwrap();
                for image in &paths {
                    for ip in ["10.0.0.9", "203.0.113.5", "2001:db8::9", "2001:db9::9"] {
                        for port in [443, 5900] {
                            for direction in [Direction::Inbound, Direction::Outbound] {
                                let c = Connection {
                                    app_path: image.clone(),
                                    remote_ip: ip.parse().unwrap(),
                                    remote_port: port,
                                    direction,
                                };
                                assert_eq!(
                                    compiled_action(&compiled, &c) == WfpAction::Block,
                                    decide(&policy, &c).is_block(),
                                    "mode={mode:?} reverse={reversed} connection={c:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn explicit_order_changes_overlapping_rule_result() {
        use crate::netfilter::rules::{Connection, Direction};
        let c = Connection {
            app_path: r"C:\Apps\worker.exe".into(),
            remote_ip: "10.0.0.1".parse().unwrap(),
            remote_port: 443,
            direction: Direction::Outbound,
        };
        let mut policy = NetPolicy::monitor();
        policy.mode = NetMode::Blocklist;
        policy.rules = vec![
            rule(None, None, Some(443), RuleAction::Permit, "first"),
            rule(None, None, Some(443), RuleAction::Block, "second"),
        ];
        assert_eq!(
            compiled_action(&compile_policy(&policy, &[]).unwrap(), &c),
            WfpAction::Permit
        );
        policy.rules.reverse();
        assert_eq!(
            compiled_action(&compile_policy(&policy, &[]).unwrap(), &c),
            WfpAction::Block
        );
    }

    #[test]
    fn allowlist_emits_real_egress_defaults_and_monitor_emits_nothing() {
        let mut policy = NetPolicy::monitor();
        policy.mode = NetMode::Allowlist;
        let specs = compile_policy(&policy, &[]).unwrap();
        assert_eq!(specs.len(), 2);
        assert!(specs
            .iter()
            .all(|s| s.action == WfpAction::Block && s.conditions.is_empty() && s.weight == 1));
        policy.mode = NetMode::Monitor;
        assert!(compile_policy(&policy, &[]).unwrap().is_empty());
    }

    #[test]
    fn live_compiler_rejects_unresolved_or_ambiguous_app_identity() {
        for bad in [
            "anydesk.exe",
            r"Apps\tool.exe",
            r"C:tool.exe",
            r"C:\Apps\..\tool.exe",
            r"C:\Apps\tool.exe:stream",
            r"\\?\C:\Apps\tool.exe",
            r"\Device\HarddiskVolume1\tool.exe",
            r"C:\Apps\*.exe",
        ] {
            let mut policy = NetPolicy::monitor();
            policy.mode = NetMode::Blocklist;
            policy.rules = vec![rule(
                Some(bad),
                None,
                None,
                RuleAction::Block,
                "invalid app",
            )];
            assert!(compile_policy(&policy, &[]).is_err(), "accepted {bad}");
        }
        assert!(validate_app_path(r"C:\Program Files\Tool\tool.exe").is_ok());
    }
}
