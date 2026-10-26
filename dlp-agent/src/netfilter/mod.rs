//! Explicitly enabled network-policy monitor and WFP compiler.
//!
//! The normal endpoint service does not automatically enable global network
//! rules. The manual monitor defaults to observation. Detection of a named
//! process is not proof of an active remote session or screen-capture coverage.
//! Content read protection uses the separate minifilter path.
//!
//! Network presence events carry metadata only and use the existing local log
//! sink. Successful filter installation is not itself a blocked-flow event.

pub mod remote_tools;
pub mod rules;
mod session;
pub mod tcptable;
pub mod wfp;

pub use remote_tools::{RemoteToolPolicy, ToolAction};
pub use rules::{Connection, Decision, Direction, NetMode, NetPolicy, NetRule};

use crate::config::{Config, NetfilterConfig};
use crate::storage::Storage;
use crate::usb::{ActionTaken, DeviceIdentity, IncidentKind, UsbIncident};

/// Build the evaluated `NetPolicy` from config, with the CLI-selected `mode`.
pub fn build_policy(nf: &NetfilterConfig, mode: NetMode) -> NetPolicy {
    let rules = nf.rules.iter().filter_map(|r| r.to_net_rule()).collect();
    let remote_tools = RemoteToolPolicy {
        default_action: nf.remote_tool_action,
        overrides: nf.remote_tool_overrides.clone(),
    };
    NetPolicy {
        mode,
        rules,
        remote_tools,
    }
}

/// Validate every configured rule before creating a live network policy.
pub fn try_build_policy(nf: &NetfilterConfig, mode: NetMode) -> anyhow::Result<NetPolicy> {
    let mut policy = build_policy(nf, mode);
    policy.rules = nf
        .rules
        .iter()
        .enumerate()
        .map(|(i, r)| {
            r.to_net_rule()
                .ok_or_else(|| anyhow::anyhow!("invalid network rule at index {i}"))
        })
        .collect::<anyhow::Result<_>>()?;
    Ok(policy)
}

/// Synthesize the placeholder device identity for a network incident. The
/// network is not a device; `bus_type` marks the origin so a reviewer can tell
/// network incidents from USB/clipboard ones. `product_name` carries the app.
fn network_device(app_path: &str) -> DeviceIdentity {
    DeviceIdentity {
        drive_letter: String::new(),
        vendor_id: String::new(),
        product_id: String::new(),
        serial: String::new(),
        product_name: app_path.to_string(),
        bus_type: "network".into(),
        removable: false,
    }
}

/// Build a metadata-only network incident (no `verdict` → the shared sink logs
/// it, never posts it). `note` carries ONLY metadata (app/ip/port/tool/reason) —
/// never packet contents (plan §5 DO-NOT).
fn network_incident(app_path: &str, note: String, blocked: bool, channel: &str) -> UsbIncident {
    UsbIncident {
        // `Match` is the closest existing kind: a connection matched network
        // policy. We do not add a new IncidentKind (keeps the usb module frozen).
        kind: IncidentKind::Match,
        channel: channel.to_string(),
        file_name: String::new(),
        file_sha256: String::new(),
        verdict: None,
        device: network_device(app_path),
        action_taken: if blocked {
            ActionTaken::Blocked
        } else {
            ActionTaken::Audited
        },
        note: Some(note),
        key_id: None,
        sealed_sha256: None,
    }
}

// ---------------------------------------------------------------------------
// Windows: the live monitor + (under --enforce) WFP install.
// ---------------------------------------------------------------------------
#[cfg(windows)]
pub fn run_monitor<R>(cfg: &Config, storage: &Storage, mode: NetMode, report: R)
where
    R: FnMut(UsbIncident),
{
    let stop = std::sync::atomic::AtomicBool::new(false);
    if let Err(e) = run_monitor_until(cfg, storage, mode, &stop, report) {
        tracing::error!(error = %e, "network monitor stopped");
    }
}

/// Stop-aware monitor with an owned WFP session. Endpoint startup does not
/// enable a network mode; the operator must select it explicitly.
#[cfg(windows)]
pub fn run_monitor_until<R>(
    cfg: &Config,
    _storage: &Storage,
    mode: NetMode,
    stop: &std::sync::atomic::AtomicBool,
    mut report: R,
) -> anyhow::Result<()>
where
    R: FnMut(UsbIncident),
{
    use std::collections::{BTreeSet, HashSet};
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    let policy = try_build_policy(&cfg.netfilter, mode)?;
    let enforce = mode != NetMode::Monitor;
    let mut known_paths: BTreeSet<String> = BTreeSet::new();
    let mut applied = Vec::new();
    wfp::compile_policy(&policy, &[])?;
    let mut session = if enforce {
        Some(wfp::RuleSession::open(
            "net-monitor",
            wfp::RuleLifetime::Dynamic,
        )?)
    } else {
        None
    };
    let mut seen_instances = HashSet::new();
    let mut killed_instances = HashSet::new();
    tracing::info!(
        ?mode,
        rules = policy.rules.len(),
        "network monitor starting"
    );
    while !stop.load(Ordering::Acquire) {
        let processes = list_remote_tool_processes();
        for (_, path) in &processes {
            if wfp::validate_app_path(path).is_err() {
                tracing::warn!(image = %path, "remote-tool path is ambiguous; existing network policy retained");
            } else if known_paths.len() < 8192 || known_paths.contains(path) {
                known_paths.insert(path.clone());
            } else {
                tracing::error!("remote-tool inventory exceeded capacity; existing network policy retained");
            }
        }
        let paths: Vec<_> = known_paths.iter().cloned().collect();
        let desired = wfp::compile_policy(&policy, &paths)?;
        let mut installed = !enforce;
        if let Some(session) = &mut session {
            if applied == desired {
                installed = true;
            } else {
                match session.replace(&desired) {
                    Ok(count) => {
                        applied = desired;
                        installed = true;
                        tracing::info!(filters = count, "network policy committed");
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "network policy update failed; prior filters retained; will retry")
                    }
                }
            }
        }
        let mut alive = HashSet::new();
        for (pid, image) in processes {
            let Some(birth) = process_birth(pid, &image) else {
                continue;
            };
            let instance = (pid, birth, image.clone());
            alive.insert(instance.clone());
            let Some(tool) = policy.remote_tools.match_app(&image) else {
                continue;
            };
            if seen_instances.insert(instance.clone()) {
                report(network_incident(&image,
                    format!("remote-tool={} pid={pid} action={:?} enforce={enforce} policyInstalled={installed}; process presence does not establish an active remote session",
                        tool.tool_id, tool.action), false, &cfg.netfilter.channel_label));
            }
            // A process-wide kill cannot honor a destination-specific exception.
            let has_permit = policy.rules.iter().any(|r| {
                r.action == rules::RuleAction::Permit
                    && r.match_app
                        .as_ref()
                        .is_none_or(|p| rules::app_matches(&image, p))
            });
            if enforce
                && installed
                && tool.action == ToolAction::Kill
                && !has_permit
                && !killed_instances.contains(&instance)
            {
                match terminate_instance(pid, &image, birth) {
                    Ok(()) => {
                        killed_instances.insert(instance);
                    }
                    Err(e) => {
                        tracing::warn!(pid, error = %e, "remote-tool termination failed; will retry")
                    }
                }
            }
        }
        seen_instances.retain(|i| alive.contains(i));
        killed_instances.retain(|i| alive.contains(i));
        for _ in 0..50 {
            if stop.load(Ordering::Acquire) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    Ok(())
}

/// Enumerate running processes and return `(pid, full_image_path)` for those that
/// match a remote-access-tool signature. Windows-only. Best-effort: a process we
/// cannot open (higher privilege) is skipped.
#[cfg(windows)]
pub(crate) fn list_remote_tool_processes() -> Vec<(u32, String)> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::ProcessStatus::EnumProcesses;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut out = Vec::new();
    let mut pids = vec![0u32; 4096];
    let mut needed = 0u32;
    let ok = unsafe {
        EnumProcesses(
            pids.as_mut_ptr(),
            (pids.len() * std::mem::size_of::<u32>()) as u32,
            &mut needed,
        )
    };
    if ok.is_err() {
        tracing::warn!("EnumProcesses failed");
        return out;
    }
    let count = needed as usize / std::mem::size_of::<u32>();
    for &pid in pids.iter().take(count) {
        if pid == 0 {
            continue;
        }
        let handle = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
            Ok(h) => h,
            Err(_) => continue, // access denied / gone — skip
        };
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        let r = unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_FORMAT(0),
                PWSTR(buf.as_mut_ptr()),
                &mut size,
            )
        };
        unsafe {
            let _ = CloseHandle(handle);
        }
        if r.is_err() {
            continue;
        }
        let image = String::from_utf16_lossy(&buf[..size as usize]);
        if remote_tools::match_image(&image).is_some() {
            out.push((pid, image));
        }
    }
    out
}

/// Terminate a process by PID. Windows-only, admin + `--enforce`, operator-manual.
#[cfg(windows)]
fn terminate_instance(pid: u32, image: &str, birth: u64) -> anyhow::Result<()> {
    with_process(pid, image, true, |handle, actual| {
        anyhow::ensure!(
            actual == birth,
            "process instance changed; refusing termination"
        );
        unsafe {
            windows::Win32::System::Threading::TerminateProcess(handle, 1)?;
        }
        Ok(())
    })
}

#[cfg(windows)]
fn process_birth(pid: u32, image: &str) -> Option<u64> {
    with_process(pid, image, false, |_, birth| Ok(birth)).ok()
}

#[cfg(windows)]
fn with_process<T>(
    pid: u32,
    image: &str,
    terminate: bool,
    action: impl FnOnce(windows::Win32::Foundation::HANDLE, u64) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    };
    struct Process(HANDLE);
    impl Drop for Process {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
    let mut access = PROCESS_QUERY_LIMITED_INFORMATION;
    if terminate {
        access |= PROCESS_TERMINATE;
    }
    let handle = Process(unsafe { OpenProcess(access, false, pid)? });
    let mut name = vec![0u16; 32768];
    let mut size = name.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(
            handle.0,
            PROCESS_NAME_FORMAT(0),
            PWSTR(name.as_mut_ptr()),
            &mut size,
        )?;
    }
    let actual = String::from_utf16_lossy(&name[..size as usize]);
    anyhow::ensure!(
        actual.eq_ignore_ascii_case(image),
        "process image changed; refusing operation"
    );
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe {
        GetProcessTimes(handle.0, &mut created, &mut exited, &mut kernel, &mut user)?;
    }
    action(
        handle.0,
        ((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64,
    )
}

// ---------------------------------------------------------------------------
// Non-Windows stub so the crate builds cross-platform (tests, CI).
// ---------------------------------------------------------------------------
#[cfg(not(windows))]
pub fn run_monitor<R>(cfg: &Config, _storage: &Storage, mode: NetMode, _report: R)
where
    R: FnMut(UsbIncident),
{
    let policy = build_policy(&cfg.netfilter, mode);
    tracing::warn!(
        ?mode,
        rules = policy.rules.len(),
        "network egress control is only available on Windows — monitor idle"
    );
}

#[cfg(not(windows))]
pub fn run_monitor_until<R>(
    _cfg: &Config,
    _storage: &Storage,
    _mode: NetMode,
    _stop: &std::sync::atomic::AtomicBool,
    _report: R,
) -> anyhow::Result<()>
where
    R: FnMut(UsbIncident),
{
    anyhow::bail!("live network monitoring requires Windows")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NetfilterConfig;

    #[test]
    fn build_policy_carries_mode_and_default_tool_action() {
        let nf = NetfilterConfig::default();
        let p = build_policy(&nf, NetMode::Blocklist);
        assert_eq!(p.mode, NetMode::Blocklist);
        // Decoupled: remote-tool action defaults to detect-only (never blocks).
        assert_eq!(p.remote_tools.default_action, ToolAction::Detect);
        assert!(p.rules.is_empty());
    }

    #[test]
    fn invalid_live_rule_is_rejected_instead_of_silently_removed() {
        let mut nf = NetfilterConfig::default();
        nf.rules.push(crate::config::NetRuleConfig {
            app: None, cidr: Some("10.0.0.0/99".into()), port: None,
            action: rules::RuleAction::Block, note: None,
        });
        assert!(try_build_policy(&nf, NetMode::Blocklist).is_err());
        nf.rules[0].cidr = Some("10.0.0.0/8".into());
        assert_eq!(try_build_policy(&nf, NetMode::Blocklist).unwrap().rules.len(), 1);
    }

    #[test]
    fn network_incident_has_no_verdict_and_metadata_only() {
        let inc = network_incident("anydesk.exe", "remote-tool=anydesk".into(), true, "network");
        assert!(
            inc.verdict.is_none(),
            "network incidents are metadata-only (logged, not posted)"
        );
        assert_eq!(inc.device.bus_type, "network");
        assert_eq!(inc.action_taken, ActionTaken::Blocked);
        assert!(inc.file_sha256.is_empty());
    }
}
