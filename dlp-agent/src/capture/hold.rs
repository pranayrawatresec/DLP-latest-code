//! Which processes must be held when a sensitive file is read.
//!
//! The process that reads the bytes is not always the process that shows them.
//! A multi-process application reads in a helper and displays in the process
//! that owns the windows, so protecting only the reader can "succeed" on a
//! process with nothing on screen while the real window stays capturable.
//! Chromium-family browsers and PDF readers are the usual case. The helpers
//! share the application's executable with the process that owns the windows,
//! so the set is the reader plus its ancestors that run the same image.
//!
//! The selection is a pure function of a process table so it can be tested
//! without a live system.

use std::collections::BTreeMap;

/// One row of the process table: who started it, and what it runs.
pub(super) struct Process {
    pub parent: u32,
    pub image: String,
}

/// Processes whose windows are the desktop itself, not a document viewer.
///
/// Explorer reads a sensitive file to copy, move or preview it. Holding it would
/// exclude the desktop, the taskbar and every folder window from every capture
/// until the user logs off, long after the file has been dealt with, so a screen
/// capture of the desktop would show nothing. Exfiltration by Explorer is the
/// other channels' job (read-deny, USB, network); this one only protects what is
/// displayed, and a document opened FROM Explorer is read by its own viewer.
const SHELL_HOSTS: &[&str] = &["explorer.exe"];

pub(super) fn is_shell_host(image: &str) -> bool {
    SHELL_HOSTS.iter().any(|host| image.eq_ignore_ascii_case(host))
}

/// Ancestors of `pid` that run the same executable, nearest first.
///
/// The chain stops at the first ancestor that runs something else (a browser's
/// parent is the shell, which must not be held), at a parent that started
/// AFTER its child (the parent id was reused by an unrelated process), and after
/// a fixed depth so a malformed table cannot loop.
pub(super) fn same_image_ancestors(
    pid: u32,
    table: &BTreeMap<u32, Process>,
    created: impl Fn(u32) -> Option<u64>,
) -> Vec<u32> {
    const MAX_DEPTH: usize = 8;
    let mut chain = Vec::new();
    let Some(start) = table.get(&pid) else {
        return chain;
    };
    let Some(mut child_created) = created(pid) else {
        return chain;
    };
    let mut child = pid;
    let mut parent = start.parent;
    for _ in 0..MAX_DEPTH {
        // Never revisit a process: not itself, not the one we started from, and
        // not one already in the chain (a cycle in a malformed table).
        if parent == 0 || parent == child || parent == pid || chain.contains(&parent) {
            break;
        }
        let Some(candidate) = table.get(&parent) else {
            break;
        };
        let Some(parent_created) = created(parent) else {
            break;
        };
        if !candidate.image.eq_ignore_ascii_case(&start.image) || parent_created > child_created {
            break;
        }
        chain.push(parent);
        child = parent;
        child_created = parent_created;
        parent = candidate.parent;
    }
    chain
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(rows: &[(u32, u32, &str)]) -> BTreeMap<u32, Process> {
        rows.iter()
            .map(|(pid, parent, image)| {
                (*pid, Process { parent: *parent, image: (*image).to_string() })
            })
            .collect()
    }
    // Creation times follow pid order unless a test overrides them.
    fn by_pid(pid: u32) -> Option<u64> {
        Some(u64::from(pid) * 10)
    }

    #[test]
    fn a_helper_is_held_together_with_the_process_that_owns_the_windows() {
        // explorer -> msedge (browser, owns the windows) -> msedge (utility, reads the file)
        let t = table(&[(100, 4, "explorer.exe"), (200, 100, "msedge.exe"), (300, 200, "msedge.exe")]);
        assert_eq!(same_image_ancestors(300, &t, by_pid), vec![200]);
    }

    #[test]
    fn the_shell_that_launched_the_application_is_never_part_of_the_chain() {
        let t = table(&[(100, 4, "explorer.exe"), (200, 100, "notepad.exe")]);
        assert!(same_image_ancestors(200, &t, by_pid).is_empty());
    }

    #[test]
    fn a_nested_chain_is_returned_nearest_first() {
        let t = table(&[(10, 4, "app.exe"), (20, 10, "app.exe"), (30, 20, "app.exe")]);
        assert_eq!(same_image_ancestors(30, &t, by_pid), vec![20, 10]);
    }

    #[test]
    fn image_names_compare_case_insensitively() {
        let t = table(&[(10, 4, "MSEdge.exe"), (20, 10, "msedge.EXE")]);
        assert_eq!(same_image_ancestors(20, &t, by_pid), vec![10]);
    }

    #[test]
    fn a_reused_parent_id_is_not_an_ancestor() {
        // The "parent" started after the child, so its id was recycled.
        let t = table(&[(10, 4, "app.exe"), (20, 10, "app.exe")]);
        let created = |pid: u32| Some(if pid == 10 { 500 } else { 100 });
        assert!(same_image_ancestors(20, &t, created).is_empty());
    }

    #[test]
    fn a_malformed_table_cannot_loop_or_overrun() {
        // A cycle, a self-parent and a long chain all terminate.
        let cycle = table(&[(10, 20, "a.exe"), (20, 10, "a.exe")]);
        let chain = same_image_ancestors(10, &cycle, |_| Some(1));
        assert_eq!(chain, vec![20], "the starting process is never its own ancestor");
        let own = table(&[(10, 10, "a.exe")]);
        assert!(same_image_ancestors(10, &own, by_pid).is_empty());
        let rows: Vec<(u32, u32, &str)> = (1..=40).map(|p| (p * 10, (p - 1) * 10, "a.exe")).collect();
        assert!(same_image_ancestors(400, &table(&rows), by_pid).len() <= 8);
    }

    #[test]
    fn unknown_or_unresolvable_processes_yield_nothing() {
        let t = table(&[(10, 4, "app.exe"), (20, 10, "app.exe")]);
        assert!(same_image_ancestors(99, &t, by_pid).is_empty());
        assert!(same_image_ancestors(20, &t, |_| None).is_empty());
        // A parent that has exited has no creation time and ends the chain.
        assert!(same_image_ancestors(20, &t, |pid| (pid == 20).then_some(1)).is_empty());
    }

    #[test]
    fn only_the_desktop_shell_is_exempt() {
        assert!(is_shell_host("explorer.exe"));
        assert!(is_shell_host("Explorer.EXE"));
        for viewer in ["notepad.exe", "msedge.exe", "acrord32.exe", "winword.exe", "explorer.exe.bak"] {
            assert!(!is_shell_host(viewer), "{viewer} is a viewer, not the shell");
        }
    }
}
