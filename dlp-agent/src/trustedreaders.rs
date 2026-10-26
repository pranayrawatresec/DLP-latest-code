//! Trusted-reader allowlist — the "allowlist posture" for read-deny.
//!
//! Read-deny (kernel `DlpPreRead`) denies an **exfil-channel process** the read
//! of sensitive content. In the default *blocklist* posture the agent decides a
//! process is an exfil channel by SIGNATURE / behaviour (see [`crate::exfil`]).
//! That never scales against unknown tools, so this module implements the
//! *allowlist* posture instead:
//!
//! > A process is treated as an **untrusted reader** (pushed to the driver,
//! > subject to read-deny) unless it matches the admin-authored
//! > **sanctioned-reader allowlist** — a small, stable set of applications
//! > allowed to read sensitive content locally, identified by the application's
//! > publisher together with its executable path or install folder and name.
//!
//! A publisher identifies a signer; it does not authorize every utility that
//! signer ships. A name alone is spoofable. Identity matchers remain usable for
//! deny overrides, while read grants require specific application constraints.
//!
//! This module is **pure and cross-platform**: it holds the rule types (local
//! TOML `[[trusted_readers]]` and the server-sync wire shape) plus the matching
//! decision. The OS side — enumerating processes, resolving image paths, and
//! extracting the Authenticode signer — lives in [`crate::exfil`]
//! (`#[cfg(windows)]`), so the matching logic here is unit-tested without a live
//! process table or a signed binary.

use serde::Deserialize;

/// Whether a reader rule GRANTS trust (`Allow`) or is a deny-OVERRIDE (`Deny`).
/// A deny rule blocks a process from reading sensitive content EVEN IF an allow
/// application rule would otherwise trust it — deny wins. An admin can approve
/// specific readers and revoke a matching application by name/path. Defaults to `Allow` so an
/// omitted/unknown value (older config, older server) preserves prior behaviour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReaderKind {
    #[default]
    Allow,
    Deny,
}

/// A normalized sanctioned-reader matcher. Produced from a local
/// [`TrustedReaderRule`] or a synced [`SyncedReader`]; consumed by the exfil
/// classifier. Case-insensitive throughout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReaderMatch {
    /// Authenticode signer subject common-name, e.g. `"Microsoft Corporation"`.
    /// Matches only a process whose image is trusted-signed AND whose signer CN
    /// equals this value. An unsigned / unverifiable image never matches.
    Publisher(String),
    /// Image path prefix at a path-component boundary, e.g.
    /// `C:\Program Files\Microsoft Office`. Backslash/forward-slash agnostic.
    Path(String),
    /// Image base name, e.g. `winword.exe`.
    Name(String),
    /// Every supplied identity constraint must match, rather than the previous
    /// publisher-first rule silently ignoring name/path constraints.
    All(Vec<ReaderMatch>),
}

impl ReaderMatch {
    /// Reject nonmatching paths/names before signature I/O. Publisher matching
    /// is deferred until the specific image could satisfy this rule.
    pub fn could_match_image(&self, image_path: &str) -> bool {
        match self {
            Self::Publisher(_) => true,
            Self::All(rules) => !rules.is_empty() && rules.iter().all(|r| r.could_match_image(image_path)),
            _ => self.matches(image_path, None),
        }
    }
    /// Does deciding this matcher require the (expensive) Authenticode signer
    /// lookup? Only [`ReaderMatch::Publisher`] does — so the classifier can test
    /// the cheap path/name matchers first and only verify a signature when a
    /// publisher rule might still sanction the process.
    pub fn needs_publisher(&self) -> bool {
        match self { ReaderMatch::Publisher(_) => true,
            ReaderMatch::All(rules) => rules.iter().any(Self::needs_publisher), _ => false }
    }

    /// Does this matcher sanction a process with the given image path and
    /// (optional, already-extracted) signer publisher? `publisher == None` means
    /// the image is unsigned / the signer could not be verified — a
    /// [`ReaderMatch::Publisher`] rule then does NOT match (fail-safe: an
    /// unverifiable binary is never sanctioned by publisher).
    pub fn matches(&self, image_path: &str, publisher: Option<&str>) -> bool {
        match self {
            ReaderMatch::Publisher(want) => {
                publisher.map(|p| eq_ci(p, want)).unwrap_or(false)
            }
            ReaderMatch::Path(prefix) => path_has_prefix(image_path, prefix),
            ReaderMatch::Name(name) => eq_ci(base_name(image_path), name),
            ReaderMatch::All(rules) => !rules.is_empty() && rules.iter().all(|r| r.matches(image_path, publisher)),
        }
    }
}

/// True when `image_path` (any process) is sanctioned by ANY rule in `rules`.
/// `publisher` is the already-extracted signer CN (or `None` if unsigned /
/// unverifiable). Pure — the full-matcher form the tests exercise; the live
/// classifier ([`crate::exfil`]) applies the same predicate but defers the
/// signer lookup until a publisher rule is actually in play.
pub fn is_sanctioned(image_path: &str, publisher: Option<&str>, rules: &[ReaderMatch]) -> bool {
    rules.iter().any(|r| r.matches(image_path, publisher))
}

// ---------------------------------------------------------------------------
// Pure matching helpers.
// ---------------------------------------------------------------------------

// Case-insensitive equality with UNICODE case folding (not ASCII-only), so an
// accented vendor name typed in a different case still matches — e.g. a signer
// "CAFÉ CORP" and a rule "café corp". `to_lowercase()` is Unicode-aware (folds
// É→é) and, for pure-ASCII input, is identical to the old ASCII fold — so existing
// ASCII publisher/name rules behave exactly as before. This also aligns the agent
// with the server, whose dedup uses Postgres `lower()` (Unicode-aware on UTF-8).
// (Full case-folding — ß→ss, ligatures — would need a crate; to_lowercase covers
// the accented-name case without adding a dependency.)
fn eq_ci(a: &str, b: &str) -> bool {
    a.trim().to_lowercase() == b.trim().to_lowercase()
}

/// Final path component of `image_path`, splitting on either separator. Empty
/// input (or a trailing separator) yields the whole (trimmed) string.
fn base_name(image_path: &str) -> &str {
    let p = image_path.trim_end_matches(['\\', '/']);
    match p.rsplit(['\\', '/']).next() {
        Some(b) if !b.is_empty() => b,
        _ => p,
    }
}

/// Case-insensitive, separator-agnostic path-prefix test at a component
/// boundary: `C:\Program Files\App` matches `C:\Program Files\App\bin\a.exe` and
/// the exact path, but NOT `C:\Program Files\Application\…` (boundary guard, so
/// `…\App` never claims `…\Application`). Both sides are lowercased and have
/// their separators normalized to `\` before comparison.
fn path_has_prefix(image_path: &str, prefix: &str) -> bool {
    // Unicode-aware lowercasing (matches eq_ci) so an accented folder name in an
    // install-path rule folds correctly; identical to the ASCII fold for ASCII paths.
    let norm = |s: &str| s.trim().replace('/', "\\").to_lowercase();
    let path = norm(image_path);
    let mut pfx = norm(prefix);
    if pfx.is_empty() {
        return false;
    }
    // A prefix written with a trailing separator matches at that boundary
    // already; strip it so the boundary check below is uniform.
    while pfx.ends_with('\\') {
        pfx.pop();
    }
    if pfx.is_empty() {
        return false;
    }
    // Defensive: a bare drive root ("c:" after the trailing-slash strip) would
    // match every path on the volume — a catch-all that silently disables read-
    // deny. The server rejects such rules, but a local agent.toml rule is
    // unchecked, so never honour a whole-volume path prefix here.
    if pfx.len() == 2 && pfx.as_bytes()[1] == b':' && pfx.as_bytes()[0].is_ascii_alphabetic() {
        return false;
    }
    // An exact executable rule cannot become a directory grant just because
    // Windows permits a directory itself to have an .exe suffix.
    if pfx.ends_with(".exe") { return path == pfx; }
    match path.strip_prefix(&pfx) {
        Some(rest) => rest.is_empty() || rest.starts_with('\\'),
        None => false,
    }
}

// ---------------------------------------------------------------------------
// Local TOML rule: every populated identity constraint must match.
// ---------------------------------------------------------------------------

/// One `[[trusted_readers]]` entry from `agent.toml`. Fields combine with AND.
/// A rule with no matcher is dropped (never a catch-all — an empty allowlist in
/// the allowlist posture would make EVERY process untrusted, so a malformed
/// rule must not silently become one).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct TrustedReaderRule {
    /// Authenticode signer subject CN (e.g. `"Microsoft Corporation"`).
    #[serde(default)]
    pub publisher: Option<String>,
    /// Image path prefix (e.g. `"C:\\Program Files\\Microsoft Office"`).
    #[serde(default)]
    pub path: Option<String>,
    /// Image base name (e.g. `"winword.exe"`).
    #[serde(default)]
    pub name: Option<String>,
    /// Free-form operator note (why this app is trusted).
    #[serde(default)]
    pub note: Option<String>,
    /// Allow (default) or deny-override. A local `[[trusted_readers]]` entry may
    /// set `kind = "deny"` to block an app the same way the console does.
    #[serde(default)]
    pub kind: ReaderKind,
}

impl TrustedReaderRule {
    /// Resolve all normalized constraints; an empty rule never matches.
    pub fn to_match(&self) -> Option<ReaderMatch> {
        let mut rules = Vec::new();
        if let Some(p) = non_empty(&self.publisher) { rules.push(ReaderMatch::Publisher(p)); }
        if let Some(p) = non_empty(&self.path) { rules.push(ReaderMatch::Path(p)); }
        if let Some(n) = non_empty(&self.name) { rules.push(ReaderMatch::Name(n)); }
        match rules.len() { 0 => None, 1 => rules.pop(), _ => Some(ReaderMatch::All(rules)) }
    }
}

fn non_empty(v: &Option<String>) -> Option<String> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

/// Resolve a slice of local + synced rules into the effective matcher list,
/// dropping any rule with no matcher. This is what [`crate::exfil`] evaluates
/// each process against.
pub fn resolve_matches(rules: &[TrustedReaderRule]) -> Vec<ReaderMatch> {
    rules.iter().filter_map(TrustedReaderRule::to_match).collect()
}

/// The effective matchers partitioned by disposition: `(allow, deny)`. A process
/// is TRUSTED iff it matches an `allow` matcher AND matches NO `deny` matcher.
/// The classifier ([`crate::exfil`]) uses this so a deny-override wins over any
/// allow (e.g. block Teams by name while `Microsoft Corporation` stays trusted).
pub fn resolve_split(rules: &[TrustedReaderRule]) -> (Vec<ReaderMatch>, Vec<ReaderMatch>) {
    let mut allow = Vec::new();
    let mut deny = Vec::new();
    for rule in rules {
        if let Some(m) = rule.to_match() {
            match rule.kind {
                ReaderKind::Allow => allow.push(m),
                ReaderKind::Deny => deny.push(m),
            }
        }
    }
    (allow, deny)
}

// ---------------------------------------------------------------------------
// Server-sync wire shape (GET /agent/trusted-readers) + persistence. Mirrors
// trustsync.rs's destination flow: metadata only, fail-soft to last-persisted.
// ---------------------------------------------------------------------------

/// One reader rule as delivered by the management server: `{matchType, value}`
/// where `matchType ∈ {publisher, path, name}`. An unknown `matchType` yields
/// no matcher (dropped by [`resolve_matches`]).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
pub struct SyncedReader {
    #[serde(rename = "matchType")]
    pub match_type: String,
    pub value: String,
    /// "allow" (default) or "deny". Older servers omit it → defaults to Allow, so
    /// delivery is back-compatible in both directions.
    #[serde(default, skip_serializing_if = "is_allow")]
    pub kind: ReaderKind,
}

/// Serde helper: don't serialize the common `Allow` kind, keeping the persisted
/// `trusted-readers.json` compact and byte-identical to pre-deny files for allow
/// rules (round-trips cleanly with older/newer readers).
fn is_allow(k: &ReaderKind) -> bool {
    matches!(k, ReaderKind::Allow)
}

impl SyncedReader {
    /// Convert to a local-shaped rule so the merged list is one type, carrying the
    /// allow/deny kind through unchanged.
    pub fn to_rule(&self) -> TrustedReaderRule {
        let val = Some(self.value.clone());
        let mut rule = match self.match_type.as_str() {
            "publisher" => TrustedReaderRule { publisher: val, ..Default::default() },
            "path" => TrustedReaderRule { path: val, ..Default::default() },
            "name" => TrustedReaderRule { name: val, ..Default::default() },
            // The value is JSON so the existing server/storage schema can carry
            // compound identities without weakening older single-match rules.
            "application" => serde_json::from_str::<TrustedReaderRule>(&self.value).unwrap_or_default(),
            _ => TrustedReaderRule::default(),
        };
        rule.kind = self.kind;
        rule
    }
}

/// Serialize synced readers for the at-rest `trusted-readers.json` (metadata
/// only). Round-trips with [`parse_readers`].
pub fn serialize_readers(readers: &[SyncedReader]) -> Vec<u8> {
    let doc = serde_json::json!({ "readers": readers });
    serde_json::to_vec(&doc).unwrap_or_else(|_| br#"{"readers":[]}"#.to_vec())
}

/// Parse the persisted `trusted-readers.json` back into synced readers.
pub fn parse_readers(bytes: &[u8]) -> Result<Vec<SyncedReader>, serde_json::Error> {
    #[derive(Deserialize)]
    struct PersistedFile {
        #[serde(default)]
        readers: Vec<SyncedReader>,
    }
    let pf: PersistedFile = serde_json::from_slice(bytes)?;
    Ok(pf.readers)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(v: &[ReaderMatch]) -> Vec<ReaderMatch> {
        v.to_vec()
    }

    // --- base_name / path prefix (pure) ------------------------------------

    #[test]
    fn base_name_splits_both_separators() {
        assert_eq!(base_name(r"C:\Program Files\App\winword.exe"), "winword.exe");
        assert_eq!(base_name("/usr/bin/curl"), "curl");
        assert_eq!(base_name("solo.exe"), "solo.exe");
    }

    #[test]
    fn path_prefix_matches_at_component_boundary() {
        let pfx = r"C:\Program Files\Microsoft Office";
        assert!(path_has_prefix(r"C:\Program Files\Microsoft Office\root\WINWORD.EXE", pfx));
        assert!(path_has_prefix(r"c:\program files\microsoft office\excel.exe", pfx)); // case
        assert!(path_has_prefix(r"C:/Program Files/Microsoft Office/x.exe", pfx)); // slash
        assert!(path_has_prefix(pfx, pfx)); // exact
        assert!(path_has_prefix(&format!("{pfx}\\"), pfx)); // exact + trailing sep
    }

    #[test]
    fn path_prefix_rejects_sibling_with_shared_stem() {
        // The classic boundary bug: \App must not claim \Application.
        assert!(!path_has_prefix(r"C:\Program Files\Application\evil.exe", r"C:\Program Files\App"));
        assert!(!path_has_prefix(r"D:\other\thing.exe", r"C:\Program Files"));
        assert!(!path_has_prefix("anything", "")); // empty prefix never matches
    }

    #[test]
    fn path_rule_with_trailing_separator_is_equivalent() {
        let a = ReaderMatch::Path(r"C:\Windows".into());
        let b = ReaderMatch::Path(r"C:\Windows\".into());
        let p = r"C:\Windows\System32\svchost.exe";
        assert!(a.matches(p, None));
        assert!(b.matches(p, None));
    }

    // --- publisher matching (fail-safe on unsigned) ------------------------

    #[test]
    fn publisher_matches_ci_and_requires_a_signer() {
        let r = ReaderMatch::Publisher("Microsoft Corporation".into());
        assert!(r.matches(r"C:\x\word.exe", Some("microsoft corporation")));
        assert!(r.matches(r"C:\x\word.exe", Some("  Microsoft Corporation ")));
        // Unsigned / unverifiable => never sanctioned by publisher.
        assert!(!r.matches(r"C:\x\word.exe", None));
        assert!(!r.matches(r"C:\x\word.exe", Some("Evil Publisher")));
    }

    #[test]
    fn publisher_matches_accented_name_with_unicode_case_folding() {
        // A signer whose ACCENTED letter differs in case must still match — ASCII-
        // only folding (the old behaviour) would miss it.
        let r = ReaderMatch::Publisher("café corp".into());
        assert!(r.matches(r"C:\x\app.exe", Some("CAFÉ CORP")));
        assert!(r.matches(r"C:\x\app.exe", Some("Café Corp")));

        let s = ReaderMatch::Publisher("Société Générale".into());
        assert!(s.matches(r"C:\x\app.exe", Some("société générale")));
        // Case-folding, NOT accent-stripping: an accent-free signer is a genuinely
        // different name and must NOT match (avoids false-positive trust).
        assert!(!s.matches(r"C:\x\app.exe", Some("societe generale")));
    }

    #[test]
    fn path_prefix_folds_accented_folder_names() {
        let pfx = r"C:\Café\App";
        assert!(path_has_prefix(r"C:\CAFÉ\APP\bin\x.exe", pfx)); // accented case-insensitive
        assert!(!path_has_prefix(r"C:\Cafe\App\x.exe", pfx)); // accent-free is different
    }

    #[test]
    fn needs_publisher_only_for_publisher_rule() {
        assert!(ReaderMatch::Publisher("x".into()).needs_publisher());
        assert!(!ReaderMatch::Path("x".into()).needs_publisher());
        assert!(!ReaderMatch::Name("x".into()).needs_publisher());
    }

    // --- name matching -----------------------------------------------------

    #[test]
    fn name_matches_base_name_ci() {
        let r = ReaderMatch::Name("winword.exe".into());
        assert!(r.matches(r"C:\Program Files\Office\WINWORD.EXE", None));
        assert!(!r.matches(r"C:\evil\winword.exe.bak", None));
        assert!(!r.matches(r"C:\evil\notword.exe", None));
    }

    // --- is_sanctioned aggregate -------------------------------------------

    #[test]
    fn is_sanctioned_any_rule_wins() {
        let rs = rules(&[
            ReaderMatch::Path(r"C:\Windows".into()),
            ReaderMatch::Publisher("Adobe Inc.".into()),
            ReaderMatch::Name("winword.exe".into()),
        ]);
        // by path
        assert!(is_sanctioned(r"C:\Windows\System32\svchost.exe", None, &rs));
        // by publisher (needs the signer)
        assert!(is_sanctioned(r"C:\x\acrobat.exe", Some("Adobe Inc."), &rs));
        // by name
        assert!(is_sanctioned(r"C:\any\WINWORD.EXE", None, &rs));
        // an unknown, unsigned tool → NOT sanctioned → untrusted reader.
        assert!(!is_sanctioned(r"C:\Users\bob\Downloads\rustdesk.exe", None, &rs));
        // empty allowlist → nothing sanctioned (every process is untrusted).
        assert!(!is_sanctioned(r"C:\Windows\explorer.exe", None, &[]));
    }

    // --- rule resolution + priority ----------------------------------------

    #[test]
    fn application_constraints_are_all_required() {
        let r = TrustedReaderRule {
            publisher: Some("Microsoft Corporation".into()),
            path: Some(r"C:\Windows".into()),
            name: Some("x.exe".into()),
            ..Default::default()
        };
        let matcher = r.to_match().unwrap();
        assert!(matcher.matches(r"C:\Windows\x.exe", Some("Microsoft Corporation")));
        assert!(!matcher.matches(r"C:\Windows\System32\curl.exe", Some("Microsoft Corporation")));
        assert!(!matcher.matches(r"C:\Users\user\x.exe", Some("Microsoft Corporation")));
        assert!(!matcher.matches(r"C:\Windows\x.exe", None));

        let only_path = TrustedReaderRule {
            publisher: Some("   ".into()), // blank ⇒ skipped
            path: Some(r"C:\Windows".into()),
            ..Default::default()
        };
        assert_eq!(only_path.to_match(), Some(ReaderMatch::Path(r"C:\Windows".into())));

        let empty = TrustedReaderRule { name: Some("  ".into()), ..Default::default() };
        assert_eq!(empty.to_match(), None, "a rule with no non-empty matcher is dropped");
    }

    #[test]
    fn resolve_drops_matcherless_rules() {
        let rules = vec![
            TrustedReaderRule { note: Some("junk".into()), ..Default::default() },
            TrustedReaderRule { path: Some(r"C:\Windows".into()), ..Default::default() },
        ];
        assert_eq!(resolve_matches(&rules), vec![ReaderMatch::Path(r"C:\Windows".into())]);
    }

    #[test]
    fn resolve_split_partitions_allow_and_deny_and_deny_overrides() {
        // A broad publisher allow + a name deny carve-out (the Teams/OneDrive case).
        let rules = vec![
            TrustedReaderRule { publisher: Some("Microsoft Corporation".into()),
                path: Some(r"C:\Program Files".into()), name: Some("WINWORD.EXE".into()), ..Default::default() },
            TrustedReaderRule { publisher: Some("Microsoft Corporation".into()),
                path: Some(r"C:\Program Files\WindowsApps".into()), name: Some("ms-teams.exe".into()), ..Default::default() },
            TrustedReaderRule { name: Some("ms-teams.exe".into()), kind: ReaderKind::Deny, ..Default::default() },
        ];
        let (allow, deny) = resolve_split(&rules);
        assert_eq!(allow.len(), 2);
        assert_eq!(deny, vec![ReaderMatch::Name("ms-teams.exe".into())]);

        // Teams: matches its application allow AND the identity deny → deny wins.
        let teams = r"C:\Program Files\WindowsApps\MSTeams\ms-teams.exe";
        let allowed = is_sanctioned(teams, Some("Microsoft Corporation"), &allow);
        let denied = deny.iter().any(|r| r.matches(teams, Some("Microsoft Corporation")));
        assert!(allowed && denied, "Teams matches both lists");
        assert!(allowed && !denied == false, "effective trust must be false (deny wins)");

        // Word: matches allow, not deny → stays trusted.
        let word = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE";
        assert!(is_sanctioned(word, Some("Microsoft Corporation"), &allow));
        assert!(!deny.iter().any(|r| r.matches(word, Some("Microsoft Corporation"))));
    }

    // --- synced wire conversion + persistence round-trip -------------------

    #[test]
    fn synced_reader_converts_by_match_type() {
        let cases = [
            ("publisher", ReaderMatch::Publisher("Microsoft Corporation".into())),
            ("path", ReaderMatch::Path(r"C:\Windows".into())),
            ("name", ReaderMatch::Name("winword.exe".into())),
        ];
        for (mt, expected) in cases {
            let sr = SyncedReader { match_type: mt.into(), kind: ReaderKind::Allow, value: match &expected {
                ReaderMatch::Publisher(v) | ReaderMatch::Path(v) | ReaderMatch::Name(v) => v.clone(),
                ReaderMatch::All(_) => unreachable!("single-matcher fixture"),
            }};
            assert_eq!(sr.to_rule().to_match(), Some(expected));
        }
        // Unknown match type ⇒ no matcher (dropped).
        let unknown = SyncedReader { match_type: "sha256".into(), value: "abc".into(), kind: ReaderKind::Allow };
        assert_eq!(unknown.to_rule().to_match(), None);
    }

    #[test]
    fn synced_reader_carries_deny_kind_and_defaults_to_allow() {
        // Explicit deny flows through to the rule.
        let d = SyncedReader { match_type: "name".into(), value: "ms-teams.exe".into(), kind: ReaderKind::Deny };
        assert_eq!(d.to_rule().kind, ReaderKind::Deny);
        // A wire object with NO kind field (older server) deserializes as Allow.
        let sr: SyncedReader = serde_json::from_str(r#"{"matchType":"name","value":"x.exe"}"#).unwrap();
        assert_eq!(sr.kind, ReaderKind::Allow);
        // An explicit "deny" on the wire deserializes correctly.
        let sd: SyncedReader = serde_json::from_str(r#"{"matchType":"name","value":"x.exe","kind":"deny"}"#).unwrap();
        assert_eq!(sd.kind, ReaderKind::Deny);
    }

    #[test]
    fn readers_persist_round_trips() {
        let readers = vec![
            SyncedReader { match_type: "publisher".into(), value: "Microsoft Corporation".into(), kind: ReaderKind::Allow },
            SyncedReader { match_type: "path".into(), value: r"C:\Program Files\Adobe".into(), kind: ReaderKind::Allow },
            SyncedReader { match_type: "name".into(), value: "backup.exe".into(), kind: ReaderKind::Deny },
        ];
        let bytes = serialize_readers(&readers);
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.contains("matchType"));
        assert!(text.contains("Microsoft Corporation"));
        assert_eq!(parse_readers(&bytes).unwrap(), readers);
    }

    #[test]
    fn parse_readers_missing_shape_is_empty() {
        assert!(parse_readers(b"{}").unwrap().is_empty());
    }
}
