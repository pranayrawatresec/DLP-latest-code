//! Bounded-format text extraction — Rust port of the server's
//! lib/extractText.js (content-inspection groundwork).
//!
//! Turns file bytes into plain text so the detection layers (keyword /
//! fingerprint matching) can inspect content on the endpoint without ever
//! shelling out or touching the network. Same bounded format set and the
//! same machine-readable refusal reasons as the server:
//!   plain text  — .txt .md .csv .log + common source extensions (UTF-8,
//!                 with UTF-8 / UTF-16LE / UTF-16BE BOM handling)
//!   .docx/.xlsx/.pptx — OOXML zips, text pulled from the relevant XML
//!                 parts with a narrow scanner (no XML DOM)
//!   .pdf        — text layer only, via pdf-extract (no OCR)
//!   .zip        — recurse into supported members (depth/size bounded)
//!
//! Behaviour parity with the server matters (same formats readable, same
//! refusal reasons); byte-identical text does NOT — fingerprint
//! normalization absorbs whitespace differences between the two extractors.
//!
//! Bombs and abuse are bounded exactly like the server: 100MB input cap,
//! zip recursion depth cap, per-member and total-extracted-text caps, and
//! hard-capped inflation (a lying zip size field cannot balloon memory).
//!
//! NEVER log extracted text or input bytes here or in callers — document
//! content is exactly the sensitive data this product exists to protect.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Cursor, Read};

/// Reject anything larger outright.
pub const MAX_BUFFER_BYTES: usize = 100 * 1024 * 1024;
/// Zip-in-zip nesting cap (top-level zip = depth 1).
pub const ZIP_MAX_DEPTH: u32 = 3;
/// Per-member inflated cap.
pub const ZIP_MEMBER_CAP_BYTES: u64 = 20 * 1024 * 1024;
/// Total extracted text cap (chars) across a zip recursion.
pub const ZIP_TOTAL_TEXT_CAP: usize = 10 * 1024 * 1024;

/// Machine-readable refusal reasons — the exact reason codes the server's
/// UnreadableError carries, so policy decisions stay consistent across the
/// server and the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    UnsupportedFormat,
    BinaryContent,
    EncryptedContainer,
    NoTextLayer,
    CorruptContainer,
    TooLarge,
}

impl Reason {
    /// Wire/reason code — identical strings to lib/extractText.js.
    pub fn code(self) -> &'static str {
        match self {
            Reason::UnsupportedFormat => "unsupported-format",
            Reason::BinaryContent => "binary-content",
            Reason::EncryptedContainer => "encrypted-container",
            Reason::NoTextLayer => "no-text-layer",
            Reason::CorruptContainer => "corrupt-container",
            Reason::TooLarge => "too-large",
        }
    }
}

/// Refusal error — mirrors the server's UnreadableError (message == reason).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unreadable {
    pub reason: Reason,
}

impl Unreadable {
    fn new(reason: Reason) -> Self {
        Self { reason }
    }
}

impl fmt::Display for Unreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason.code())
    }
}

impl std::error::Error for Unreadable {}

/// Successful extraction: the text plus the recognised format
/// ("text" | "docx" | "xlsx" | "pptx" | "pdf" | "zip").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedText {
    pub text: String,
    pub format: String,
    /// A negative match is authoritative only when every member was inspected.
    pub complete: bool,
}

// ---------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------

/// Plain-text family: decoded as UTF-8 (BOM-aware). Deliberately a closed
/// extension hints; byte signatures and validated Unicode take precedence so
/// renaming a supported document does not prevent inspection.
fn is_text_extension(ext: &str) -> bool {
    matches!(
        ext,
        "txt" | "md" | "markdown" | "csv" | "tsv" | "log"
            // common source / config extensions
            | "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "json" | "xml" | "html"
            | "htm" | "css" | "py" | "java" | "c" | "h" | "cpp" | "hpp" | "cc" | "cs"
            | "go" | "rs" | "rb" | "php" | "pl" | "sh" | "bash" | "ps1" | "psm1"
            | "bat" | "cmd" | "sql" | "yaml" | "yml" | "ini" | "cfg" | "conf"
            | "toml" | "properties" | "env"
    )
}

fn extension_of(filename: &str) -> String {
    let base = filename.rsplit(['/', '\\']).next().unwrap_or("");
    // NTFS stream names are not extensions. Prefer the stream's extension when
    // it has one, otherwise use the carrier's (file.txt:hidden:$DATA).
    let parts: Vec<_> = base.split(':').collect();
    let base = parts.iter().rev().find(|p| p.contains('.') && **p != "$DATA")
        .copied().unwrap_or(parts[0]);
    match base.rfind('.') {
        // no extension, or dotfiles like ".env" — unsupported in v1
        Some(dot) if dot > 0 => base[dot + 1..].to_lowercase(),
        _ => String::new(),
    }
}

/// Decode ONLY the five predefined XML entities (v1 scope — OOXML writers
/// escape text content with exactly these).
fn decode_xml_entities(s: &str) -> String {
    const ENTITIES: [(&str, char); 5] = [
        ("&amp;", '&'),
        ("&lt;", '<'),
        ("&gt;", '>'),
        ("&quot;", '"'),
        ("&apos;", '\''),
    ];
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        match ENTITIES.iter().find(|(ent, _)| rest.starts_with(ent)) {
            Some((ent, ch)) => {
                out.push(*ch);
                rest = &rest[ent.len()..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// OLE/CFB magic — password-protected OOXML files are wrapped in a CFB
/// container (plain OOXML is a zip). Seeing this under a .docx/.xlsx/.pptx
/// name means "encrypted", not "legacy binary office".
fn is_cfb(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0] == 0xd0 && bytes[1] == 0xcf && bytes[2] == 0x11 && bytes[3] == 0xe0
}

fn decode_utf16(body: &[u8], big_endian: bool) -> Result<String, Unreadable> {
    if body.len() % 2 != 0 {
        return Err(Unreadable::new(Reason::BinaryContent));
    }
    let units: Vec<u16> = body
        .chunks_exact(2)
        .map(|c| {
            if big_endian {
                u16::from_be_bytes([c[0], c[1]])
            } else {
                u16::from_le_bytes([c[0], c[1]])
            }
        })
        .collect();
    // Lossy, matching Node's Buffer.toString('utf16le') (unpaired
    // surrogates become U+FFFD rather than refusing the whole file).
    Ok(String::from_utf16_lossy(&units))
}

/// UTF-8 (BOM-aware) decode with sanity checks. NUL bytes or invalid UTF-8
/// mean "this is not text" — refuse rather than emit mojibake the policy
/// engine would silently fail to match against.
fn decode_plain_text(bytes: &[u8]) -> Result<String, Unreadable> {
    // UTF-16 BOMs first (a UTF-16 file is FULL of NUL bytes — legitimate).
    if bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe {
        return decode_utf16(&bytes[2..], false);
    }
    if bytes.len() >= 2 && bytes[0] == 0xfe && bytes[1] == 0xff {
        return decode_utf16(&bytes[2..], true);
    }
    if bytes.contains(&0x00) {
        return Err(Unreadable::new(Reason::BinaryContent));
    }
    let body = bytes.strip_prefix(b"\xef\xbb\xbf".as_slice()).unwrap_or(bytes);
    match std::str::from_utf8(body) {
        Ok(s) => Ok(s.to_string()),
        Err(_) => Err(Unreadable::new(Reason::BinaryContent)),
    }
}

// ---------------------------------------------------------------------
// zip plumbing (zip crate, bounded)
// ---------------------------------------------------------------------

/// `data: None` means the member exceeded the per-file cap and was skipped.
struct ZipEntry {
    name: String,
    data: Option<Vec<u8>>,
}

/// Read selected members of a zip buffer into memory, in archive order.
/// * ANY entry with the encryption bit set makes the whole container
///   'encrypted-container' — fail secure, no partials.
/// * Members whose (claimed or actual) inflated size exceeds the cap are
///   skipped via `data: None` — reads are hard-capped, so a lying size
///   field cannot balloon memory.
fn read_zip_entries(
    bytes: &[u8],
    should_read: &dyn Fn(&str) -> bool,
    per_file_cap: u64,
    budget: &mut Budget,
) -> Result<Vec<ZipEntry>, Unreadable> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|_| Unreadable::new(Reason::CorruptContainer))?;
    let mut out = Vec::new();
    if archive.len() > 4096 {
        return Err(Unreadable::new(Reason::TooLarge));
    }
    for i in 0..archive.len() {
        // Raw handle first: the encryption check must run for EVERY entry,
        // including directories and members we will never read.
        let (name, size, wanted) = {
            let entry = archive
                .by_index_raw(i)
                .map_err(|_| Unreadable::new(Reason::CorruptContainer))?;
            if entry.encrypted() {
                return Err(Unreadable::new(Reason::EncryptedContainer));
            }
            let name = entry.name().to_string();
            let wanted = !entry.is_dir() && !name.ends_with('/') && should_read(&name);
            (name, entry.size(), wanted)
        };
        if !wanted {
            continue; // directory or not wanted — skip without inflating
        }
        if size > per_file_cap || size > budget.inflated_remaining as u64 {
            budget.complete = false;
            out.push(ZipEntry { name, data: None });
            continue;
        }
        let mut entry = archive
            .by_index(i)
            .map_err(|_| Unreadable::new(Reason::CorruptContainer))?;
        let mut data = Vec::new();
        if (&mut entry)
            .take(per_file_cap.min(budget.inflated_remaining as u64) + 1)
            .read_to_end(&mut data)
            .is_err()
        {
            return Err(Unreadable::new(Reason::CorruptContainer));
        }
        let oversized = data.len() as u64 > per_file_cap;
        let exceeds_total = data.len() > budget.inflated_remaining;
        budget.inflated_remaining = budget.inflated_remaining.saturating_sub(data.len());
        if exceeds_total || oversized { budget.complete = false; }
        out.push(ZipEntry {
            name,
            data: if oversized || exceeds_total { None } else { Some(data) },
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// narrow OOXML scanning (no XML DOM — same v1 scope as the server's regex)
// ---------------------------------------------------------------------

/// Pull the text of every `<tag>` / `<tag attr…>` element from OOXML
/// markup, in document order. The OOXML text elements we target never nest
/// themselves, so a linear scan is sufficient.
fn xml_element_text(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(found) = xml[pos..].find(&open) {
        let after_open = pos + found + open.len();
        let rest = &xml[after_open..];
        let content_start = if rest.starts_with('>') {
            after_open + 1
        } else if rest.chars().next().is_some_and(char::is_whitespace) {
            // attributes: skip to the closing '>' of the start tag
            match rest.find('>') {
                Some(gt) => after_open + gt + 1,
                None => break,
            }
        } else {
            // longer tag name sharing the prefix (e.g. <w:tbl> vs <w:t>)
            pos = after_open;
            continue;
        };
        match xml[content_start..].find(&close) {
            Some(end) => {
                out.push(decode_xml_entities(&xml[content_start..content_start + end]));
                pos = content_start + end + close.len();
            }
            None => break,
        }
    }
    out
}

// ---------------------------------------------------------------------
// per-format extractors
// ---------------------------------------------------------------------

fn is_docx_part(name: &str) -> bool {
    if name == "word/document.xml" {
        return true;
    }
    // word/header\d*.xml | word/footer\d*.xml
    let Some(rest) = name.strip_prefix("word/") else {
        return false;
    };
    let Some(digits) = rest
        .strip_prefix("header")
        .or_else(|| rest.strip_prefix("footer"))
        .and_then(|r| r.strip_suffix(".xml"))
    else {
        return false;
    };
    digits.chars().all(|c| c.is_ascii_digit())
}

/// .docx — word/document.xml (+ headers/footers). `<w:t>` holds the runs;
/// `</w:p>` ends a paragraph, which we render as a newline.
fn extract_docx(bytes: &[u8], budget: &mut Budget) -> Result<String, Unreadable> {
    let entries = read_zip_entries(bytes, &is_docx_part, ZIP_MEMBER_CAP_BYTES, budget)?;
    if entries.iter().any(|e| e.data.is_none()) { return Err(Unreadable::new(Reason::TooLarge)); }
    let mut by_name: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for entry in entries {
        if let Some(data) = entry.data {
            by_name.insert(entry.name, data);
        }
    }
    if !by_name.contains_key("word/document.xml") {
        return Err(Unreadable::new(Reason::CorruptContainer));
    }
    // document.xml first, then headers/footers in sorted-name order
    // (BTreeMap iteration is already sorted).
    let part_names = std::iter::once("word/document.xml")
        .chain(by_name.keys().map(String::as_str).filter(|n| *n != "word/document.xml"));
    let mut paragraphs = Vec::new();
    for name in part_names {
        let xml = String::from_utf8_lossy(&by_name[name]);
        for chunk in xml.split("</w:p>") {
            let runs = xml_element_text(chunk, "w:t").concat();
            if !runs.is_empty() {
                paragraphs.push(runs);
            }
        }
    }
    Ok(paragraphs.join("\n"))
}

fn is_xlsx_part(name: &str) -> bool {
    if name == "xl/sharedStrings.xml" {
        return true;
    }
    // xl/worksheets/sheet[^/]*.xml
    name.strip_prefix("xl/worksheets/sheet")
        .and_then(|r| r.strip_suffix(".xml"))
        .is_some_and(|mid| !mid.contains('/'))
}

/// .xlsx — the shared-string table plus inline strings in the sheets.
/// (Numbers/formulas are not text content and are out of v1 scope.)
fn extract_xlsx(bytes: &[u8], budget: &mut Budget) -> Result<String, Unreadable> {
    let entries = read_zip_entries(bytes, &is_xlsx_part, ZIP_MEMBER_CAP_BYTES, budget)?;
    if entries.iter().any(|e| e.data.is_none()) { return Err(Unreadable::new(Reason::TooLarge)); }
    let usable: Vec<&ZipEntry> = entries.iter().filter(|e| e.data.is_some()).collect();
    if usable.is_empty() {
        return Err(Unreadable::new(Reason::CorruptContainer));
    }
    let mut parts = Vec::new();
    for entry in usable {
        let xml = String::from_utf8_lossy(entry.data.as_deref().unwrap_or_default());
        if entry.name == "xl/sharedStrings.xml" {
            parts.extend(xml_element_text(&xml, "t"));
        } else {
            // inline strings live in <is><t>…</t></is> cells; only pull those
            let mut pos = 0;
            while let Some(found) = xml[pos..].find("<is>") {
                let start = pos + found;
                match xml[start..].find("</is>") {
                    Some(end) => {
                        let block = &xml[start..start + end + "</is>".len()];
                        parts.extend(xml_element_text(block, "t"));
                        pos = start + end + "</is>".len();
                    }
                    None => break,
                }
            }
        }
    }
    Ok(parts.join("\n"))
}

/// ppt/slides/slideN.xml → N
fn pptx_slide_number(name: &str) -> Option<u64> {
    let digits = name
        .strip_prefix("ppt/slides/slide")?
        .strip_suffix(".xml")?;
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// .pptx — every ppt/slides/slideN.xml in slide order; `<a:t>` holds the text.
fn extract_pptx(bytes: &[u8], budget: &mut Budget) -> Result<String, Unreadable> {
    let entries = read_zip_entries(bytes, &|n| pptx_slide_number(n).is_some(), ZIP_MEMBER_CAP_BYTES, budget)?;
    if entries.iter().any(|e| e.data.is_none()) { return Err(Unreadable::new(Reason::TooLarge)); }
    let mut usable: Vec<(u64, Vec<u8>)> = entries
        .into_iter()
        .filter_map(|e| Some((pptx_slide_number(&e.name)?, e.data?)))
        .collect();
    if usable.is_empty() {
        return Err(Unreadable::new(Reason::CorruptContainer));
    }
    usable.sort_by_key(|(n, _)| *n);
    let slides: Vec<String> = usable
        .iter()
        .map(|(_, data)| xml_element_text(&String::from_utf8_lossy(data), "a:t").join("\n"))
        .collect();
    Ok(slides.join("\n"))
}

/// .pdf — text layer only (no OCR; scanned documents refuse loudly so
/// policy can decide, instead of silently matching nothing). pdf-extract
/// panics on some malformed inputs, so the call is unwind-guarded — a
/// hostile PDF must refuse, never crash the agent.
fn extract_pdf(bytes: &[u8]) -> Result<String, Unreadable> {
    let text = match std::panic::catch_unwind(|| pdf_extract::extract_text_from_mem(bytes)) {
        Ok(Ok(text)) => text,
        Ok(Err(err)) => {
            // lopdf reports password-protected PDFs as decryption errors.
            let msg = err.to_string().to_lowercase();
            if msg.contains("decrypt") || msg.contains("password") || msg.contains("encrypt") {
                return Err(Unreadable::new(Reason::EncryptedContainer));
            }
            return Err(Unreadable::new(Reason::CorruptContainer));
        }
        Err(_) => return Err(Unreadable::new(Reason::CorruptContainer)),
    };
    if text.trim().is_empty() {
        return Err(Unreadable::new(Reason::NoTextLayer));
    }
    Ok(text)
}

// ---------------------------------------------------------------------
// zip recursion + dispatch
// ---------------------------------------------------------------------

struct Budget {
    remaining: usize, // chars of extracted text still allowed
    inflated_remaining: usize, // shared across all nested archives
    complete: bool,
}

/// First `max_chars` chars of `text` (byte-safe) plus the char count used.
fn clip_chars(text: &str, max_chars: usize) -> (&str, usize) {
    if text.len() <= max_chars {
        return (text, text.chars().count()); // bytes >= chars, so it fits
    }
    let mut count = 0;
    for (i, _) in text.char_indices() {
        if count == max_chars {
            return (&text[..i], count);
        }
        count += 1;
    }
    (text, count)
}

/// .zip — recurse into supported members, bounded (see caps at top).
/// Unsupported/unreadable members are skipped SILENTLY (a zip full of .exes
/// legitimately yields the text of just its one .txt) — but encryption
/// anywhere inside still refuses the whole container, fail secure.
fn extract_zip(bytes: &[u8], depth: u32, budget: &mut Budget) -> Result<String, Unreadable> {
    let entries = read_zip_entries(bytes, &|_| true, ZIP_MEMBER_CAP_BYTES, budget)?;
    let mut pieces = Vec::new();
    for entry in entries {
        let Some(data) = entry.data else {
            budget.complete = false;
            continue; // oversized member
        };
        if budget.remaining == 0 {
            budget.complete = false;
            break;
        }
        let ext = sniff_format(&data, &extension_of(&entry.name));
        if matches!(ext.as_str(), "zip" | "cab") && depth >= ZIP_MAX_DEPTH {
            budget.complete = false;
            continue; // depth cap: skip, don't recurse
        }
        let next_depth = depth + u32::from(matches!(ext.as_str(), "zip" | "cab"));
        match extract_by_extension(&data, &ext, next_depth, budget) {
            Ok(text) => {
                if text.is_empty() {
                    continue;
                }
                let (clipped, used) = clip_chars(&text, budget.remaining);
                if clipped.len() != text.len() { budget.complete = false; }
                budget.remaining -= used;
                pieces.push(clipped.to_string());
            }
            Err(err) if err.reason == Reason::EncryptedContainer => {
                return Err(err); // encryption anywhere = refuse whole container
            }
            Err(_) => { budget.complete = false; continue; }
        }
    }
    Ok(pieces.join("\n"))
}

fn extract_by_extension(
    bytes: &[u8],
    ext: &str,
    depth: u32,
    budget: &mut Budget,
) -> Result<String, Unreadable> {
    if is_text_extension(ext) {
        return decode_with_encodings(bytes, depth, budget);
    }
    match ext {
        "docx" | "xlsx" | "pptx" => {
            if is_cfb(bytes) {
                return Err(Unreadable::new(Reason::EncryptedContainer));
            }
            let body = match ext {
                "docx" => extract_docx(bytes, budget),
                "xlsx" => extract_xlsx(bytes, budget),
                _ => extract_pptx(bytes, budget),
            }?;
            // Embedded packages and added members must not disappear just
            // because the ZIP also contains an Office document.xml.
            let entries = read_zip_entries(bytes, &|n| {
                !(n.ends_with(".xml") || n.ends_with(".rels"))
            }, ZIP_MEMBER_CAP_BYTES, budget)?;
            let mut pieces = vec![body];
            for entry in entries {
                let Some(data) = entry.data else { budget.complete = false; continue; };
                let format = sniff_format(&data, &extension_of(&entry.name));
                if depth >= ZIP_MAX_DEPTH && matches!(format.as_str(), "zip" | "cab" | "docx" | "xlsx" | "pptx") {
                    budget.complete = false; continue;
                }
                match extract_by_extension(&data, &format, depth + 1, budget) {
                    Ok(text) => { let (text, used) = clip_chars(&text, budget.remaining);
                        budget.remaining -= used; pieces.push(text.to_string()); }
                    Err(_) => budget.complete = false,
                }
            }
            Ok(pieces.join("\n"))
        }
        "pdf" => extract_pdf(bytes),
        "zip" => extract_zip(bytes, depth, budget),
        "cab" => extract_cab(bytes, depth, budget),
        _ => Err(Unreadable::new(Reason::UnsupportedFormat)),
    }
}

/// Extract plain text from file bytes. Returns the text and the recognised
/// format; refuses anything outside the bounded v1 scope with the same
/// reason codes as the server.
pub fn extract_text(bytes: &[u8], filename: &str) -> Result<ExtractedText, Unreadable> {
    if bytes.len() > MAX_BUFFER_BYTES {
        return Err(Unreadable::new(Reason::TooLarge));
    }
    let ext = sniff_format(bytes, &extension_of(filename));
    let mut budget = Budget {
        remaining: ZIP_TOTAL_TEXT_CAP,
        inflated_remaining: MAX_BUFFER_BYTES,
        complete: true,
    };
    let text = extract_by_extension(bytes, &ext, 1, &mut budget)?;
    let format = if is_text_extension(&ext) {
        "text".to_string()
    } else {
        ext
    };
    Ok(ExtractedText { text, format, complete: budget.complete })
}

/// Format identity comes from bytes. A rename must not hide a container.
pub fn sniff_format(bytes: &[u8], extension: &str) -> String {
    if bytes.starts_with(b"%PDF-") { return "pdf".into(); }
    if bytes.starts_with(b"MSCF") { return "cab".into(); }
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        if let Ok(archive) = zip::ZipArchive::new(Cursor::new(bytes)) {
            if archive.file_names().any(|n| n == "word/document.xml") { return "docx".into(); }
            if archive.file_names().any(|n| n.starts_with("xl/")) { return "xlsx".into(); }
            if archive.file_names().any(|n| n.starts_with("ppt/slides/")) { return "pptx".into(); }
        }
        return "zip".into();
    }
    // Text is still subject to UTF validation, NUL rejection and size bounds.
    // This lets an ADS or renamed text file use the same detection pipeline.
    if decode_plain_text(bytes).is_ok() { return "txt".into(); }
    extension.into()
}

fn extract_cab(bytes: &[u8], depth: u32, budget: &mut Budget) -> Result<String, Unreadable> {
    let mut archive = cab::Cabinet::new(Cursor::new(bytes))
        .map_err(|_| Unreadable::new(Reason::CorruptContainer))?;
    let entries: Vec<_> = archive.folder_entries().flat_map(|f| f.file_entries()
        .map(|e| (e.name().to_owned(), e.uncompressed_size()))).collect();
    if entries.len() > 4096 { return Err(Unreadable::new(Reason::TooLarge)); }
    let mut pieces = Vec::new();
    for (name, size) in entries {
        if size as u64 > ZIP_MEMBER_CAP_BYTES || size as usize > budget.inflated_remaining || budget.remaining == 0 {
            budget.complete = false; continue;
        }
        let mut data = Vec::new();
        archive.read_file(&name).map_err(|_| Unreadable::new(Reason::CorruptContainer))?
            .take(ZIP_MEMBER_CAP_BYTES.min(budget.inflated_remaining as u64) + 1).read_to_end(&mut data)
            .map_err(|_| Unreadable::new(Reason::CorruptContainer))?;
        if data.len() > budget.inflated_remaining || data.len() as u64 > ZIP_MEMBER_CAP_BYTES {
            budget.complete = false; continue;
        }
        budget.inflated_remaining -= data.len();
        let ext = sniff_format(&data, &extension_of(&name));
        let container = matches!(ext.as_str(), "zip" | "cab");
        if container && depth >= ZIP_MAX_DEPTH { budget.complete = false; continue; }
        match extract_by_extension(&data, &ext, depth + u32::from(container), budget) {
            Ok(text) => {
                let full_length = text.len();
                let (text, used) = clip_chars(&text, budget.remaining);
                if text.len() != full_length { budget.complete = false; }
                budget.remaining -= used;
                pieces.push(text.to_owned());
            }
            Err(_) => budget.complete = false,
        }
    }
    Ok(pieces.join("\n"))
}

/// Decode common whole-buffer encodings without executing tools or code. A
/// successful decode is inspected, never an automatic sensitive verdict.
fn decode_with_encodings(bytes: &[u8], depth: u32, budget: &mut Budget) -> Result<String, Unreadable> {
    use base64::Engine;
    let text = decode_plain_text(bytes)?;
    // Whitespace inside prose is not an encoding indicator. Accept single
    // encoded runs, wrapped Base64 lines and certutil PEM wrappers; do not
    // concatenate ordinary words and turn clean prose into a binary decode.
    let lines: Vec<_> = text.lines().map(str::trim).filter(|l| !l.is_empty()
        && !l.starts_with("-----")).collect();
    if lines.iter().any(|l| l.bytes().any(|b| b.is_ascii_whitespace())) {
        return inspect_encoded_runs(text, depth, budget);
    }
    let compact: String = text.lines().filter(|l| !l.trim().starts_with("-----"))
        .flat_map(|l| l.chars().filter(|c| !c.is_ascii_whitespace())).collect();
    if compact.len() < 64 { return Ok(text); }
    if depth >= ZIP_MAX_DEPTH {
        if compact.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(&b)) { budget.complete = false; }
        return Ok(text);
    }
    let decoded = if compact.len() % 2 == 0 && compact.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(compact.as_bytes().chunks_exact(2).map(|b| {
            ((b[0] as char).to_digit(16).unwrap() * 16 + (b[1] as char).to_digit(16).unwrap()) as u8
        }).collect::<Vec<_>>())
    } else {
        base64::engine::general_purpose::STANDARD.decode(&compact)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&compact))
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&compact)).ok()
    };
    if let Some(decoded) = decoded {
        let ext = sniff_format(&decoded, "txt");
        match extract_by_extension(&decoded, &ext, depth + 1, budget) {
            Ok(decoded_text) => return Ok(decoded_text),
            Err(_) => budget.complete = false,
        }
    }
    inspect_encoded_runs(text, depth, budget)
}

/// Inspect common payload fields inside JSON, HTML, scripts and form text.
/// Ordinary prose has short tokens; successful decoded text is appended to the
/// original so visible content also remains inspectable. Opaque identifiers are
/// not assumed to be encodings. Depth, token count and decoded size are bounded.
fn inspect_encoded_runs(text: String, depth: u32, budget: &mut Budget) -> Result<String, Unreadable> {
    use base64::Engine;
    let mut pieces = Vec::new();
    let mut inspected = 0usize;
    for token in text.split(|c: char| !c.is_ascii_alphanumeric() && !"+/=_-".contains(c)) {
        if token.len() < 64 { continue; }
        inspected += 1;
        if inspected > 64 || depth >= ZIP_MAX_DEPTH { budget.complete = false; break; }
        let decoded = if token.len() % 2 == 0 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
            Some(token.as_bytes().chunks_exact(2).map(|b| {
                ((b[0] as char).to_digit(16).unwrap() * 16 + (b[1] as char).to_digit(16).unwrap()) as u8
            }).collect::<Vec<_>>())
        } else {
            base64::engine::general_purpose::STANDARD.decode(token)
                .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(token))
                .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(token)).ok()
        };
        if let Some(decoded) = decoded {
            let ext = sniff_format(&decoded, "");
            if ext.is_empty() { continue; }
            if budget.remaining == 0 { budget.complete = false; break; }
            match extract_by_extension(&decoded, &ext, depth + 1, budget) {
                Ok(decoded_text) => {
                    let (part, used) = clip_chars(&decoded_text, budget.remaining);
                    if part.len() != decoded_text.len() { budget.complete = false; }
                    budget.remaining -= used; pieces.push(part.to_owned());
                }
                Err(_) => budget.complete = false,
            }
        }
    }
    if pieces.is_empty() { return Ok(text); }
    Ok(std::iter::once(text).chain(pieces).collect::<Vec<_>>().join("\n"))
}

#[cfg(test)]
mod bounds_tests {
    use super::*;
    use std::io::Write;
    fn archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, bytes) in entries {
            writer.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
            writer.write_all(bytes).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }
    /// A genuine PE header (MZ, e_lfanew=64, "PE\0\0") followed by a zip: what a
    /// self-extracting archive or a deliberate polyglot looks like.
    fn pe_then(archive: &[u8]) -> Vec<u8> {
        let mut file = vec![0u8; 128];
        file[0] = b'M'; file[1] = b'Z'; file[60] = 64;
        file[64..68].copy_from_slice(b"PE\0\0");
        file.extend_from_slice(archive);
        file
    }
    /// Records what the extractor does with a PE-headed file under each name, so
    /// a driver rule that spares PE files is judged against the real behaviour.
    #[test]
    fn pe_headed_polyglot_is_readable_only_under_a_container_name() {
        let secret = b"CLASSIFIED PROGRAMME PLAN readable text inside the appended archive.";
        let file = pe_then(&archive(&[("plan.txt", secret)]));
        let mut readable = Vec::new();
        for name in ["a.exe", "a.dll", "a.bin", "a.txt", "a.zip", "a.docx", "a.xlsx", "a.cab"] {
            if let Ok(out) = extract_text(&file, name) {
                if out.text.contains("CLASSIFIED PROGRAMME PLAN") { readable.push(name); }
            }
        }
        eprintln!("PE-headed zip polyglot is READABLE under names: {readable:?}");
        assert!(!readable.contains(&"a.exe") && !readable.contains(&"a.dll"),
            "executable names must stay unreadable: {readable:?}");
    }
    #[test]
    fn nested_archives_share_the_total_inflation_limit() {
        let body = b"This member contains readable text that must be classified within the total budget.";
        let inner = archive(&[("data.txt", body)]);
        let outer = archive(&[("one.zip", &inner), ("two.zip", &inner)]);
        let mut budget = Budget { remaining: ZIP_TOTAL_TEXT_CAP,
            inflated_remaining: inner.len() * 2 + body.len() + 10, complete: true };
        let text = extract_zip(&outer, 1, &mut budget).unwrap();
        assert_eq!(text, String::from_utf8_lossy(body));
        assert!(!budget.complete, "the second nested member was not inspected and cannot be clean");
    }
}
