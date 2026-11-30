//! "Mark as sensitive" from Explorer's right-click menu.
//!
//! A person with policy-changing access types their console username and
//! password; the file is sent to the management server, which fingerprints and
//! stores it through the same pipeline as a console upload.
//!
//! Two processes, one local pipe:
//! * the **helper** (`dlp-agent mark-sensitive <file>`, user session) shows the
//!   Windows credential dialog and reads the file AS THE USER, so nobody can
//!   register a file they cannot read themselves. It never touches the
//!   enrollment identity and never uses the network.
//! * the **service** (LocalSystem) owns the mTLS identity and forwards the two
//!   requests: a login that returns a single-use ticket, then the upload.
//!
//! Wire format over the pipe (little-endian, every length bounded):
//!   1. helper -> service: `DMK1`, filename, username, password.
//!      service -> helper: status (ok = send the file now, else a message).
//!   2. helper -> service: u64 length, then the file bytes.
//!      service -> helper: final status + message.
//! The password is checked before any file byte moves, and is held in
//! zeroizing buffers; it is never logged or written to disk.

use anyhow::{ensure, Context, Result};
use std::io::{Read, Write};
use zeroize::Zeroizing;

#[cfg(windows)]
pub mod win;

pub const PIPE_NAME: &str = r"\\.\pipe\DLP_MarkSensitive_v1";
const MAGIC: &[u8; 4] = b"DMK1";
pub const MAX_FILE_BYTES: u64 = 100 * 1024 * 1024;
const MAX_NAME: usize = 255;
const MAX_USER: usize = 254;
const MAX_PASS: usize = 1024;
const MAX_MESSAGE: usize = 512;

/// A refusal whose text is safe to show the person at the keyboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(pub String);

/// What the service does with a request. The real implementation talks to the
/// management server; tests supply a fake.
pub trait Submit {
    /// Verifies the account and returns a single-use upload ticket.
    fn login(&self, username: &str, password: &str) -> Result<String, Refusal>;
    /// Uploads the file under the ticket; returns the message to show.
    fn upload(&self, ticket: &str, filename: &str, bytes: &[u8]) -> Result<String, Refusal>;
}

pub struct Login {
    pub filename: String,
    pub username: String,
    pub password: Zeroizing<String>,
}

/// A file name only: no path, no stream or drive syntax, no control characters.
pub fn valid_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name != "."
        && name != ".."
        && !name.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | ':' | '\0'))
}

fn write_field<W: Write>(w: &mut W, bytes: &[u8], max: usize) -> Result<()> {
    ensure!(bytes.len() <= max, "field too long");
    w.write_all(&(bytes.len() as u32).to_le_bytes())?;
    w.write_all(bytes)?;
    Ok(())
}

fn read_field<R: Read>(r: &mut R, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut n = [0u8; 4];
    r.read_exact(&mut n)?;
    let n = u32::from_le_bytes(n) as usize;
    ensure!(n <= max, "field too long");
    let mut v = Zeroizing::new(vec![0u8; n]);
    r.read_exact(&mut v)?;
    Ok(v)
}

fn text(bytes: Zeroizing<Vec<u8>>) -> Result<String> {
    String::from_utf8(bytes.to_vec()).context("field is not UTF-8")
}

pub fn write_login<W: Write>(w: &mut W, filename: &str, username: &str, password: &str) -> Result<()> {
    ensure!(valid_filename(filename), "invalid file name");
    ensure!(!username.is_empty() && !password.is_empty(), "username and password are required");
    w.write_all(MAGIC)?;
    write_field(w, filename.as_bytes(), MAX_NAME)?;
    write_field(w, username.as_bytes(), MAX_USER)?;
    write_field(w, password.as_bytes(), MAX_PASS)?;
    w.flush()?;
    Ok(())
}

pub fn read_login<R: Read>(r: &mut R) -> Result<Login> {
    let mut magic = [0u8; 4];
    r.read_exact(&mut magic)?;
    ensure!(&magic == MAGIC, "not a mark-sensitive request");
    let filename = text(read_field(r, MAX_NAME)?)?;
    let username = text(read_field(r, MAX_USER)?)?;
    let password = Zeroizing::new(text(read_field(r, MAX_PASS)?)?);
    ensure!(valid_filename(&filename), "invalid file name");
    ensure!(!username.is_empty() && !password.is_empty(), "username and password are required");
    Ok(Login { filename, username, password })
}

pub fn write_status<W: Write>(w: &mut W, ok: bool, message: &str) -> Result<()> {
    let mut end = message.len().min(MAX_MESSAGE);
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    let message = &message[..end];
    w.write_all(&[u8::from(ok)])?;
    write_field(w, message.as_bytes(), MAX_MESSAGE)?;
    w.flush()?;
    Ok(())
}

pub fn read_status<R: Read>(r: &mut R) -> Result<(bool, String)> {
    let mut ok = [0u8; 1];
    r.read_exact(&mut ok)?;
    ensure!(ok[0] <= 1, "bad status");
    Ok((ok[0] == 1, text(read_field(r, MAX_MESSAGE)?)?))
}

/// Sends `len` bytes from `file` after its length. Fails if the file is shorter
/// or longer than announced (it changed while being read).
pub fn write_file<W: Write, F: Read>(w: &mut W, file: &mut F, len: u64) -> Result<()> {
    ensure!(len > 0 && len <= MAX_FILE_BYTES, "file size is not allowed");
    w.write_all(&len.to_le_bytes())?;
    let copied = std::io::copy(&mut file.take(len), w)?;
    ensure!(copied == len, "the file changed while it was being read");
    let mut extra = [0u8; 1];
    ensure!(file.read(&mut extra)? == 0, "the file changed while it was being read");
    w.flush()?;
    Ok(())
}

pub fn read_file<R: Read>(r: &mut R) -> Result<Vec<u8>> {
    let mut n = [0u8; 8];
    r.read_exact(&mut n)?;
    let len = u64::from_le_bytes(n);
    ensure!(len > 0 && len <= MAX_FILE_BYTES, "file size is not allowed");
    let mut bytes = Vec::with_capacity(len.min(1 << 20) as usize);
    let got = r.take(len).read_to_end(&mut bytes)?;
    ensure!(got as u64 == len, "the file transfer was cut short");
    Ok(bytes)
}

/// Service side of one connection.
pub fn serve<S: Read + Write>(stream: &mut S, submit: &dyn Submit) -> Result<()> {
    let login = read_login(stream)?;
    let ticket = match submit.login(&login.username, &login.password) {
        Ok(ticket) => ticket,
        Err(Refusal(message)) => return write_status(stream, false, &message),
    };
    write_status(stream, true, "")?;
    let bytes = read_file(stream)?;
    match submit.upload(&ticket, &login.filename, &bytes) {
        Ok(message) => write_status(stream, true, &message),
        Err(Refusal(message)) => write_status(stream, false, &message),
    }
}

/// Helper side result.
#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Accepted(String),
    /// Refused before the file was sent (wrong account, not permitted, throttled).
    RefusedLogin(String),
    /// Refused after the file was sent.
    RefusedUpload(String),
}

/// Helper side of one connection. The file is opened only after the account is
/// accepted: `open` is called then, and is where a read error surfaces.
pub fn exchange<S: Read + Write, F: Read>(
    stream: &mut S,
    filename: &str,
    username: &str,
    password: &str,
    len: u64,
    open: impl FnOnce() -> Result<F>,
) -> Result<Reply> {
    write_login(stream, filename, username, password)?;
    let (ok, message) = read_status(stream)?;
    if !ok {
        return Ok(Reply::RefusedLogin(message));
    }
    let mut file = open()?;
    write_file(stream, &mut file, len)?;
    let (ok, message) = read_status(stream)?;
    Ok(if ok { Reply::Accepted(message) } else { Reply::RefusedUpload(message) })
}

/// Percent-encodes a file name for the `X-Filename` header (header values must
/// be plain ASCII); the server decodes it.
pub fn encode_header_value(name: &str) -> String {
    let mut out = String::new();
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The real [`Submit`]: forwards to the management server over mTLS.
pub struct HttpSubmit {
    pub client: reqwest::blocking::Client,
    pub base: String,
}

impl HttpSubmit {
    fn url(&self, tail: &str) -> String {
        format!("{}/agent/protect-submit/{}", self.base.trim_end_matches('/'), tail)
    }
}

fn unreachable_refusal() -> Refusal {
    Refusal("The DLP server could not be reached. Check the network and try again.".into())
}

impl Submit for HttpSubmit {
    fn login(&self, username: &str, password: &str) -> Result<String, Refusal> {
        let body = Zeroizing::new(
            serde_json::to_vec(&serde_json::json!({ "username": username, "password": password }))
                .map_err(|_| unreachable_refusal())?,
        );
        let resp = self
            .client
            .post(self.url("login"))
            .header("content-type", "application/json")
            .body(body.to_vec())
            .send()
            .map_err(|_| unreachable_refusal())?;
        match resp.status().as_u16() {
            200 => {
                let value: serde_json::Value = resp.json().map_err(|_| unreachable_refusal())?;
                value["ticket"].as_str().map(str::to_owned).ok_or_else(unreachable_refusal)
            }
            401 => Err(Refusal("The username or password is wrong.".into())),
            403 => Err(Refusal("This account is not allowed to mark files as sensitive.".into())),
            429 => Err(Refusal("Too many failed attempts from this PC. Try again in a few minutes.".into())),
            _ => Err(Refusal("The DLP server refused the request.".into())),
        }
    }

    fn upload(&self, ticket: &str, filename: &str, bytes: &[u8]) -> Result<String, Refusal> {
        ensure_ticket(ticket)?;
        let resp = self
            .client
            .post(self.url(ticket))
            .header("content-type", "application/octet-stream")
            .header("x-filename", encode_header_value(filename))
            .timeout(std::time::Duration::from_secs(180))
            .body(bytes.to_vec())
            .send()
            .map_err(|_| unreachable_refusal())?;
        match resp.status().as_u16() {
            202 => Ok("Marked as sensitive. Protection starts after the next policy sync (a few minutes).".into()),
            401 => Err(Refusal("The approval expired. Try again.".into())),
            403 => Err(Refusal("This account is not allowed to mark files as sensitive.".into())),
            413 => Err(Refusal("The file is too large.".into())),
            _ => Err(Refusal("The DLP server could not store the file.".into())),
        }
    }
}

/// The service's [`Submit`]: builds the mTLS client from the stored enrollment
/// identity on each request, so a re-enrolled PC needs no restart.
pub struct ServiceSubmit {
    pub server_url: String,
    pub storage: crate::storage::Storage,
}

impl ServiceSubmit {
    fn http(&self) -> Result<HttpSubmit, Refusal> {
        let (identity, ca) = self
            .storage
            .load_identity()
            .map_err(|_| Refusal("This PC is not enrolled with the DLP server.".into()))?;
        let client = crate::client::checkin_client(&ca, &identity).map_err(|_| unreachable_refusal())?;
        Ok(HttpSubmit { client, base: self.server_url.clone() })
    }
}

impl Submit for ServiceSubmit {
    fn login(&self, username: &str, password: &str) -> Result<String, Refusal> {
        self.http()?.login(username, password)
    }
    fn upload(&self, ticket: &str, filename: &str, bytes: &[u8]) -> Result<String, Refusal> {
        self.http()?.upload(ticket, filename, bytes)
    }
}

fn ensure_ticket(ticket: &str) -> Result<(), Refusal> {
    if !ticket.is_empty() && ticket.len() <= 128 && ticket.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        Ok(())
    } else {
        Err(Refusal("The DLP server sent an unexpected reply.".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::io::Cursor;

    /// An in-memory two-way stream: reads come from `input`, writes go to `output`.
    struct Duplex {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> { self.input.read(buf) }
    }
    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> { self.output.write(buf) }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }

    #[derive(Default)]
    struct Fake {
        accept: bool,
        seen: RefCell<Vec<String>>,
    }
    impl Submit for Fake {
        fn login(&self, u: &str, p: &str) -> Result<String, Refusal> {
            self.seen.borrow_mut().push(format!("login {u}/{p}"));
            if self.accept { Ok("T1".into()) } else { Err(Refusal("The username or password is wrong.".into())) }
        }
        fn upload(&self, t: &str, name: &str, bytes: &[u8]) -> Result<String, Refusal> {
            self.seen.borrow_mut().push(format!("upload {t} {name} {}", bytes.len()));
            Ok("done".into())
        }
    }

    fn request(name: &str, user: &str, pass: &str, file: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        write_login(&mut v, name, user, pass).unwrap();
        v.extend_from_slice(&(file.len() as u64).to_le_bytes());
        v.extend_from_slice(file);
        v
    }

    #[test]
    fn a_good_request_logs_in_then_uploads() {
        let mut d = Duplex { input: Cursor::new(request("plan.docx", "a@x", "pw", b"hello")), output: vec![] };
        let fake = Fake { accept: true, ..Default::default() };
        serve(&mut d, &fake).unwrap();
        assert_eq!(*fake.seen.borrow(), vec!["login a@x/pw", "upload T1 plan.docx 5"]);
        let mut out = Cursor::new(d.output);
        assert_eq!(read_status(&mut out).unwrap(), (true, String::new()));
        assert_eq!(read_status(&mut out).unwrap(), (true, "done".to_string()));
    }

    #[test]
    fn a_refused_login_stops_before_the_file_is_read() {
        let mut d = Duplex { input: Cursor::new(request("plan.docx", "a@x", "bad", b"hello")), output: vec![] };
        let fake = Fake::default();
        serve(&mut d, &fake).unwrap();
        assert_eq!(fake.seen.borrow().len(), 1, "no upload after a refused login");
        // The unread file bytes stay unread in the input.
        assert!(d.input.position() < d.input.get_ref().len() as u64);
        assert_eq!(read_status(&mut Cursor::new(d.output)).unwrap(), (false, "The username or password is wrong.".to_string()));
    }

    #[test]
    fn oversized_or_malformed_requests_are_rejected() {
        let mut bad = Vec::new();
        bad.extend_from_slice(b"XXXX");
        assert!(read_login(&mut Cursor::new(bad)).is_err(), "wrong magic");

        let mut long = Vec::new();
        long.extend_from_slice(MAGIC);
        long.extend_from_slice(&(MAX_NAME as u32 + 1).to_le_bytes());
        assert!(read_login(&mut Cursor::new(long)).is_err(), "field over its bound");

        let mut huge = (MAX_FILE_BYTES + 1).to_le_bytes().to_vec();
        huge.extend_from_slice(b"x");
        assert!(read_file(&mut Cursor::new(huge)).is_err(), "file over the cap");
        assert!(read_file(&mut Cursor::new(0u64.to_le_bytes().to_vec())).is_err(), "empty file");

        let mut short = 10u64.to_le_bytes().to_vec();
        short.extend_from_slice(b"abc");
        assert!(read_file(&mut Cursor::new(short)).is_err(), "cut short");
    }

    #[test]
    fn file_names_cannot_carry_paths_streams_or_control_characters() {
        assert!(valid_filename("report 2026.docx"));
        for bad in ["", ".", "..", "a/b", "a\\b", "C:\\a", "a.txt:stream", "a\nb", "a\0b"] {
            assert!(!valid_filename(bad), "{bad:?}");
        }
        assert!(!valid_filename(&"a".repeat(256)));
    }

    #[test]
    fn helper_opens_the_file_only_after_the_account_is_accepted() {
        // Service answers "refused": open must never run.
        let mut reply = Vec::new();
        write_status(&mut reply, false, "nope").unwrap();
        let mut d = Duplex { input: Cursor::new(reply), output: vec![] };
        let opened = RefCell::new(false);
        let r = exchange(&mut d, "a.txt", "u", "p", 3, || { *opened.borrow_mut() = true; Ok(Cursor::new(b"abc".to_vec())) }).unwrap();
        assert_eq!(r, Reply::RefusedLogin("nope".into()));
        assert!(!*opened.borrow());

        // Service accepts, then accepts the upload.
        let mut reply = Vec::new();
        write_status(&mut reply, true, "").unwrap();
        write_status(&mut reply, true, "stored").unwrap();
        let mut d = Duplex { input: Cursor::new(reply), output: vec![] };
        let r = exchange(&mut d, "a.txt", "u", "p", 3, || Ok(Cursor::new(b"abc".to_vec()))).unwrap();
        assert_eq!(r, Reply::Accepted("stored".into()));
    }

    #[test]
    fn a_file_that_changes_size_while_being_read_is_not_sent_as_complete() {
        let mut out = Vec::new();
        assert!(write_file(&mut out, &mut Cursor::new(b"abcdef".to_vec()), 3).is_err(), "grew");
        let mut out = Vec::new();
        assert!(write_file(&mut out, &mut Cursor::new(b"ab".to_vec()), 3).is_err(), "shrank");
    }

    #[test]
    fn header_values_are_percent_encoded_ascii() {
        assert_eq!(encode_header_value("a b.docx"), "a%20b.docx");
        assert_eq!(encode_header_value("r\u{e9}sum\u{e9}.pdf"), "r%C3%A9sum%C3%A9.pdf");
        assert!(encode_header_value("x\"y").is_ascii());
    }

    #[test]
    fn tickets_are_checked_before_they_reach_a_url() {
        assert!(ensure_ticket("abcDEF-_123").is_ok());
        assert!(ensure_ticket("").is_err());
        assert!(ensure_ticket("../etc").is_err());
        assert!(ensure_ticket("a?b").is_err());
    }
}
