//! Manual isolated-VM canary. Never run on a host/production endpoint.
//! All payloads are a fixed public marker over loopback. Only the separately
//! copied canary-worker image may receive filters; no service is stopped.
#[cfg(not(windows))]
fn main() {
    eprintln!("Windows test VM required");
    std::process::exit(2);
}

#[cfg(windows)]
fn main() {
    if let Err(e) = probe::entry() {
        eprintln!("{e:#}");
        std::process::exit(1);
    }
}

#[cfg(windows)]
mod probe {
    use anyhow::{Context, Result};
    use dlp_agent::netfilter::rules::Cidr;
    use dlp_agent::netfilter::wfp::{
        self, RuleLifetime, RuleSession, WfpCondition, WfpLayer, DEFAULT_WEIGHT,
    };
    use serde_json::{json, Value};
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc::{self, Receiver};
    use std::time::{Duration, Instant};

    const MARKER: &[u8] = b"DLP_REMOTE_NETWORK_CANARY_v1";
    const WAIT: Duration = Duration::from_millis(1200);

    pub fn entry() -> Result<()> {
        let mut args = std::env::args().skip(1);
        let role = args
            .next()
            .context("controller|worker|cleanup is required")?;
        let mut options = BTreeMap::new();
        while let Some(key) = args.next() {
            options.insert(key, args.next().context("missing option value")?);
        }
        let required = options
            .get("--require-host")
            .context("explicit --require-host is required")?;
        anyhow::ensure!(
            required == "DESKTOP-1BT5V9D"
                && std::env::var("COMPUTERNAME")?.eq_ignore_ascii_case(required),
            "this canary is restricted to the authorized test VM"
        );
        match role.as_str() {
            "worker" => worker(&options),
            "controller" => controller(&options),
            "cleanup" => {
                let scope = scope(&options)?;
                cleanup(&scope)?;
                write_report(
                    &options,
                    &json!({"cleanupPassed":true,"scope":scope,
                    "remainingOwnedFilters":wfp::persistent_installed_count(&scope)?}),
                )
            }
            _ => anyhow::bail!("unknown canary role"),
        }
    }
    fn option<'a>(args: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
        args.get(key)
            .map(String::as_str)
            .with_context(|| format!("missing {key}"))
    }
    fn scope(args: &BTreeMap<String, String>) -> Result<String> {
        let scope = option(args, "--scope")?;
        anyhow::ensure!(
            scope.starts_with("remote-vm-canary-20261006-")
                && scope.len() < 100
                && scope
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-'),
            "invalid fixture scope"
        );
        Ok(scope.into())
    }
    fn write_report(args: &BTreeMap<String, String>, value: &Value) -> Result<()> {
        std::fs::write(option(args, "--report")?, serde_json::to_vec_pretty(value)?)?;
        Ok(())
    }
    fn address(v6: bool, port: u16) -> SocketAddr {
        SocketAddr::new(
            if v6 {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            } else {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            },
            port,
        )
    }
    fn ready(port: u16) -> Result<()> {
        println!("READY {port}");
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        anyhow::ensure!(
            line.trim() == "go",
            "controller did not authorize the probe"
        );
        Ok(())
    }
    fn read_marker(stream: &mut TcpStream) -> usize {
        let _ = stream.set_read_timeout(Some(WAIT));
        let mut bytes = [0u8; 128];
        stream
            .read(&mut bytes)
            .ok()
            .filter(|&n| &bytes[..n] == MARKER)
            .unwrap_or(0)
    }
    fn accept(listener: &TcpListener) -> Result<TcpStream> {
        listener.set_nonblocking(true)?;
        let deadline = Instant::now() + WAIT;
        loop {
            match listener.accept() {
                Ok((stream, _)) => return Ok(stream),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    fn worker(args: &BTreeMap<String, String>) -> Result<()> {
        let case = option(args, "--case")?;
        let v6 = option(args, "--family")? == "v6";
        let port: u16 = option(args, "--port")?.parse()?;
        let result = (|| -> Result<usize> {
            match case {
                "tcp-out" => {
                    ready(0)?;
                    let mut stream = TcpStream::connect_timeout(&address(v6, port), WAIT)?;
                    stream.set_write_timeout(Some(WAIT))?;
                    stream.write_all(MARKER)?;
                    Ok(read_marker(&mut stream))
                }
                "tcp-in" => {
                    let listener = TcpListener::bind(address(v6, 0))?;
                    ready(listener.local_addr()?.port())?;
                    let mut stream = accept(&listener)?;
                    let n = read_marker(&mut stream);
                    if n != 0 {
                        stream.set_write_timeout(Some(WAIT))?;
                        stream.write_all(MARKER)?;
                    }
                    Ok(n)
                }
                "udp-out" => {
                    let socket = UdpSocket::bind(address(v6, 0))?;
                    socket.set_read_timeout(Some(WAIT))?;
                    socket.set_write_timeout(Some(WAIT))?;
                    ready(0)?;
                    socket.send_to(MARKER, address(v6, port))?;
                    let mut bytes = [0u8; 128];
                    let (n, _) = socket.recv_from(&mut bytes)?;
                    Ok(if &bytes[..n] == MARKER { n } else { 0 })
                }
                "udp-in" => {
                    let socket = UdpSocket::bind(address(v6, 0))?;
                    socket.set_read_timeout(Some(WAIT))?;
                    socket.set_write_timeout(Some(WAIT))?;
                    ready(socket.local_addr()?.port())?;
                    let mut bytes = [0u8; 128];
                    let (n, peer) = socket.recv_from(&mut bytes)?;
                    if &bytes[..n] != MARKER {
                        return Ok(0);
                    }
                    socket.send_to(MARKER, peer)?;
                    Ok(n)
                }
                _ => anyhow::bail!("invalid worker case"),
            }
        })();
        let value = match result {
            Ok(n) => json!({"received":n,"error":null}),
            Err(e) => json!({"received":0,"error":format!("{e:#}")}),
        };
        println!("RESULT {value}");
        Ok(())
    }

    struct Worker {
        child: Child,
        lines: Receiver<String>,
    }
    impl Worker {
        fn start(path: &Path, case: &str, v6: bool, port: u16) -> Result<(Self, u16)> {
            let mut child = Command::new(path)
                .args([
                    "worker",
                    "--require-host",
                    "DESKTOP-1BT5V9D",
                    "--case",
                    case,
                    "--family",
                    if v6 { "v6" } else { "v4" },
                    "--port",
                    &port.to_string(),
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()?;
            let output = child.stdout.take().context("missing worker stdout")?;
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                for line in BufReader::new(output)
                    .lines()
                    .map_while(std::result::Result::ok)
                {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            });
            let mut worker = Self { child, lines: rx };
            let line = worker
                .lines
                .recv_timeout(Duration::from_secs(8))
                .context("worker failed to report readiness")?;
            let port = line
                .strip_prefix("READY ")
                .context("worker did not reach socket probe")?
                .parse()?;
            worker
                .child
                .stdin
                .as_mut()
                .context("missing worker stdin")?
                .write_all(b"go\n")?;
            Ok((worker, port))
        }
        fn finish(&mut self) -> Result<Value> {
            let line = self
                .lines
                .recv_timeout(Duration::from_secs(4))
                .context("worker result timed out")?;
            let value = serde_json::from_str(
                line.strip_prefix("RESULT ")
                    .context("invalid worker result")?,
            )?;
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if let Some(status) = self.child.try_wait()? {
                    anyhow::ensure!(status.success(), "worker exited abnormally");
                    break;
                }
                anyhow::ensure!(Instant::now() < deadline, "worker did not exit");
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(value)
        }
    }
    impl Drop for Worker {
        fn drop(&mut self) {
            if self.child.try_wait().ok().flatten().is_none() {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }
    fn exercise(path: &Path, case: &str, v6: bool, blocked: bool) -> Result<Value> {
        let start = Instant::now();
        let (received, output, network_error) = match case {
            "tcp-out" => {
                let listener = TcpListener::bind(address(v6, 0))?;
                let (mut worker, _) = Worker::start(path, case, v6, listener.local_addr()?.port())?;
                let (n, error) = match accept(&listener) {
                    Ok(mut stream) => {
                        let n = read_marker(&mut stream);
                        if n > 0 {
                            let _ = stream.write_all(MARKER);
                        }
                        (n, None)
                    }
                    Err(e) => (0, Some(format!("{e:#}"))),
                };
                (n, worker.finish()?, error)
            }
            "tcp-in" => {
                let (mut worker, port) = Worker::start(path, case, v6, 0)?;
                let (n, error) = match TcpStream::connect_timeout(&address(v6, port), WAIT) {
                    Ok(mut stream) => {
                        let _ = stream.set_write_timeout(Some(WAIT));
                        let _ = stream.write_all(MARKER);
                        (read_marker(&mut stream), None)
                    }
                    Err(e) => (0, Some(format!("{e:#}"))),
                };
                (n, worker.finish()?, error)
            }
            "udp-out" => {
                let socket = UdpSocket::bind(address(v6, 0))?;
                socket.set_read_timeout(Some(WAIT))?;
                let (mut worker, _) = Worker::start(path, case, v6, socket.local_addr()?.port())?;
                let mut bytes = [0u8; 128];
                let (n, error) = match socket.recv_from(&mut bytes) {
                    Ok((n, peer)) => {
                        if &bytes[..n] == MARKER {
                            let _ = socket.send_to(MARKER, peer);
                            (n, None)
                        } else {
                            (0, Some("unexpected payload".into()))
                        }
                    }
                    Err(e) => (0, Some(e.to_string())),
                };
                (n, worker.finish()?, error)
            }
            "udp-in" => {
                let (mut worker, port) = Worker::start(path, case, v6, 0)?;
                let socket = UdpSocket::bind(address(v6, 0))?;
                socket.set_read_timeout(Some(WAIT))?;
                let sent = socket.send_to(MARKER, address(v6, port));
                let mut bytes = [0u8; 128];
                let (n, error) = match sent.and_then(|_| socket.recv_from(&mut bytes)) {
                    Ok((n, _)) => (if &bytes[..n] == MARKER { n } else { 0 }, None),
                    Err(e) => (0, Some(e.to_string())),
                };
                (n, worker.finish()?, error)
            }
            _ => anyhow::bail!("invalid case"),
        };
        let worker_received = output["received"]
            .as_u64()
            .context("worker count missing")?;
        let passed = if blocked {
            received == 0 && worker_received == 0
        } else {
            received == MARKER.len() && worker_received == MARKER.len() as u64
        };
        Ok(
            json!({"case":case,"family":if v6 {"ipv6"} else {"ipv4"},"expected":if blocked {"blocked"} else {"allowed"},
            "passed":passed,"controllerReceived":received,"worker":output,"networkError":network_error,"elapsedMs":start.elapsed().as_millis()}),
        )
    }
    fn matrix(path: &Path, phase: &str, blocked: bool, tests: &mut Vec<Value>) -> Result<()> {
        for v6 in [false, true] {
            for case in ["tcp-out", "tcp-in", "udp-out", "udp-in"] {
                let mut result = exercise(path, case, v6, blocked)?;
                result["phase"] = phase.into();
                tests.push(result);
            }
        }
        Ok(())
    }
    fn cleanup(scope: &str) -> Result<()> {
        if wfp::persistent_installed_count(scope)? != 0 {
            let mut session = RuleSession::open(scope, RuleLifetime::Persistent)?;
            session.clear()?;
            anyhow::ensure!(session.verify(&[])?, "owned filters remained after cleanup");
        }
        anyhow::ensure!(
            wfp::persistent_installed_count(scope)? == 0,
            "persistent cleanup failed"
        );
        Ok(())
    }
    struct Cleanup(String);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Err(e) = cleanup(&self.0) {
                eprintln!("cleanup required: {e:#}");
            }
        }
    }

    fn controller(args: &BTreeMap<String, String>) -> Result<()> {
        let scope = scope(args)?;
        let helper = PathBuf::from(option(args, "--helper")?);
        let canonical = std::fs::canonicalize(&helper)?;
        let image = canonical
            .to_string_lossy()
            .strip_prefix(r"\\?\")
            .context("helper must be a local Windows path")?
            .to_string();
        let lower = image.to_lowercase();
        anyhow::ensure!(
            lower.starts_with(r"c:\users\public\dlp_remote_net_canary_")
                && lower.ends_with(r"\dlp-net-canary-worker.exe"),
            "refusing to target a non-canary executable"
        );
        anyhow::ensure!(
            canonical != std::fs::canonicalize(std::env::current_exe()?)?,
            "controller and worker paths must differ"
        );
        anyhow::ensure!(
            wfp::persistent_installed_count(&scope)? == 0,
            "scope is already in use"
        );
        let _cleanup = Cleanup(scope.clone());
        let mut tests = Vec::new();
        let run = (|| -> Result<()> {
            matrix(&helper, "baseline", false, &mut tests)?;
            anyhow::ensure!(
                tests.iter().all(|v| v["passed"] == true),
                "baseline failed; no deny filters installed"
            );
            let specs = wfp::plan_tool_block(&image, DEFAULT_WEIGHT);
            let mut session = RuleSession::open(&scope, RuleLifetime::Persistent)?;
            session.replace(&specs)?;
            anyhow::ensure!(session.verify(&specs)?, "installed policy not verified");
            drop(session);
            tests.push(json!({"case":"persistent-owner-drop","passed":wfp::persistent_installed_count(&scope)?==4}));
            let mut session = RuleSession::open(&scope, RuleLifetime::Persistent)?;
            tests.push(json!({"case":"persistent-reopen-verify","passed":session.verify(&specs)?}));

            // Exercise rollback after native FilterAdd rejection. The invalid
            // condition is still scoped to the canary app and cannot match any
            // other process. No global/catch-all filter is ever constructed.
            let mut transaction =
                RuleSession::open(&format!("{scope}-transaction"), RuleLifetime::Dynamic)?;
            transaction.replace(&specs)?;
            let mut invalid = specs[0].clone();
            invalid.layer = WfpLayer::AleAuthConnectV4;
            invalid
                .conditions
                .push(WfpCondition::RemoteAddress(Cidr::parse("::1/128").unwrap()));
            let failure = transaction
                .replace(&[invalid])
                .err()
                .map(|e| format!("{e:#}"));
            let retained = transaction.verify(&specs)?;
            tests.push(json!({"case":"native-transaction-rejection-retains-prior","passed":failure.as_ref().is_some_and(|e|e.contains("FwpmFilterAdd0"))&&retained,"error":failure,"priorVerified":retained}));
            transaction.clear()?;
            anyhow::ensure!(transaction.verify(&[])?, "dynamic fixture cleanup failed");
            drop(transaction);
            matrix(&helper, "persistent-block", true, &mut tests)?;
            session.clear()?;
            anyhow::ensure!(session.verify(&[])?, "persistent fixture cleanup failed");
            drop(session);
            tests.push(json!({"case":"explicit-cleanup-verified","passed":wfp::persistent_installed_count(&scope)?==0}));
            matrix(&helper, "after-cleanup", false, &mut tests)?;
            Ok(())
        })();
        let cleanup_result = cleanup(&scope);
        let passed =
            run.is_ok() && cleanup_result.is_ok() && tests.iter().all(|v| v["passed"] == true);
        let result = json!({"passed":passed,"scope":scope,"helper":image,"loopbackOnly":true,"payloadBytes":MARKER.len(),
            "tests":tests,"runError":run.err().map(|e|format!("{e:#}")),"cleanupError":cleanup_result.err().map(|e|format!("{e:#}")),
            "remainingOwnedFilters":wfp::persistent_installed_count(&scope).ok()});
        write_report(args, &result)?;
        anyhow::ensure!(passed, "one or more canary checks failed; see report");
        Ok(())
    }
}
