CAPTURE NATIVE COMPONENTS (EXPERIMENTAL)

Microsoft Detours 4.0.1, MIT license, is vendored under vendor/detours.
Upstream source: https://github.com/microsoft/Detours/tree/v4.0.1/src
Downloaded official tag archive SHA256:
5AB84EB08FB9BEFEB16FFD04CA283731B1E0E1E53B1947CE7868D4B9654E43FC
License: vendor/detours/LICENSE.md
The upstream source files are unmodified. The upstream Makefile is retained
for provenance; our capture/build.cmd compiles the library directly and does
not use that Makefile or require an online package download.

Build from a Visual Studio / Windows SDK / WDK workstation:
  capture\build.cmd x64
  capture\build.cmd x86
  powershell -File capture\pin-payload.ps1
  cd ..
  cargo build --locked --release --bin dlp-agent

Sign production native files BEFORE pinning and building the Rust agent. Any
change to a native production binary requires new pins and a new Rust build.
The test DLL/export is a separate build and is never packaged or injected by
the agent. The production DLL has no test-policy export.

Test only the dedicated fixture processes:
  out\x64\capture-tests.exe out\x64\dlp-capture-test.dll
  out\x86\capture-tests.exe out\x86\dlp-capture-test.dll
  out\x64\capture-cached-wgc-tests.exe out\x64\dlp-capture-test.dll
  out\x64\capture-cached-wgc-tests.exe out\x64\dlp-capture-test.dll late-off
  out\x86\capture-cached-wgc-tests.exe out\x86\dlp-capture-test.dll
  out\x86\capture-cached-wgc-tests.exe out\x86\dlp-capture-test.dll late-off
Fixtures create a hidden synthetic window and graphics objects. They do not
save screenshots, start a desktop capture session, or inject other processes.
Run the test DLL in processes free of the production hook: a running endpoint
agent can inject the production DLL into an interactive test process, causing
two independent Detours installations and invalidating test isolation. The
cached-WGC fixtures also run in Session 0; the desktop/GDI fixture requires an
interactive desktop. A passing fixture does not replace real Snipping tests.

WGC discovery now handles factories/pools cached before injection by discovering
their shared method implementations using an empty free-threaded probe pool.
Discovery runs when GraphicsCapture.dll is present, including while policy is
Off, and never creates a capture session. Only the internal discovery thread
can create this probe while its session is restricted; application calls and
frame retrieval still enforce policy. Module polling and injection leave races.

Production layout beside dlp-agent.exe:
  capture\x64\dlp-capture.dll
  capture\x64\dlp-capture-inject.exe
  capture\x64\dlp-capture-host.exe
  capture\x86\dlp-capture.dll
  capture\x86\dlp-capture-inject.exe

Only LocalSystem can run the shared-policy publisher. The agent validates
five embedded hashes and holds read-only file sharing handles during runtime.
It requires an installation under Program Files. Injection verifies PID and
creation time, uses the target architecture, and does not bypass Windows
protected-process or signature policies. Load/initialization waits are bounded;
remote memory is intentionally retained when a still-running load times out.

Hooks remain resident until process exit. Existing threads are enlisted in
Detours transactions; concurrent thread creation and live application safety
remain validation gaps. Late DXGI loading is polled, which leaves a race.
See ../../CAPTURE_SIDE_IMPLEMENTATION.txt for policy, deployment, limitations,
and required VM acceptance tests. This is not universal screenshot protection.
