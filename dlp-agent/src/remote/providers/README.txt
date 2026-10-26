Remote session providers: source and trust boundaries
===================================================

The TightVNC adapter issues bounded, read-only queries to its existing local
vendor named pipe. Unsupported providers, including RustDesk, do not open pipes.
The adapters do not run vendor programs, modify vendor settings, authenticate
a remote user, attach to the connection-manager event stream, or install hooks.
Each response is accepted only from the observed PID and process creation time.
A held process handle prevents a recycled PID from becoming the same identity.
The pipe client permits identification-only impersonation, not use of the DLP
service token by the server. Replies and memory use are explicitly bounded.

The single probe budget is 750 ms. PIPE_NOWAIT gives synchronous nonblocking
reads/writes on our dedicated worker: there are no outstanding asynchronous IO
buffers at timeout. The setting applies to our client handle, not the server's
handle or its other clients. Server stalls, absent endpoints, ownership mismatch,
unsupported versions, malformed replies and uncertain states return Unknown.

RustDesk
--------
Unsupported by the current agent's active-session integration. No RustDesk IPC
query is attempted. This is an agent capability result, not an assertion that
RustDesk is idle or connected, and not an inference from an executable version.

The previous adapter attempted ControlledSessionCount and VideoConnCount on
the main IPC endpoint. Source inspection and the VM's stock 1.4.9+67 rejection
show that RustDesk authorizes the peer executable before processing messages.
Even LocalSystem must pass the executable identity check; DLPAgent does not.
A pipe-close error alone cannot distinguish this rejection from a transient
failure. FileVersion alone likewise cannot identify behavior in custom builds.
The earlier framed-pipe fixtures validated our parser, not vendor compatibility.

Primary source for the installed release:
https://github.com/rustdesk/rustdesk/blob/1.4.9/src/ipc.rs#L483-L491
https://github.com/rustdesk/rustdesk/blob/1.4.9/src/ipc/auth.rs#L624-L654

A validated vendor-approved read-only interface or cooperative authenticated
session integration is required before connected-only RustDesk coverage can be
claimed. Do not disable vendor authorization, downgrade RustDesk, infer sessions
from process presence or substitute network connectivity for authentication.
Known-host recognition in running_host mode remains unchanged. Existing confirmed
restrictions are retained by the session ledger when an Unsupported result occurs.

TightVNC
--------
Official source archive inspected:
https://www.tightvnc.com/download/2.8.90/tightvnc-2.8.90-src-gpl.zip
Files: tvncontrol-app/{ControlProto.h,ControlPipeName.cpp,ControlProxy.cpp},
tvnserver-app/{ControlClient.cpp,RfbClientManager.cpp,NamingDefs.cpp},
io-lib/{DataInputStream.cpp,DataOutputStream.cpp}.

Endpoint: \\.\pipe\TightVNC_Service_Control for Session 0, or
\\.\pipe\TightVNC_Application_Control_On_Session_<id> for application mode.
GET_CLIENT_LIST is big-endian command 4 followed by a zero body length.
It is explicitly in the server's WITHOUT_AUTH list, even when a control password
is configured. The server reply is reply-code 0, client count, then each client's
u32 identifier and length-prefixed UTF-8 address (all lengths big-endian u32).
RfbClientManager only returns clients in IN_NORMAL_PHASE, after initialization
and authentication. Pending logins are not counted. This includes view-only
clients and sessions capable of file transfer. The full list must be received
and validated; duplicate IDs, truncated replies and excess lengths are Unknown.
No client addresses are logged or retained. Native-pipe fixture tests do not
establish live compatibility with an installed TightVNC version or a real remote
session; that acceptance testing remains required. This is independent wire-protocol
interoperability code; vendor source code is not copied or linked into the agent.

Unimplemented session providers
-------------------------------
RealVNC official documentation describes live authentication-success and
disconnect events in the Windows Application log:
https://help.realvnc.com/hc/en-us/articles/360016126211-Reviewing-logs-of-connections-to-RealVNC-Server
Reconstruction requires version-specific event fixtures, origin validation,
continuity/replay since server start, and gap/clear/rotation handling. The current
provider is explicitly Unsupported; process presence/TCP/log silence is not Idle.

UltraVNC's upstream vncServer::AuthClientCount is internal, used by its tray UI:
https://github.com/ultravnc/UltraVNC/blob/main/winvnc/winvnc/vncserver.cpp
https://github.com/ultravnc/UltraVNC/blob/main/winvnc/winvnc/vncmenu.cpp
No validated external authenticated-session query is implemented. Listening or
established TCP sockets include pre-authentication connections and are not proof.
Other families likewise remain Unsupported until a genuine adapter exists.

AnyDesk requires an appropriately licensed, authenticated REST integration with
fresh endpoint/session binding; this is not automatically present on endpoints.
TeamViewer has no validated current authorized-session integration here. Neither
completed-session reports nor transport callbacks are treated as authorization.

Windows transport references
----------------------------
https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-type-read-and-wait-modes
https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-setnamedpipehandlestate

Validation boundary
-------------------
Tests use isolated native Windows named pipes for exact ownership, PID creation,
framing, empty/positive snapshots, read-only request bytes, malformed/oversized/
truncated replies and nonresponding servers. They do not establish compatibility
with every vendor version or verify an actual vendor-to-viewer remote session.
