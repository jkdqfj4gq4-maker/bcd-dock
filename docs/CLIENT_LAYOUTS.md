# Exact client adapters — ml1860

"Private" below means Valve's undocumented client interfaces. These are
compatibility adapters for genuine Valve libraries, not replacements for the
libraries or their authentication/DRM.
An unrecognized SHA-256 or mismatched method address fails closed. Interface
names and PE timestamps alone never authorize private calls.

The previously supported September build has SHA-256
`caba4826aa3501039d095aee1843a6bfb270fb43a3ab4455b2d6733223579fee`.
ml1860 also supports the owner's device's exact January build:
`71b391fe9f3e2006cbc81a5c75eef3eb4186012deabfdb2c8b7e8d4850ecf640`,
PE timestamp 1769726215. `MADEIRA_DOCK_CLIENT_202601=0` disables this adapter.
`[steam-host] ml1860 session-client-adapter=202601` identifies selection;
it is not authentication or entitlement evidence.

A third build is supported since 2026-11-21: Valve's client of 2026-11-13,
`669fa08e259277fbf5a1dfe15ce88afe734e89151194304b44d92f418dcc985b`, adapter
202611. Its section is at the end of this file. Four of its `IClientUser`
methods sit one slot later than in the two builds above, so those four slot
numbers are part of each layout (`slot_*` in `src/client_layout.h`).

## Provenance and independent inspection

Fetched from Valve on 2026-09-24 via HTTPS:
`https://client-update.akamai.steamstatic.com/steam_client_win32`.
The returned manifest reports version 1769731672 and names
`bins_win32.zip.23e34a6d4b10596a44561a5100dac5585d2517da`, downloaded
from the same host. Archive SHA-256 matches its manifest:
`8b712b2a3412a9066b7725f4e1c5cef9a7ca5b187b6585a5b92d25d09df0ba62`.
Its steamclient64.dll matches the device report byte fingerprint exactly.
Windows Authenticode verification reports Valid, signer Valve Corp.
Downloaded files and analysis output stay ignored in `.build/client-jan2026`.
No Valve DLLs or archives are included in the app/repository distribution.

RTTI gives offset-zero vtables CSteamClient at RVA 0x12ec718,
IClientUserMap at 0x12b8938, IClientAppManagerMap at 0x12c0278.
All 14 called private methods are pinned in `src/client_layout.c`. User and
manager method names were independently checked via their RIP-relative IPC
strings, including LogOn, SetLoginToken, BIsSubscribedApp, GetSubscribedApps,
LaunchApp and GetAppInstallDir. Slots are unchanged between these two builds.

Disassembly comparison of the called wrappers (through their first return)
retains identical argument registers/stack widths and return widths. Engine
user/manager wrappers have identical normalized instructions. Differences in
the others are equivalent signed-negative cleanup tests and reordered loads
before the same underlying call; manager IPC type constants vary by build.
Those constants are implemented by Valve's own matching library, not Dock.
GetAPICallResult still forwards the same buffer/size/callback/failure args.
This inspection is bounded ABI evidence, not full behavioral compatibility.
The launch callback remains strictly checked for ID 1270027, 524 bytes, the
requested GameID and success. Do not loosen it if a future device test fails.

Reproduce the independent RTTI/table checks with Python (no DLL execution):

```
python tools/check-client-layout.py PATH_TO_OFFICIAL_STEAMCLIENT64_DLL
```

Portable sanitizer tests reject unknown/partial/changed fingerprints and
mismatched method pointers. A native Windows probe using the isolated official
January DLL verified all session pointers, with login/launch disabled, and
exited 0. Disabling the January adapter reproduces rejection 30. This does not prove native-token authentication or iOS game launch.
The original supported September table is also checked for regression.

## Device result motivating the change

Log 60 / ml1850 got past the earlier native stale-image crash, loaded both
interfaces, then returned session-unsupported-client=1 / probe-result=30.
It never reached authentication. The apparent infinite wait was separately a
public runtime notification gap on normal Wine exit. ml1860 fixes the common
exit wrapper and exports a bounded whitelist of Dock report fields, including
this adapter revision and fingerprint, in the normal Madeira log.

## ml1990 — custom executable (CEG) preparation

Both pinned builds add one called method, independently identified in each:
IClientUserMap slot 71 wrapper, September RVA `0x84e8b0`, January RVA
`0x82a8c0`. Slot 70 is GetCustomBinariesState (`0x769b60` / `0x74cc60`;
not called). Each wrapper names "RequestCustomBinaries" through a
RIP-relative LEA and serializes IPC function ID `0x08711e2c` and fencepost
`0x08b15ab0`; `tools/check-client-layout.py` now verifies slot, RVA, name
and function ID. Slot 70's wrapper fails that name check (January negative control).

Wrapper ABI (both builds, identical instructions except call targets):
rcx this, edx u32 AppID, r8b bool, r9b bool, one stack argument serialized
as 8 bytes; it reads one response byte (must be 11) and a 4-byte result,
returning 55 (k_EResultRemoteCallFailed) on IPC failure. The server
dispatcher (`cmp eax,0x8711e2c`) calls the user object's slot 71 with the
same five values. That implementation (`0x9b0860` Jan / `0x9e0d40` Sep)
immediately writes `0` through the fifth value, so it is a `uint32 *`
(the older 32-bit reference lists it as bytes4), then returns: 2 unknown
or uninstalled app, 10 app busy (updating/running flags), 1 with no
CustomExecutable entries, 9 no install folder, else 1 and the count of
per-file jobs started or already in progress. OpenSteamworks reference
lists the older build as `RequestCustomBinaries(AppId_t, bool, bool, uint)`.

First bool: skip DRM-identifier extraction and force a refresh. With zero
identifiers the job reports success without downloading, so Dock passes
false. Second bool: job flag 0x10, which ends the job with Busy (10) after a
server Busy reply instead of Valve's own retry loop; Dock passes false and
bounds the total wait itself (5 minutes).

Completion: CDRM::OnDRMDownloadJobFinish posts callback **1020025**
(`0xf9079`), 8 bytes: int32 EResult, uint32 AppID, once per job (source file
clientjobrequestcustombinary.cpp; strings "OnDRMDownloadJobFinish: %u (%s)").
Each server reply also posts 1020024 (`0xf9078`), 12 bytes: EResult, AppID,
bool. Identical IDs/sizes in both builds. The launch-time runtime DRM path
posts 1020025 with the same layout (Timeout 16) after a 0x8000DEAD report.

LaunchApp does not itself request custom binaries: the only callers of the
per-file request (`0x4f2a50` Jan) are this IClientUser method and the running
game's legacy DRM IPC fix-up. Hence the explicit request before LaunchApp.
Extraction reads PE resources (STEAM_SPLIT_GUID/STEAM_GUIDD/STEAM_MINSTANCE)
in process. The file list comes from the app manifest's CheckGuid entries.
Delivery of 1020025 to a global-user pipe and server success remain unproven
at runtime: this is static evidence only.

## Offline logon (see OFFLINE.md)

Both builds pinned at the time (202601, 202609) add three called methods on
IClientUserMap, at the same slots in each (202611 has the last two at 215 and
216, see its section): 5 `GetLogonState` (September RVA `0x77e460`, January
`0x7612c0`, IPC function `0xb3679023`), 214 `CanLogonOffline` (`0x73cbb0` /
`0x720330`, `0xe391b9f0`) and 215 `LogOnOffline` (`0x8415d0` / `0x81dad0`,
`0x706f013f`). `tools/check-client-layout.py` verifies slot, RVA, the method
name each wrapper references through a RIP-relative LEA, and the function ID.

Wrapper ABI, identical in both builds apart from call targets and the known
signed-negative cleanup test: slots 5 and 214 take only `this` and read back a
4-byte result; slot 215 takes `this` and one byte (dl, serialized as 1 byte)
and reads back a 4-byte result. Neighbouring slots 216
`ValidateOfflineLogonTicket` and 217 `BGetOfflineLogonTicket` are not called:
Dock never handles the ticket itself.

## Friends research (January build)

Static inspection on 2026-10-29, on the January build only; `src/friends.c` now
calls the slots below. The CDN still serves manifest
version 1769731672 and the same `bins_win32` archive (SHA-256 matches the
manifest); its steamclient64.dll has the pinned January fingerprint, and
`tools/check-client-layout.py` passes on it. The September DLL is no longer
served, so **friends support is for the January adapter only**; on
September (or any other build) the friends feature reports unavailable and
the launch proceeds as before.

Accessor: CSteamClient slot **13** (`0x943510`). Its instructions are
identical to slot 8 (GetIClientUser, pinned) except the field it returns:
`ClientInterfaces_t+0x20` instead of `+0x18`. The constructor caller at
`0x9ed414` stores the object built at `0x728730`, which installs vtable
`IClientFriendsMap` (RVA `0x12bbed8`), into `+0x20`; the same caller stores
the IClientUserMap object into `+0x18` (`0x9ed5fc`), cross-checking slot 8.

IClientFriendsMap slots, each named by its wrapper's RIP-relative LEA:

| Slot | RVA | Method |
| ---: | --- | --- |
| 4 | 0x768a20 | GetPersonaState (IPC 0x534bc194) |
| 5 | 0x848460 | SetPersonaState (IPC 0xe333cf87); pinned, not called |
| 7 | 0x752d60 | GetFriendCount |
| 10 | 0x7526f0 | GetFriendByIndex |
| 12 | 0x754910 | GetFriendRelationship |
| 13 | 0x7542b0 | GetFriendPersonaState |
| 14 | 0x753c20 | GetFriendPersonaName |
| 23 | 0x753250 | GetFriendGamePlayed (IPC 0xe0ce182e) |
| 25 | 0x753580 | GetFriendGameServer |
| 32 | 0x82e020 | RequestUserInformation (IPC 0xbc9a7cbb); pinned, not called |
| 93 | 0x754aa0 | GetFriendRichPresence |
| 96 | 0x82b830 | RequestFriendRichPresence |
| 194 | 0x81f0a0 | NotifyLobbyJoinRequested (IPC 0x0e74cb2a) |
| 195 | 0x81f4f0 | NotifyRichPresenceJoinRequested |
| 215 | 0x812f10 | InviteUserToGame (IPC 0x481f046d) |

Not to be called: 188/190 ActivateGameOverlayInviteDialog* (overlay UI).

Full wrapper review (Phase 1; each serializes the pipe, the function ID, its
arguments, then a fencepost, and checks response byte 11):

| Slot | Arguments after `this` | Returns |
| ---: | --- | --- |
| 7 | int32 flags | int32 |
| 10 | hidden `uint64 *` result (rdx), int32 index, int32 flags | CSteamID through rdx |
| 13 | uint64 SteamID | int32 |
| 14 | uint64 SteamID | string (copied at once) |
| 23 | uint64 SteamID, `FriendGameInfo_t *` | bool, then 24 bytes into the pointer |
| 93 | uint32 AppID, uint64 SteamID, string key | string or NULL |
| 215 | uint32 AppID, uint64 SteamID, string connect | bool |
| 194 | uint32 AppID, uint64, uint64 | bool |
| 195 | uint32 AppID, uint64 SteamID, string connect | bool |

Slot 4 is not in that review: `src/friends.c` calls it with no arguments after
`this` and reads an int32.

Slot 194's two IDs are serialized and forwarded by the server dispatcher
(`0x798d29`) in the same order; Dock passes lobby then friend, following the
reference and `GameLobbyJoinRequested_t`. Joining a friend's lobby this way has
worked on a device (`docs/HANDOFF.md`).

Earlier entry-register notes (first instructions only): GetFriendGamePlayed takes rdx (8-byte SteamID) and r8 (out pointer);
InviteUserToGame takes edx (4 bytes), r8 and r9; NotifyLobbyJoinRequested
takes edx (4 bytes, AppID), r8 and r9 (lobby and friend SteamIDs). The wrapper
review above replaces these notes for the slots it lists, and
`tools/check-client-layout.py` checks the pinned slots, names and IPC IDs.

Consequences:
- Joining a running game: NotifyLobbyJoinRequested / NotifyRichPresenceJoin
  Requested are the client's own path for an accepted invite (they post the
  game's GameLobbyJoinRequested / GameRichPresenceJoinRequested), so no game
  restart is needed for games that listen to those callbacks.
- Joining at start: the host already passes MADEIRA_STEAM_HOST_ARGUMENTS to
  LaunchApp's pszUserArgs (bounded), so `+connect_lobby <id>` needs no new
  launch path. Untested live.
- Host lifetime: the launch loop polls callbacks every 50 ms until 3 s after
  the game exits, and the friends feed and commands run in that loop.

## Friends sign-in (January build, 2026-10-30)

| Where | RVA | What |
| --- | --- | --- |
| CSteamClient slot 69 | 0x9447d0 | GetIClientSharedConnection(user, pipe): same shape as slot 13, returns `ClientInterfaces_t+0x118`, where the bundle constructor (`0x9ed519`) stores the object built at `0x729cc0` (vtable IClientSharedConnectionMap) |
| IClientSharedConnectionMap 0 | 0x70a0b0 | AllocateSharedConnection() -> uint32 handle (IPC 0x309e429d) |
| IClientSharedConnectionMap 2 | 0x832cb0 | SendMessage(uint32 handle, const void *data, uint32 size) -> bool (IPC 0x8ad70af2) |

Other slots, not called: 1 ReleaseSharedConnection, 3
SendMessageAndAwaitResponse, 4 RegisterEMsgHandler, 5
RegisterServiceMethodHandler, 6 BPopReceivedMessage, 7 InitiateConnection.

A message is `uint32 EMsg | 0x80000000`, `uint32` header length, a
CMsgProtoBufHeader (empty, or `routing_appid` field 3), then the body; the
client fills SteamID and session as for the web UI. Field numbers come from
the Friends window's own message definitions: CMsgClientChangeStatus 1
persona_state, 5 persona_set_by_user, 7 need_persona_response, 8
is_client_idle; CMsgClientRequestFriendData 1 persona_state_requested, 2
friends (fixed64); CMsgClientMMSInviteToLobby 2 steam_id_lobby, 3
steam_id_user_invited (fixed64). Builders: `src/friends_format.c`, byte-checked
in `tests/test-friends_format.c`.

Why it is needed: `SetPersonaStateInternal` (`0x9e61d0`) returns early in
web-UI mode (`0x68f550` true) after posting `SetPersonaStateInternal_t`; the
status sender `0x590850` needs logon state 4 and drops an unchanged status
(`0x1d`). Logon setup (`0x9dab1d`) reads `PersonaStateDesired` and
`AutoSignIntoFriends`.

Service calls use EMsg 151 with header field 12 target_job_name; Dock sends
`Chat.RequestFriendPersonaStates#1` this way (no response is read).

## 202611: Valve's client of 2026-11-13

Added 2026-11-21 for games whose Steam library asks for interfaces the two
earlier builds do not have. Static inspection only, as for the builds above:
nothing of Valve's was loaded or run, and this section is **not** evidence
that sign-in, launch, custom executables, offline logon or friends work on
this build. No device or Windows run has been made with it.

### Provenance

Fetched from Valve on 2026-11-21 via HTTPS:
`https://client-update.akamai.steamstatic.com/steam_client_win64`. The
returned manifest reports version 1794536281 (2026-11-13 02:18 UTC) and names
two packages, downloaded from the same host. Size and SHA-256 of each match
the manifest:

| Package | Bytes | SHA-256 |
| --- | ---: | --- |
| `bins_win64.zip.119a215939f1426cff28bdf03a5c55fcd865720c` | 64658652 | `5c9337cc6712adc696db81d483cc63663559bcf8604539f6b745883f505526d6` |
| `steam_win64_steamrow.zip.42bca491d43dcfea62720044b1b8abdbb185b3fc` | 2696423 | `3f23dea515f9ef1470fd69283603f6852a823598de0b11f743f97592e27bf49f` |

`bins_win64` carries `steamclient64.dll` (26787480 bytes, SHA-256
`669fa08e259277fbf5a1dfe15ce88afe734e89151194304b44d92f418dcc985b`, PE
timestamp 1794535322) and the 32-bit `steamclient.dll` for 32-bit games
(`7388369f247540f125e4f766952e66afff4f292d9f3c501ff5cc9bd5ba7e590e`);
`steam_win64` carries `steam.exe` only, which Dock never starts. The
Authenticode SHA-256 digest computed from `steamclient64.dll`
(`1c9475b8bcef7476c0286f64f16ecdb132cc098e4ad1d14a29a413ff6d7e280a`) is the
digest in the file's embedded signature, whose certificates name Valve Corp.;
the signature itself was not verified cryptographically (no Windows at hand).
The January file gives the same result by the same method. The January DLL for
the comparison was fetched the same day from the win32 manifest (still version
1769731672, archive and DLL fingerprints as recorded above). Downloaded files
and analysis output were kept outside the repository; no Valve DLL or archive
is included in the app or the repository.

The September packages still answer on the same host by their file names (a
size-only request, 2026-11-21), but were not downloaded for this work: this
build was compared with January only.

### How the table was derived

`tools/compare-client-wrappers.py JANUARY_DLL NEW_DLL` (llvm-objdump, static)
finds every IPC method in the new build **by the name its wrapper carries**,
not by January's slot number, compares the wrapper with January's and prints
the table. `tools/check-client-layout.py NEW_DLL` (Python only) then checks
what `src/client_layout.c` pins; it passes on this build and on January.

RTTI gives offset-zero vtables CSteamClient at RVA 0x138f580 (83 methods;
January has 81: two were added at slots 80 and 81, after every slot Dock
calls), IClientUserMap at 0x1357d28 (260), IClientAppManagerMap at 0x135f708
(115: two were appended), IClientFriendsMap at 0x135b2f0 (246) and
IClientSharedConnectionMap at 0x1367f68 (8).

**Four IClientUser slots moved.** `OnSiteAssociationApproval` is new at slot
80, and January's last method (`SaveHardwareInformationToAccount`, 259) is
gone, so the table is as long as before and every method from 80 on is one
slot later. Dock calls four of them. In this build slot 181 is an 11-byte stub
and slot 214 is `BTextFilterIgnoresFriends`: January's numbers would call
other methods here, which is why the slots are data of the layout and why the
host matches slot and RVA together before every call.

| Field | Table | Slot | RVA | Method | IPC function |
| --- | --- | ---: | --- | --- | --- |
| engine_user | CSteamClient | 8 | 0x9aa4b0 | accessor, bundle field 0x18 | |
| engine_result | CSteamClient | 33 | 0x9a8060 | GetAPICallResult | |
| engine_manager | CSteamClient | 43 | 0x9a81f0 | accessor, bundle field 0x90 | |
| logon | IClientUserMap | 1 | 0x8772a0 | LogOn | 0x3e52b2f9 |
| logged_on | IClientUserMap | 4 | 0x75e0e0 | BLoggedOn | 0x65850106 |
| connected | IClientUserMap | 6 | 0x7513f0 | BConnected | 0x18cc59b3 |
| cached | IClientUserMap | 49 | 0x756c00 | BHasCachedCredentials | 0x5684f5d5 |
| select_account | IClientUserMap | 50 | 0x88fcf0 | SetAccountNameForCachedCredentialLogin | 0x90964b30 |
| token | IClientUserMap | 56 | 0x8a0450 | SetLoginToken | 0xb62221a4 |
| running | IClientUserMap | 67 | 0x75a320 | BIsGameRunning | 0x430d91a8 |
| subscribed | IClientUserMap | **182** | 0x75d640 | BIsSubscribedApp | 0x8d36eb50 |
| subscriptions | IClientUserMap | **183** | 0x7ba890 | GetSubscribedApps | 0x8532d0ee |
| launch | IClientAppManagerMap | 2 | 0x874f20 | LaunchApp | 0x0f248f7f |
| install_dir | IClientAppManagerMap | 5 | 0x780950 | GetAppInstallDir | 0x369a58d8 |
| ceg_request | IClientUserMap | 71 | 0x884890 | RequestCustomBinaries | 0x08711e2c |
| logon_state | IClientUserMap | 5 | 0x7a6490 | GetLogonState | 0xb3679023 |
| can_offline | IClientUserMap | **215** | 0x764ef0 | CanLogonOffline | 0xe391b9f3 |
| logon_offline | IClientUserMap | **216** | 0x877580 | LogOnOffline | 0x706f013e |
| engine_friends | CSteamClient | 13 | 0x9a8850 | accessor, bundle field 0x20 | |
| friend_count | IClientFriendsMap | 7 | 0x797b70 | GetFriendCount | 0x1e61eaea |
| friend_by_index | IClientFriendsMap | 10 | 0x7974e0 | GetFriendByIndex | 0x272df28d |
| friend_state | IClientFriendsMap | 13 | 0x7990d0 | GetFriendPersonaState | 0xbb9a6e98 |
| friend_name | IClientFriendsMap | 14 | 0x798a30 | GetFriendPersonaName | 0x3063e89a |
| friend_game | IClientFriendsMap | 23 | 0x798060 | GetFriendGamePlayed | 0xe0ce182e |
| friend_presence | IClientFriendsMap | 93 | 0x7998c0 | GetFriendRichPresence | 0xa4bf8b60 |
| friend_invite | IClientFriendsMap | 215 | 0x86c420 | InviteUserToGame | 0x481f046d |
| friend_join_lobby | IClientFriendsMap | 194 | 0x878b90 | NotifyLobbyJoinRequested | 0x0e74cb2a |
| friend_join_presence | IClientFriendsMap | 195 | 0x878ff0 | NotifyRichPresenceJoinRequested | 0x5fe1c8cf |
| persona_state | IClientFriendsMap | 4 | 0x7adc20 | GetPersonaState | 0x534bc194 |
| set_persona_state | IClientFriendsMap | 5 | 0x8a32a0 | SetPersonaState (pinned, not called) | 0xe333cf87 |
| request_user_info | IClientFriendsMap | 32 | 0x888020 | RequestUserInformation (pinned, not called) | 0xbc9a7cbb |
| engine_shared | CSteamClient | 69 | 0x9a9b50 | accessor, bundle field 0x118 | |
| shared_allocate | IClientSharedConnectionMap | 0 | 0x74e460 | AllocateSharedConnection | 0x309e42df |
| shared_send | IClientSharedConnectionMap | 2 | 0x88d020 | SendMessage | 0x8ad70ab0 |

**Names and IPC function IDs.** Each of the 29 IPC wrappers names its method
and its interface through RIP-relative LEAs and serializes the function ID in
the table, then the fencepost. Valve's own dispatcher compares each ID exactly
once (`cmp eax, id`), in a block that names the same method, checks the same
fencepost (`add eax, fencepost - id`) and calls the implementation (RTTI
classes CUser, CUserAppManager, CUserFriends, CClientSharedConnection)
through the **same slot number** as the wrapper's. So client side and server
side agree on every slot above, the four moved ones included (182, 183, 215,
216 on both sides).

Function IDs are the same as January's for the IClientUser methods Dock calls
below slot 80 and for all of IClientFriends. They differ in their low bits for
the four moved methods and for every method of IClientAppManager and
IClientSharedConnection, although those two tables did not move a slot Dock
calls. The fencepost shows the pattern: `fencepost - id` is 0x3F01 larger than
in January for each moved IClientUser method (CanLogonOffline here has the
value LogOnOffline has in January), 4 x 0x3F01 larger for all of
IClientAppManager's named methods and 66 x 0x3F01 larger for all eight of
IClientSharedConnection's, and unchanged for all of IClientFriends'. That is
what constants numbered by a method's place in Valve's interface descriptions
would give when declarations are added ahead of them; it is a reading of the
numbers, not something the DLL states. Both ends are Valve's own matching
code and Dock sends neither constant. `tools/check-client-layout.py` records
the IDs per build for that reason.

**Wrapper ABI against January.** 33 of the 34 called functions have identical
instructions once call targets, data addresses and jump targets are renamed by
order, apart from two things: the function ID and fencepost constants above,
and the signed-negative cleanup test already noted between January and
September (`cmp [m], 0; jl` in January, `mov r, [m]; shr r, 31; test; jne`
here; the same condition). Argument registers, serialized widths, the order of
writes, the response byte (11) and the reply reads are the same in all of
them: the argument tables of the Friends section above, the
RequestCustomBinaries and offline-logon notes, and LaunchApp's and
GetSubscribedApps's signatures hold unchanged. The 34th, GetAPICallResult
(CSteamClient slot 33), reorders loads before the same two calls
(`this->[+0x70](pipe)`, then that object's `[+0xc0]` with the same handle,
buffer, size, expected callback and failure pointer); `[+0xc0]` is
IClientUtilsMap slot 24, which names `GetAPICallResult` in both builds.

**Accessors.** CSteamClient slots 8, 43, 13 and 69 are instruction-identical
to January and return bundle fields 0x18, 0x90, 0x20 and 0x118. The bundle
constructor (`0xa52b50`) stores there the objects it builds with vtables
IClientUserMap (built at `0x76f810`, stored at `0xa52dc3`),
IClientAppManagerMap (`0x76cfc0`, `0xa52de0`), IClientFriendsMap (`0x76d740`,
`0xa52bdb`) and IClientSharedConnectionMap (`0x76ecd0`, `0xa52cd9`).

**Callbacks.** The launch result is posted as callback 1270027 with 0x20c =
524 bytes at both of its sites (`0x4eca9a`, `0xa83a24`): the GameID at 0, the
EAppError at +8, the detail text from +12, as before. The custom-executable
job result 1020025 is posted with 8 bytes (`0x53765e`, `0x537db0`: EResult,
AppID) and the server reply 1020024 with 12 (`0x57922d`). Same IDs, sizes and
field order as in January.

**Implementations (bounded).** RequestCustomBinaries (`0xa15c90`) is January's
`0x9b0860` instruction for instruction except member offsets: it writes 0
through the fifth value, then returns 2, 10, 1 or 9 on the same conditions.
LaunchApp still creates a `CAPIJobLaunchApp` from the same four values. The
other implementations differ by compiler and inlining choices; nothing was
found that changes what Dock passes or reads, with one exception.

**One behaviour change found: SendMessage.**
`CClientSharedConnection::SendMessage` (`0x595bd0`) now reads a state field of
the client's connection object first (`cmp dword ptr [rcx+0x130], 4`). When it
is not 4 and the message's EMsg is 151 (a service method call) or 5594, it
returns false without sending; in every other case it goes on as in January.
Dock's `Chat.RequestFriendPersonaStates#1` is an EMsg 151 message: on this
build it is refused until the client is fully logged on, and
`sh_friends_poll` already tries a failed sign-in again every 5 s, five times.
The status, friend-data and lobby-invite messages are not affected.

**Library surface.** The seven exports the host asks for are present (41
exports in both builds, the same names), as are `SteamClient021` and
`CLIENTENGINE_INTERFACE_VERSION005`. The one public call, slot 23 of the
SteamClient021 adapter (RTTI `CAdapterSteamClient021`), is instruction-identical
to January's: it forwards to the engine's slot 49 (`jmp [vtable+0x188]`),
BShutdownIfAllPipesClosed, which is the same function in both builds apart
from one thread-local offset and one added assertion call. The DLL imports the same libraries as
January plus `ntdll.dll` (`NtQueryInformationProcess`,
`RtlNtStatusToDosError`); `tier0_s64.dll` and `vstdlib_s64.dll` come with it
in `bins_win64`. Public interface names this build has and January lacks:
`SteamUtils011`, `SteamUser024`, `SteamInput007`,
`SteamNetworkingSockets013`, `SteamGameServer016`,
`SteamMatchMakingServers003`.

### What this does not establish

- Any runtime behaviour: sign-in with the native token, licence answers,
  LaunchApp and its callback, custom executables and Valve's 32-bit client
  service, offline logon, friends. All of it needs a device run.
- That the Friends reasoning of 2026-10-30 (the client leaving the Friends
  sign-in to the web UI) still holds here; only the methods Dock calls and the
  SendMessage change above were inspected.
- Anything about September beyond its unchanged table: its DLL was not at
  hand, so its Friends pins stay zero.

Reproduce (no DLL execution):

```
python tools/check-client-layout.py PATH_TO_NEW_STEAMCLIENT64_DLL
python tools/compare-client-wrappers.py PATH_TO_JANUARY_DLL PATH_TO_NEW_DLL
```
