#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright 2026 125hz
# Madeira Converter Exception: see LICENSE-EXCEPTION.md
"""Read-only check of pinned RVAs against an independently obtained Valve DLL.

No Valve binaries are distributed with Dock. This check uses PE/RTTI metadata
and byte patterns, not execution, and needs only Python's standard library. It
does not establish call signatures; retain the disassembly review in
docs/CLIENT_LAYOUTS.md (tools/compare-client-wrappers.py reproduces it).

For the build whose SHA-256 the DLL has, it checks:
  - every pinned method sits at its slot of the RTTI-located vtable (the slots
    that differ between builds come from src/client_layout.c too);
  - every IPC wrapper names its own method through a RIP-relative LEA and
    serializes that method's IPC function ID (where the ID was recorded for the
    build), and Valve's own dispatcher handles that ID in a block that names
    the same method and checks the wrapper's fencepost;
  - each interface accessor of the engine returns the per-user field in which
    the bundle constructor stores the interface map Dock expects, and
    GetAPICallResult forwards to IClientUtils::GetAPICallResult;
  - the callbacks Dock decodes are posted with the sizes it requires;
  - the public shutdown call reaches the engine's BShutdownIfAllPipesClosed;
  - the exports and interface names the host asks for are there.
"""
from pathlib import Path
import bisect, hashlib, re, struct, sys

raw = Path(sys.argv[1]).read_bytes()
fingerprint = hashlib.sha256(raw).hexdigest()
source = (Path(__file__).resolve().parents[1] / 'src/client_layout.c').read_text()
block = re.search(r'"' + fingerprint + r'",\s*(\d+),([^}]+)', source)
assert block, 'Unknown SHA-256; never infer a layout from similar metadata'
revision = int(block[1])
numbers = [int(x, 0) for x in re.findall(r'\b(?:0x[0-9a-f]+|\d+)\b', block[2])]
assert len(numbers) == 38, 'a layout is 34 method RVAs and 4 slots'
rvas, moved = numbers[:34], numbers[34:]
slot_subscribed, slot_subscriptions, slot_can_offline, slot_logon_offline = moved
pe = struct.unpack_from('<I', raw, 0x3c)[0]
assert raw[pe:pe+4] == b'PE\0\0' and struct.unpack_from('<H', raw, pe+4)[0] == 0x8664
sections = struct.unpack_from('<H', raw, pe+6)[0]
optional_size = struct.unpack_from('<H', raw, pe+20)[0]
opt = pe+24
assert struct.unpack_from('<H', raw, opt)[0] == 0x20b
base = struct.unpack_from('<Q', raw, opt+24)[0]
image_size, headers = struct.unpack_from('<II', raw, opt+56)
assert image_size < 128*1024*1024
image = bytearray(image_size); image[:headers] = raw[:headers]
text = None
for i in range(sections):
    h = opt+optional_size+i*40
    va, size, offset = struct.unpack_from('<III', raw, h+12)
    assert va+size <= image_size and offset+size <= len(raw)
    image[va:va+size] = raw[offset:offset+size]
    if raw[h:h+8].rstrip(b'\0') == b'.text': text = (va, va+size)
assert text
code = bytes(image[text[0]:text[1]])
export_dir, _ = struct.unpack_from('<II', raw, opt+112)
pdata, pdata_size = struct.unpack_from('<II', raw, opt+112+8*3)
functions = sorted(struct.unpack_from('<II', image, o) for o in range(pdata, pdata+pdata_size, 12))
starts = [f[0] for f in functions]

def function(rva):
    """The (begin, end) of the .pdata entry that holds rva."""
    i = bisect.bisect_right(starts, rva)-1
    assert i >= 0 and functions[i][0] <= rva < functions[i][1], hex(rva)
    return functions[i]

def vtable(name):
    pattern = b'.?AV'+name.encode()+b'@@\0'
    td = image.index(pattern)-16
    candidates=[]
    for ref in re.finditer(re.escape(struct.pack('<I', td)), image):
        col=ref.start()-12
        if col < 0: continue
        signature, offset, _, _, _, self_rva = struct.unpack_from('<6I', image, col)
        if signature != 1 or offset != 0 or self_rva != col: continue
        for v in re.finditer(re.escape(struct.pack('<Q', base+col)), image):
            candidates.append(v.start()+8)
    assert len(candidates) == 1, (name, candidates)
    return candidates[0]

def slot_rva(table, slot):
    return struct.unpack_from('<Q', image, table+8*slot)[0]-base

def string_at(rva):
    end = image.find(b'\0', rva, rva+128)
    return bytes(image[rva:end]) if end > rva else b''

def lea_strings(begin, end):
    """The strings [begin, end) names through a RIP-relative LEA."""
    found = set()
    for i in range(begin, end-7):
        if image[i] in (0x48, 0x4c) and image[i+1] == 0x8d and image[i+2] & 0xc7 == 0x05:
            target = i+7+struct.unpack_from('<i', image, i+3)[0]
            if 0 < target < image_size and not text[0] <= target < text[1]: found.add(string_at(target))
    return found

def stored_constants(begin, end):
    """The 32-bit constants a wrapper stores into its frame, in order: the IPC function ID first, the fencepost second."""
    out, i = [], begin
    while i < end-7:
        if image[i] == 0xc7:
            modrm = image[i+1]
            if modrm == 0x45: out.append(struct.unpack_from('<I', image, i+3)[0]); i += 7; continue
            if modrm == 0x44 and image[i+2] == 0x24: out.append(struct.unpack_from('<I', image, i+4)[0]); i += 8; continue
            if modrm == 0x85: out.append(struct.unpack_from('<I', image, i+6)[0]); i += 10; continue
            if modrm == 0x84 and image[i+2] == 0x24: out.append(struct.unpack_from('<I', image, i+7)[0]); i += 11; continue
        i += 1
    return out

groups = [('CSteamClient',[8,33,43],rvas[:3]),
          ('IClientUserMap',[1,4,6,49,50,56,67,slot_subscribed,slot_subscriptions],rvas[3:12]),
          ('IClientAppManagerMap',[2,5],rvas[12:14]),
          ('IClientUserMap',[71],rvas[14:15]),
          ('IClientUserMap',[5,slot_can_offline,slot_logon_offline],rvas[15:18]),
          ('CSteamClient',[13],rvas[18:19]),
          ('IClientFriendsMap',[7,10,13,14,23,93,215,194,195,4,5,32],rvas[19:31]),
          ('CSteamClient',[69],rvas[31:32]),
          ('IClientSharedConnectionMap',[0,2],rvas[32:34])]
for name,slots,expected in groups:
    if not any(expected):
        print(f'SKIP: {name} {slots} not pinned for this build (feature unavailable)')
        continue
    table = vtable(name)
    for slot,rva in zip(slots,expected):
        actual=slot_rva(table, slot)
        assert actual==rva,(name,slot,hex(actual),hex(rva))
    print(f'PASS: {name}, {len(slots)} pinned methods at slots {slots}')
print('PASS:',fingerprint,'adapter',revision)

# Every called IPC wrapper must name its own method through a RIP-relative LEA
# and serialize the method's IPC function ID. This binds the pinned slot to the
# method, not merely to a table position. Function IDs are not the same in
# every build (202611 has its own for the four methods that moved and for all
# of IClientAppManager and IClientSharedConnection; docs/CLIENT_LAYOUTS.md), so
# each is recorded for the builds it was read from. A build without a recorded
# ID for a method gets the name and dispatcher checks alone.
SAME = (202601, 202609, 202611)
def ids(value, *builds, **other):
    known = {b: value for b in builds}
    known.update({int(k[1:]): v for k, v in other.items()})
    return known
METHODS = [  # interface, index into rvas, method, IPC function IDs
    ('IClientUser', 3, 'LogOn', ids(0x3e52b2f9, 202601, 202611)),
    ('IClientUser', 4, 'BLoggedOn', ids(0x65850106, 202601, 202611)),
    ('IClientUser', 5, 'BConnected', ids(0x18cc59b3, 202601, 202611)),
    ('IClientUser', 6, 'BHasCachedCredentials', ids(0x5684f5d5, 202601, 202611)),
    ('IClientUser', 7, 'SetAccountNameForCachedCredentialLogin', ids(0x90964b30, 202601, 202611)),
    ('IClientUser', 8, 'SetLoginToken', ids(0xb62221a4, 202601, 202611)),
    ('IClientUser', 9, 'BIsGameRunning', ids(0x430d91a8, 202601, 202611)),
    ('IClientUser', 10, 'BIsSubscribedApp', ids(0x8d36eb51, 202601, b202611=0x8d36eb50)),
    ('IClientUser', 11, 'GetSubscribedApps', ids(0x8532d0e9, 202601, b202611=0x8532d0ee)),
    ('IClientAppManager', 12, 'LaunchApp', ids(0x0f248f7b, 202601, b202611=0x0f248f7f)),
    ('IClientAppManager', 13, 'GetAppInstallDir', ids(0x369a58dc, 202601, b202611=0x369a58d8)),
    ('IClientUser', 14, 'RequestCustomBinaries', ids(0x08711e2c, *SAME)),
    ('IClientUser', 15, 'GetLogonState', ids(0xb3679023, *SAME)),
    ('IClientUser', 16, 'CanLogonOffline', ids(0xe391b9f0, 202601, 202609, b202611=0xe391b9f3)),
    ('IClientUser', 17, 'LogOnOffline', ids(0x706f013f, 202601, 202609, b202611=0x706f013e)),
    ('IClientFriends', 19, 'GetFriendCount', ids(0x1e61eaea, 202601, 202611)),
    ('IClientFriends', 20, 'GetFriendByIndex', ids(0x272df28d, 202601, 202611)),
    ('IClientFriends', 21, 'GetFriendPersonaState', ids(0xbb9a6e98, 202601, 202611)),
    ('IClientFriends', 22, 'GetFriendPersonaName', ids(0x3063e89a, 202601, 202611)),
    ('IClientFriends', 23, 'GetFriendGamePlayed', ids(0xe0ce182e, 202601, 202611)),
    ('IClientFriends', 24, 'GetFriendRichPresence', ids(0xa4bf8b60, 202601, 202611)),
    ('IClientFriends', 25, 'InviteUserToGame', ids(0x481f046d, 202601, 202611)),
    ('IClientFriends', 26, 'NotifyLobbyJoinRequested', ids(0x0e74cb2a, 202601, 202611)),
    ('IClientFriends', 27, 'NotifyRichPresenceJoinRequested', ids(0x5fe1c8cf, 202601, 202611)),
    ('IClientFriends', 28, 'GetPersonaState', ids(0x534bc194, 202601, 202611)),
    ('IClientFriends', 29, 'SetPersonaState', ids(0xe333cf87, 202601, 202611)),
    ('IClientFriends', 30, 'RequestUserInformation', ids(0xbc9a7cbb, 202601, 202611)),
    ('IClientSharedConnection', 32, 'AllocateSharedConnection', ids(0x309e429d, 202601, b202611=0x309e42df)),
    ('IClientSharedConnection', 33, 'SendMessage', ids(0x8ad70af2, 202601, b202611=0x8ad70ab0)),
]

def dispatched(wrapper, function_id, fencepost, name):
    """Valve's own dispatcher compares the received function ID (cmp eax, imm32) once, jumps to a block that names the
    same method, and that block checks the fencepost the wrapper sent (add eax, fencepost - ID)."""
    sites = [text[0]+m.start() for m in re.finditer(re.escape(b'\x3d'+struct.pack('<I', function_id)), code)]
    sites = [s for s in sites if not wrapper[0] <= s < wrapper[1]]
    if len(sites) != 1: return False
    at = sites[0]+5
    for _ in range(2):   # a node of the dispatcher's search tree: ja/jb/jae/jbe before the je
        if image[at] == 0x0f and image[at+1] in (0x82, 0x83, 0x86, 0x87): at += 6
        elif image[at] in (0x72, 0x73, 0x76, 0x77): at += 2
    if image[at] == 0x0f and image[at+1] == 0x84: handler = at+6+struct.unpack_from('<i', image, at+2)[0]
    elif image[at] == 0x74: handler = at+2+struct.unpack_from('<b', image, at+1)[0]
    elif image[at] == 0x0f and image[at+1] == 0x85: handler = at+6
    elif image[at] == 0x75: handler = at+2
    else: return False
    if not text[0] <= handler < text[1]: return False
    window = (handler, min(handler+0x700, text[1]))
    check = b'\x05'+struct.pack('<I', (fencepost-function_id) & 0xffffffff)
    return name.encode() in lea_strings(*window) and check in image[window[0]:window[1]]

checked = recorded = 0
for interface, index, name, known in METHODS:
    rva = rvas[index]
    if not rva: continue
    wrapper = function(rva)
    assert wrapper[0] == rva, f'{name}: {hex(rva)} is not the start of a function'
    names = lea_strings(*wrapper)
    assert name.encode() in names and interface.encode() in names, f'{hex(rva)} is not {interface}::{name}'
    constants = stored_constants(*wrapper)
    assert len(constants) >= 2, f'{name}: no IPC function ID and fencepost'
    function_id, fencepost = constants[0], constants[1]
    if revision in known:
        assert function_id == known[revision], f'{name}: IPC function {hex(function_id)}, recorded {hex(known[revision])}'
        recorded += 1
    else:
        print(f'NOTE: {interface}::{name} serializes IPC function {hex(function_id)} (no ID recorded for {revision})')
    assert dispatched(wrapper, function_id, fencepost, name), f'{name}: the dispatcher does not handle {hex(function_id)} as {name}'
    checked += 1
print(f'PASS: {checked} IPC wrappers name their methods and are dispatched under the same names; {recorded} IPC function IDs as recorded')

# The engine's interface accessors (CSteamClient slots 8, 43, 13, 69) look the
# user up and return one field of its interface bundle. The bundle constructor
# must store the interface map Dock expects in exactly that field.
def stored_field(map_name):
    """The bundle field the constructor stores a new `map_name` object in: [rbx+N] right after the call that builds it."""
    table = vtable(map_name)
    builders = set()
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', code):
        at = text[0]+m.start()
        if at+7+struct.unpack_from('<i', image, at+3)[0] == table: builders.add(function(at)[0])
    assert len(builders) == 1, (map_name, builders)
    builder = builders.pop()
    fields = set()
    for m in re.finditer(b'\xe8', code):
        at = text[0]+m.start()
        if at+5+struct.unpack_from('<i', image, at+1)[0] != builder: continue
        after = bytes(image[at+5:at+5+24])
        short, long = after.find(b'\x48\x89\x43'), after.find(b'\x48\x89\x83')   # mov [rbx+d8], rax / mov [rbx+d32], rax
        if short >= 0 and (long < 0 or short < long): fields.add(after[short+3])
        elif long >= 0: fields.add(struct.unpack_from('<I', after, long+3)[0])
    assert len(fields) == 1, (map_name, fields)
    return fields.pop()

def returns_field(rva, field):
    body = bytes(image[rva:function(rva)[1]])
    load = b'\x48\x8b\x43'+bytes([field]) if field < 0x80 else b'\x48\x8b\x83'+struct.pack('<I', field)   # mov rax, [rbx+field]
    return load in body

for index, slot, map_name, field in ((0, 8, 'IClientUserMap', 0x18), (2, 43, 'IClientAppManagerMap', 0x90),
                                     (18, 13, 'IClientFriendsMap', 0x20), (31, 69, 'IClientSharedConnectionMap', 0x118)):
    if not rvas[index]: continue
    assert stored_field(map_name) == field, f'{map_name} is not stored in the bundle at {hex(field)}'
    assert returns_field(rvas[index], field), f'CSteamClient slot {slot} does not return the {hex(field)} interface'
    print(f'PASS: CSteamClient slot {slot} returns the bundle field {hex(field)}, where the constructor stores {map_name}')

# GetAPICallResult (CSteamClient slot 33) takes the pipe's IClientUtils through
# its own slot 14 (vtable+0x70) and forwards to that interface's slot 24
# (vtable+0xc0), which must be IClientUtils::GetAPICallResult.
body = bytes(image[rvas[1]:function(rvas[1])[1]])
assert b'\xff\x50\x70' in body and b'\xc0\x00\x00\x00' in body, 'slot 33 does not forward through +0x70 to +0xc0'
utils = function(slot_rva(vtable('IClientUtilsMap'), 24))
assert {b'GetAPICallResult', b'IClientUtils'} <= lea_strings(*utils), 'IClientUtilsMap slot 24 is not GetAPICallResult'
print('PASS: CSteamClient slot 33 forwards to IClientUtils slot 24, GetAPICallResult')

# The callbacks Dock decodes: the launch result (1270027) is posted as 524
# bytes, the custom-executable job result (1020025) as 8 and the server reply
# (1020024) as 12. Every place that posts one must use that size and no other.
def sizes_near(load, size_load, before, after):
    """The sizes loaded (size_load imm32) next to each place that loads the callback ID."""
    found = set()
    for m in re.finditer(re.escape(load), code):
        near = code[max(0, m.start()-before):m.start()+after]
        found.update(struct.unpack_from('<I', near, n.start()+len(size_load))[0] for n in re.finditer(re.escape(size_load), near))
    return found
# posted as (object, payload, r8d = size, r9d = ID)
assert sizes_near(b'\x41\xb9'+struct.pack('<I', 1270027), b'\x41\xb8', 24, 24) == {524}, 'launch callback 1270027 is not 524 bytes'
# posted as (pipe, edx = ID, payload, r9d = size, ...); the size is loaded just before the ID
assert sizes_near(b'\xba'+struct.pack('<I', 1020025), b'\x41\xb9', 24, 0) == {8}, 'callback 1020025 is not 8 bytes'
assert sizes_near(b'\xba'+struct.pack('<I', 1020024), b'\x41\xb9', 24, 0) == {12}, 'callback 1020024 is not 12 bytes'
print('PASS: callbacks 1270027 (524 bytes), 1020025 (8 bytes) and 1020024 (12 bytes)')

# The one public call the host makes: BShutdownIfAllPipesClosed, slot 23 of the
# SteamClient021 adapter, which forwards to the engine's slot 49 (vtable+0x188),
# the function that asserts `!g_pSteamClientInternal` before it shuts down.
adapter = slot_rva(vtable('CAdapterSteamClient021'), 23)
assert b'\x48\xff\xa2\x88\x01\x00\x00' in image[adapter:function(adapter)[1]], 'SteamClient021 slot 23 does not forward to engine slot 49'
shutdown = slot_rva(vtable('CSteamClient'), 49)
assert b'!g_pSteamClientInternal' in lea_strings(shutdown, shutdown+0x180), 'engine slot 49 is not BShutdownIfAllPipesClosed'
print('PASS: SteamClient021 slot 23 forwards to engine slot 49, BShutdownIfAllPipesClosed')

# What the host asks the library for by name.
count, names_rva = struct.unpack_from('<I', image, export_dir+24)[0], struct.unpack_from('<I', image, export_dir+32)[0]
exports = {string_at(struct.unpack_from('<I', image, names_rva+4*i)[0]) for i in range(count)}
wanted = {b'CreateInterface', b'Steam_CreateGlobalUser', b'Steam_ReleaseUser', b'Steam_BReleaseSteamPipe',
          b'Steam_BGetCallback', b'Steam_FreeLastCallback', b'Steam_BLoggedOn'}
assert wanted <= exports, sorted(wanted-exports)
for interface in (b'SteamClient021\0', b'CLIENTENGINE_INTERFACE_VERSION005\0'):
    assert interface in image, interface
print('PASS: the exports and the SteamClient021 / CLIENTENGINE_INTERFACE_VERSION005 names the host asks for')
