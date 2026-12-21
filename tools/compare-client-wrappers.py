#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright 2026 125hz
# Madeira Converter Exception: see LICENSE-EXCEPTION.md
"""Compare the methods Dock calls between a pinned Valve DLL and another build.

  python3 tools/compare-client-wrappers.py PINNED_STEAMCLIENT64_DLL OTHER_STEAMCLIENT64_DLL [-v]

Read-only static analysis: both files are parsed and disassembled, never loaded
or run. Needs llvm-objdump (OBJDUMP names it; otherwise `llvm-objdump`, then
`objdump`, from PATH). The first DLL must be a build of src/client_layout.c
with every method pinned (202601 is); the second may be any build.

For each IPC method it finds the wrapper in the second DLL BY NAME (the slot of
the RTTI-located interface map whose wrapper names the method), so a method
that moved is found at its new slot, and prints the slot, the RVA, the IPC
function ID, and where Valve's own dispatcher handles that ID: the block must
name the same method, check the wrapper's fencepost and call the
implementation through the same slot. It then compares the two wrappers'
instructions, with call targets, data addresses and jump targets renamed by
order, the IPC function ID and fencepost constants masked, and the one known
compiler difference (how the sign of a counter is tested before the reply
buffer is freed) folded. "same" means every other instruction is identical:
same argument registers, same serialized widths, same reply reads.

The engine's accessors carry no names: they are compared at the pinned build's
slots, with the bundle field each returns.

The last lines are the table this gives for the second DLL, in the order of
src/client_layout.c. It is evidence to review (docs/CLIENT_LAYOUTS.md), never a
table to paste unread; tools/check-client-layout.py then checks what was
pinned. An unknown build still fails closed in the host.
"""
from pathlib import Path
import bisect, difflib, functools, hashlib, os, re, shutil, struct, subprocess, sys

OBJDUMP = os.environ.get('OBJDUMP') or shutil.which('llvm-objdump') or shutil.which('objdump')


class Image:
    def __init__(self, path):
        self.path = str(path)
        raw = Path(path).read_bytes()
        self.sha256 = hashlib.sha256(raw).hexdigest()
        pe = struct.unpack_from('<I', raw, 0x3c)[0]
        assert raw[pe:pe+4] == b'PE\0\0' and struct.unpack_from('<H', raw, pe+4)[0] == 0x8664, 'not an x86-64 PE file'
        opt = pe+24
        assert struct.unpack_from('<H', raw, opt)[0] == 0x20b
        self.base = struct.unpack_from('<Q', raw, opt+24)[0]
        size, headers = struct.unpack_from('<II', raw, opt+56)
        assert size < 128*1024*1024
        self.image = bytearray(size); self.image[:headers] = raw[:headers]
        table = opt+struct.unpack_from('<H', raw, pe+20)[0]
        for i in range(struct.unpack_from('<H', raw, pe+6)[0]):
            h = table+i*40
            va, length, offset = struct.unpack_from('<III', raw, h+12)
            assert va+length <= size and offset+length <= len(raw)
            self.image[va:va+length] = raw[offset:offset+length]
            if raw[h:h+8].rstrip(b'\0') == b'.text': self.text = (va, va+length)
        pdata, pdata_size = struct.unpack_from('<II', raw, opt+112+8*3)
        entries = sorted(struct.unpack_from('<III', self.image, o) for o in range(pdata, pdata+pdata_size, 12))
        self.chunks = [(b, e) for b, e, _ in entries if b]
        self.unwind = {b: u for b, _, u in entries if b}
        self.starts = [c[0] for c in self.chunks]
        self.code = bytes(self.image[self.text[0]:self.text[1]])

    def in_text(self, rva): return self.text[0] <= rva < self.text[1]

    def string(self, rva):
        end = self.image.find(b'\0', rva, rva+160)
        if end <= rva: return None
        try: s = bytes(self.image[rva:end]).decode('ascii')
        except UnicodeDecodeError: return None
        return s if len(s) >= 3 and all(32 <= ord(c) < 127 for c in s) else None

    def chunk(self, rva):
        i = bisect.bisect_right(self.starts, rva)-1
        return self.chunks[i] if i >= 0 and self.chunks[i][0] <= rva < self.chunks[i][1] else None

    def _parent(self, begin):
        """The chunk a chained unwind entry (UNW_FLAG_CHAININFO) belongs to."""
        u = self.unwind.get(begin)
        if u is None or not (self.image[u] >> 3) & 4: return None
        return struct.unpack_from('<I', self.image, u+4+2*((self.image[u+2]+1) & ~1))[0]

    def extent(self, rva):
        """(begin, end) of the function at rva with the chunks chained to it that follow it directly."""
        first = self.chunk(rva)
        assert first and first[0] == rva, hex(rva)+' is not the start of a function'
        end = first[1]
        i = bisect.bisect_left(self.starts, end)
        while i < len(self.chunks) and self.chunks[i][0] == end:
            parent, hops = self._parent(end), 0
            while parent is not None and parent != rva and hops < 8: parent, hops = self._parent(parent), hops+1
            if parent != rva: break
            end = self.chunks[i][1]; i += 1
        return rva, end

    def vtables(self, name):
        """(offset of the subobject, vtable RVA) for every vtable of an RTTI class."""
        td = self.image.index(b'.?AV'+name.encode()+b'@@\0')-16
        out = []
        for ref in re.finditer(re.escape(struct.pack('<I', td)), self.image):
            col = ref.start()-12
            if col < 0: continue
            signature, offset, _, _, _, self_rva = struct.unpack_from('<6I', self.image, col)
            if signature != 1 or self_rva != col: continue
            out += [(offset, v.start()+8) for v in re.finditer(re.escape(struct.pack('<Q', self.base+col)), self.image)]
        return out

    def vtable(self, name):
        found = [v for offset, v in self.vtables(name) if offset == 0]
        assert len(found) == 1, (name, found)
        return found[0]

    def slots(self, table):
        out = []
        while True:
            rva = struct.unpack_from('<Q', self.image, table+8*len(out))[0]-self.base
            if not self.in_text(rva): return out
            out.append(rva)

    @functools.lru_cache(maxsize=None)
    def disassemble(self, begin, end):
        """[(rva, instruction, rva a RIP-relative operand points at or None)]"""
        out = subprocess.run([OBJDUMP, '-d', '--x86-asm-syntax=intel', '--no-show-raw-insn', f'--start-address={hex(self.base+begin)}',
                              f'--stop-address={hex(self.base+end)}', self.path], capture_output=True, text=True, check=True).stdout
        ins = []
        for line in out.splitlines():
            m = re.match(r'^\s*([0-9a-f]+):\s+(.*)$', line)
            if not m: continue
            body, target = m[2], None
            if '#' in body:
                body, comment = body.split('#', 1)
                at = re.search(r'0x([0-9a-f]+)', comment)
                if at: target = int(at[1], 16)-self.base
            body = re.sub(r'\s+', ' ', re.sub(r' <[^>]+>', '', body).strip())
            ins.append((int(m[1], 16)-self.base, body, target))
        return ins


SIGN_OLD = re.compile(r'cmp dword ptr (\[[^\]]+\]), 0x0$')
SIGN_NEW = re.compile(r'mov (e[a-d]x), dword ptr (\[[^\]]+\])$')


def normalized(p, rva):
    """The function's instructions in a form two builds can be compared in, and the constants it stores into its frame."""
    begin, end = p.extent(rva)
    ins = [i for i in p.disassemble(begin, end) if not i[1].startswith('int3')]
    folded, i = [], 0
    while i < len(ins):   # the reply buffer's "count is negative" test: cmp [m], 0; jl  ==  mov r, [m]; shr r, 31; test rl, rl; jne
        a, t, c = ins[i]
        old, new = SIGN_OLD.match(t), SIGN_NEW.match(t)
        if old and i+1 < len(ins) and ins[i+1][1].startswith('jl '):
            folded.append((a, 'negative? '+old[1]+' -> '+ins[i+1][1].split(' ', 1)[1], c, [a, ins[i+1][0]])); i += 2; continue
        if new and i+3 < len(ins) and ins[i+1][1] == 'shr %s, 0x1f' % new[1] and ins[i+2][1] == 'test %sl, %sl' % (new[1][1], new[1][1]) \
                and ins[i+3][1].startswith('jne '):
            folded.append((a, 'negative? '+new[2]+' -> '+ins[i+3][1].split(' ', 1)[1], c, [x[0] for x in ins[i:i+4]])); i += 4; continue
        folded.append((a, t, c, [a])); i += 1
    index = {a: n for n, (_, _, _, covered) in enumerate(folded) for a in covered}
    calls, data, constants, out = {}, {}, [], []
    for a, t, c, _ in folded:
        def target(m):
            v = int(m[1], 16)-p.base
            if v in index: return 'L%d' % index[v]
            return calls.setdefault(v, 'F%d' % len(calls))
        t = re.sub(r'0x(1[0-9a-f]{8})\b', target, t)
        if '[rip' in t:
            name = p.string(c) if c is not None and not p.in_text(c) and t.startswith('lea') else None
            symbol = '"%s"' % name if name else data.setdefault(c, 'D%d' % len(data))
            t = re.sub(r'\[rip [+-] 0x[0-9a-f]+\]', lambda _: '[rip:%s]' % symbol, t)
        store = re.match(r'(mov dword ptr \[r[bs]p [+-] 0x[0-9a-f]+\]), 0x([0-9a-f]+)$', t)
        if store and int(store[2], 16) > 0xffff and len(constants) < 2:   # the first is the IPC function ID, the second the fencepost
            constants.append(int(store[2], 16))
            t = store[1]+', <IPC %s>' % ('function' if len(constants) == 1 else 'fencepost')
        out.append(t)
    names = [m[1] for t in out for m in [re.search(r'\[rip:"([^"]+)"\]', t)] if m]
    return out, constants, names


def dispatch(p, function_id, fencepost, wrapper):
    """Where Valve's dispatcher handles the ID: (handler RVA, strings it names, fencepost deltas it checks, vtable
    displacements it calls through after that check, in address order)."""
    sites = [p.text[0]+m.start() for m in re.finditer(re.escape(b'\x3d'+struct.pack('<I', function_id)), p.code)]
    sites = [s for s in sites if not wrapper[0] <= s < wrapper[1]]
    assert len(sites) == 1, 'IPC function %s is compared %d times' % (hex(function_id), len(sites))
    at = sites[0]+5
    for _ in range(2):
        if p.image[at] == 0x0f and p.image[at+1] in (0x82, 0x83, 0x86, 0x87): at += 6
        elif p.image[at] in (0x72, 0x73, 0x76, 0x77): at += 2
    if p.image[at] == 0x0f and p.image[at+1] == 0x84: start = at+6+struct.unpack_from('<i', p.image, at+2)[0]
    elif p.image[at] == 0x74: start = at+2+struct.unpack_from('<b', p.image, at+1)[0]
    elif p.image[at] == 0x0f and p.image[at+1] == 0x85: start = at+6
    elif p.image[at] == 0x75: start = at+2
    else: raise AssertionError('no branch after the dispatcher compare of '+hex(function_id))
    limit = 0x700
    ins = p.disassemble(start, start+limit)
    by = {a: (n, t) for n, (a, t, _) in enumerate(ins)}
    seen, work = set(), [start]
    while work:   # the handler's own code: what is reachable from its start without leaving the window
        a = work.pop()
        while a in by and a not in seen:
            seen.add(a)
            n, t = by[a]
            jump = re.match(r'(j[a-z]+) 0x([0-9a-f]+)$', t)
            if jump:
                v = int(jump[2], 16)-p.base
                if start <= v < start+limit: work.append(v)
                if jump[1] == 'jmp': break
            if t.startswith(('ret', 'int3')) or n+1 >= len(ins): break
            a = ins[n+1][0]
    strings, deltas, calls, loaded = [], [], [], {}
    for a, t, c in ins:
        if a not in seen: continue
        if c is not None and t.startswith('lea') and not p.in_text(c) and p.string(c): strings.append(p.string(c))
        add = re.match(r'add eax, 0x([0-9a-f]+)$', t)
        if add: deltas.append(int(add[1], 16))
        load = re.match(r'mov (r[a-z0-9]+), qword ptr \[(r[a-z0-9]+)(?: \+ 0x([0-9a-f]+))?\]$', t)
        if load and load[2] != 'rip': loaded[load[1]] = int(load[3] or '0', 16)
        through = re.match(r'call qword ptr \[(r[a-z0-9]+)(?: \+ 0x([0-9a-f]+))?\]$', t)
        direct = re.match(r'call (r[a-z0-9]+)$', t)
        displacement = int(through[2] or '0', 16) if through and through[1] != 'rip' else loaded.get(direct[1]) if direct else None
        if displacement is not None and deltas: calls.append(displacement)
    return start, strings, deltas, calls


IPC = [  # interface map, field of the layout (its index in src/client_layout.c), method
    ('IClientUserMap', 3, 'LogOn'), ('IClientUserMap', 4, 'BLoggedOn'), ('IClientUserMap', 5, 'BConnected'),
    ('IClientUserMap', 6, 'BHasCachedCredentials'), ('IClientUserMap', 7, 'SetAccountNameForCachedCredentialLogin'),
    ('IClientUserMap', 8, 'SetLoginToken'), ('IClientUserMap', 9, 'BIsGameRunning'), ('IClientUserMap', 10, 'BIsSubscribedApp'),
    ('IClientUserMap', 11, 'GetSubscribedApps'), ('IClientAppManagerMap', 12, 'LaunchApp'), ('IClientAppManagerMap', 13, 'GetAppInstallDir'),
    ('IClientUserMap', 14, 'RequestCustomBinaries'), ('IClientUserMap', 15, 'GetLogonState'), ('IClientUserMap', 16, 'CanLogonOffline'),
    ('IClientUserMap', 17, 'LogOnOffline'), ('IClientFriendsMap', 19, 'GetFriendCount'), ('IClientFriendsMap', 20, 'GetFriendByIndex'),
    ('IClientFriendsMap', 21, 'GetFriendPersonaState'), ('IClientFriendsMap', 22, 'GetFriendPersonaName'),
    ('IClientFriendsMap', 23, 'GetFriendGamePlayed'), ('IClientFriendsMap', 24, 'GetFriendRichPresence'),
    ('IClientFriendsMap', 25, 'InviteUserToGame'), ('IClientFriendsMap', 26, 'NotifyLobbyJoinRequested'),
    ('IClientFriendsMap', 27, 'NotifyRichPresenceJoinRequested'), ('IClientFriendsMap', 28, 'GetPersonaState'),
    ('IClientFriendsMap', 29, 'SetPersonaState'), ('IClientFriendsMap', 30, 'RequestUserInformation'),
    ('IClientSharedConnectionMap', 32, 'AllocateSharedConnection'), ('IClientSharedConnectionMap', 33, 'SendMessage')]
ENGINE = [(0, 8, 'GetIClientUser'), (1, 33, 'GetAPICallResult'), (2, 43, 'GetIClientAppManager'), (18, 13, 'GetIClientFriends'),
          (31, 69, 'GetIClientSharedConnection')]
MOVED = {10: 0, 11: 1, 16: 2, 17: 3}   # layout field -> which of the four per-build slots


def named_slot(p, slots, interface, method):
    """The one slot whose wrapper names interface::method through RIP-relative LEAs."""
    found = []
    for slot, rva in enumerate(slots):
        chunk = p.chunk(rva)
        if not chunk or chunk[0] != rva: continue
        names = set()
        for i in range(rva, chunk[1]-7):
            if p.image[i] in (0x48, 0x4c) and p.image[i+1] == 0x8d and p.image[i+2] & 0xc7 == 0x05:
                target = i+7+struct.unpack_from('<i', p.image, i+3)[0]
                if 0 < target < len(p.image) and not p.in_text(target): names.add(p.string(target))
        if method in names and interface in names: found.append(slot)
    assert len(found) == 1, '%s::%s is named by %d wrappers' % (interface, method, len(found))
    return found[0]


def main():
    assert OBJDUMP, 'llvm-objdump was not found; set OBJDUMP'
    arguments = [a for a in sys.argv[1:] if a != '-v']
    verbose = '-v' in sys.argv[1:]
    old, new = Image(arguments[0]), Image(arguments[1])
    source = (Path(__file__).resolve().parents[1] / 'src/client_layout.c').read_text()
    block = re.search(r'"' + old.sha256 + r'",\s*(\d+),([^}]+)', source)
    assert block, 'the first DLL is not a build of src/client_layout.c'
    numbers = [int(x, 0) for x in re.findall(r'\b(?:0x[0-9a-f]+|\d+)\b', block[2])]
    assert len(numbers) == 38 and all(numbers[:34]), 'the first DLL must have every method pinned'
    print('pinned: %s (adapter %s)\nother:  %s' % (old.sha256, block[1], new.sha256))
    table, moved, verdicts = [0]*34, [0]*4, {'same': 0, 'different': 0}

    def compare(label, a, b):
        left, right = normalized(old, a), normalized(new, b)
        same = left[0] == right[0]
        verdicts['same' if same else 'different'] += 1
        print('    wrapper: %s (%d and %d instructions)' % ('same' if same else 'DIFFERENT, review below', len(left[0]), len(right[0])))
        if not same or verbose:
            for line in difflib.unified_diff(left[0], right[0], 'pinned', 'other', lineterm='', n=1):
                if not line.startswith(('---', '+++')): print('        '+line)
        return left, right

    for field, slot, name in ENGINE:
        engine_old, engine_new = old.slots(old.vtable('CSteamClient')), new.slots(new.vtable('CSteamClient'))
        assert engine_old[slot] == numbers[field], name
        table[field] = engine_new[slot]
        print('CSteamClient slot %d (%s): pinned %s, other %s' % (slot, name, hex(engine_old[slot]), hex(engine_new[slot])))
        left, right = compare(name, engine_old[slot], engine_new[slot])
        fields = [[m[1] for t in side[0] for m in [re.match(r'mov rax, qword ptr \[rbx \+ (0x[0-9a-f]+)\]$', t)] if m] for side in (left, right)]
        if any(fields): print('    returns the bundle field: pinned %s, other %s' % (fields[0], fields[1]))
    for map_name, field, method in IPC:
        interface = map_name[:-3]
        slots_old, slots_new = old.slots(old.vtable(map_name)), new.slots(new.vtable(map_name))
        slot_old = named_slot(old, slots_old, interface, method)
        slot_new = named_slot(new, slots_new, interface, method)
        assert slots_old[slot_old] == numbers[field], method
        table[field] = slots_new[slot_new]
        if field in MOVED: moved[MOVED[field]] = slot_new
        print('%s::%s: pinned slot %d %s, other slot %d %s%s' % (interface, method, slot_old, hex(slots_old[slot_old]), slot_new,
                                                               hex(slots_new[slot_new]), '' if slot_old == slot_new else '  (MOVED)'))
        left, right = compare(method, slots_old[slot_old], slots_new[slot_new])
        for label, p, rva, slot, side in (('pinned', old, slots_old[slot_old], slot_old, left), ('other', new, slots_new[slot_new], slot_new, right)):
            function_id, fencepost = side[1][0], side[1][1]
            handler, strings, deltas, calls = dispatch(p, function_id, fencepost, p.extent(rva))
            good = method in strings and deltas == [(fencepost-function_id) & 0xffffffff] and calls[:1] == [8*slot]
            print('    %s: IPC function %s, fencepost +%s; dispatcher block %s names the method: %s, checks the fencepost: %s, calls '
                  'implementation slot %s: %s' % (label, hex(function_id), hex((fencepost-function_id) & 0xffffffff), hex(handler),
                                                  'yes' if method in strings else 'NO', 'yes' if deltas == [(fencepost-function_id) & 0xffffffff] else 'NO',
                                                  calls[0]//8 if calls else None, 'yes' if calls[:1] == [8*slot] else 'NO'))
            if not good: verdicts['different'] += 1
    print('\n%d wrappers same, %d to review' % (verdicts['same'], verdicts['different']))
    print('the other DLL, in the order of src/client_layout.c:')
    rows = (table[0:3], table[3:9], table[9:14], table[14:15], table[15:18], table[18:23], table[23:28], table[28:31], table[31:34])
    print('        "%s", <revision>,' % new.sha256)
    for row in rows: print('        '+', '.join(hex(v) for v in row)+',')
    print('        '+', '.join(str(v) for v in moved))
    pinned = re.search(r'"' + new.sha256 + r'",\s*(\d+),([^}]+)', source)
    if pinned:
        print('src/client_layout.c pins this build as %s: %s' % (pinned[1], 'the same values' if [int(x, 0) for x in re.findall(
            r'\b(?:0x[0-9a-f]+|\d+)\b', pinned[2])] == table+moved else 'DIFFERENT VALUES'))


if __name__ == '__main__':
    main()
