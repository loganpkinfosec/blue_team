#!/usr/bin/env python3
"""yara2behemoth: convert YARA rule files into behemoth ids/yararules.txt lines.

Target line format (parsed by ids/rulesrv.py), one line per YARA rule:

    $rN = <parent> <child> <child> ...#description;severity      each pattern is "text" or {AA BB ?? CC}

The first pattern is the parent and the rest are its children (rulesrv.py serves them as ;{!}; and
;{%}; lines); the IDS alerts only when the parent and every child are in one packet. Each pattern is
one fixed-length byte pattern where '??' (0x3F) is any byte. Each YARA *string* becomes exactly one
pattern on its rule's line (the first of its versions below that passes the filters), and YARA conditions
(counts, offsets, filesize, imports, "2 of them", ...) are dropped. Things the IDS cannot express
are approximated (and counted in the report) or skipped with a reason:

  wide / ascii           -> separate UTF-16LE / ASCII patterns
  base64 / base64wide    -> the 3 alignment variants YARA itself searches for
  xor                    -> plaintext (key 0) only, when the key range includes 0
  nocase / regex /i      -> kept with the case as written (the IDS is case-sensitive)
  fullword               -> dropped (the IDS has no word boundaries)
  hex nibble ?A, ~AA     -> '??' (any byte)
  hex jumps [n]          -> n x '??'
  short alternatives / jumps / regex optional parts -> expanded, up to MAX_VARIANTS patterns
  longer / unbounded jumps, regex * + {n,}          -> the most specific fixed fragment ("fragment")
  regex . [class] \\d \\w \\s -> '??'
"""
import argparse
import base64
import json
import re
import sys
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path

MAX_RULE_LEN = 1023      # rulesrv.py/ids.c only accept rules shorter than 1024 bytes
MIN_FIXED = 6            # fixed, non-0x00 bytes a pattern needs before it is worth alerting on by itself
MIN_DISTINCT = 3         # distinct fixed byte values (drops 'AAAAAAAA', 'FF FF FF FF ...')
MAX_VARIANTS = 4         # expand alternatives / short jumps into at most this many patterns per string
MAX_FAMILIES = 4         # a pattern shared by more families than this is too generic to alert on alone
DESC_MAX = 200

IDENT = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
STRING_ID = re.compile(r'[A-Za-z0-9_]*')     # $0, $64bit are legal string ids
MODS = {'ascii', 'wide', 'nocase', 'fullword', 'private', 'xor', 'base64', 'base64wide'}
B64_STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'

# Platform strings that are in plenty of clean files and traffic. Inside a YARA rule they only mean
# something next to the rule's other strings; on their own they would alert on every PE/script/browser.
STOPLIST = set('''
createtoolhelp32snapshot createremotethread writeprocessmemory readprocessmemory virtualalloc virtualallocex
virtualprotect virtualprotectex virtualquery getprocaddress loadlibrarya loadlibraryw loadlibraryexa loadlibraryexw
getmodulehandlea getmodulehandlew openprocess process32first process32next process32firstw process32nextw
getasynckeystate getforegroundwindow getwindowtexta getwindowtextw setwindowshookexa setwindowshookexw
isdebuggerpresent checkremotedebuggerpresent gettickcount queryperformancecounter internetopena internetopenw
internetopenurla internetopenurlw internetreadfile internetclosehandle internetconnecta internetconnectw
httpsendrequesta httpsendrequestw httpopenrequesta httpopenrequestw urldownloadtofilea urldownloadtofilew
winhttpopen winhttpconnect winhttpsendrequest winhttpreaddata shellexecutea shellexecutew shellexecuteexa
shellexecuteexw createprocessa createprocessw winexec regopenkeyexa regopenkeyexw regsetvalueexa regsetvalueexw
regcreatekeyexa regcreatekeyexw ntqueryinformationprocess ntquerysysteminformation ntsuspendprocess
ntunmapviewofsection zwunmapviewofsection resumethread suspendthread setthreadcontext getthreadcontext
queueuserapc cryptacquirecontexta cryptacquirecontextw cryptencrypt cryptdecrypt crypthashdata bcryptencrypt
bcryptdecrypt minidumpwritedump adjusttokenprivileges lookupprivilegevaluea lookupprivilegevaluew switchtofiber
createfilea createfilew writefile readfile deletefilea deletefilew findfirstfilea findfirstfilew findnextfilea
findnextfilew getcomputernamea getcomputernamew getusernamea getusernamew getsysteminfo globalmemorystatusex
apppolicygetprocessterminationmethod createmutexa createmutexw getenvironmentvariablea getenvironmentvariablew
kernel32.dll ntdll.dll advapi32.dll user32.dll ws2_32.dll wininet.dll winhttp.dll shell32.dll ole32.dll
mscoree.dll crypt32.dll urlmon.dll msvcrt.dll gdi32.dll bcrypt.dll iphlpapi.dll shlwapi.dll psapi.dll
dbghelp.dll version.dll oleaut32.dll netapi32.dll
cmd.exe powershell powershell.exe explorer.exe chrome.exe msedge.exe firefox.exe brave.exe opera.exe
rundll32 rundll32.exe regsvr32 regsvr32.exe svchost.exe mshta.exe wscript.exe cscript.exe pythonw.exe
python.exe conhost.exe taskkill schtasks schtasks.exe vssadmin vssadmin.exe notepad.exe
microsoft microsoft.visualbasic http:// https:// /bin/sh /bin/bash #!/bin/sh #!/bin/bash #!/bin/zsh
@echo</script> payload encrypted encrypted_key connect localhost 127.0.0.1 system32 appdata programdata
c:\\programdata c:\\windows\\system32 user-agent mozilla/5.0 content-type cookies
scripting.filesystemobject wscript.shell adodb.stream msxml2.xmlhttp microsoft.xmlhttp activexobject
invoke-expression -executionpolicy downloadstring frombase64string savetofile
/proc/self/exe /proc/%d/exe /dev/null chmod androidmanifest.xml virtualbox vmware sbiedll.dll
go build id: go buildinf:
'''.split())
STOPLIST |= {'@echo off', 'end function', 'login data', 'local state', 'web data', 'go build id:', 'go buildinf:',
             'this program cannot be run in dos mode', 'software\\microsoft\\windows\\currentversion\\run',
             'expand 32-byte k', 'expand 16-byte k', '</script>', '<script>'}

# Specific to one tool/driver even though the source files them under many threat names (Elastic VulnDriver rules
# give every vulnerable driver build its own name), so the many-families check must not drop them.
FAMILY_OK = {b'zam64.pdb', b'WinIo.pdb', b'IOCTL_CHECK_DRIVER_DISPATCH_ROUTINES', b'IOCTL_FIX_CRITICAL_KERNEL_FUNCTIONS',
             b'IOCTL_WINIO_UNMAPPHYSADDR', b'IOCTL_WINIO_MAPPHYSTOLIN'}


class ParseError(Exception):
    pass


# ---------------------------------------------------------------- YARA source lexer / parser

class Lexer:
    """Works on text decoded as latin-1, so every character is exactly one source byte."""

    def __init__(self, src):
        self.s, self.i, self.n = src, 0, len(src)

    def skip_ws(self):
        s = self.s
        while self.i < self.n:
            if s[self.i] in ' \t\r\n\f\v':
                self.i += 1
            elif s.startswith('//', self.i):
                j = s.find('\n', self.i)
                self.i = self.n if j < 0 else j + 1
            elif s.startswith('/*', self.i):
                j = s.find('*/', self.i + 2)
                self.i = self.n if j < 0 else j + 2
            else:
                break

    def peek(self):
        self.skip_ws()
        return self.s[self.i] if self.i < self.n else ''

    def expect(self, c):
        if self.peek() != c:
            raise ParseError(f'expected {c!r} at offset {self.i}, got {self.s[self.i:self.i + 20]!r}')
        self.i += 1

    def ident(self):
        self.skip_ws()
        m = IDENT.match(self.s, self.i)
        if not m:
            return None
        self.i = m.end()
        return m.group()

    def _scan_delimited(self, close):
        j = self.i + 1
        while True:
            if j >= self.n or self.s[j] == '\n':
                raise ParseError(f'unterminated {close} literal at offset {self.i}')
            if self.s[j] == close:
                return j
            j += 2 if self.s[j] == '\\' else 1

    def quoted(self):
        j = self._scan_delimited('"')
        raw = self.s[self.i + 1:j]
        self.i = j + 1
        return raw

    def regex(self):
        j = self._scan_delimited('/')
        body = self.s[self.i + 1:j]
        m = re.compile(r'[is]*').match(self.s, j + 1)
        self.i = m.end()
        return body, m.group()

    def hexstr(self):
        j, out = self.i + 1, []
        while True:
            if j >= self.n:
                raise ParseError(f'unterminated hex string at offset {self.i}')
            if self.s.startswith('//', j):
                j = self.s.find('\n', j)
                j = self.n if j < 0 else j
            elif self.s.startswith('/*', j):
                k = self.s.find('*/', j + 2)
                j = self.n if k < 0 else k + 2
            elif self.s[j] == '}':
                break
            else:
                out.append(self.s[j])
                j += 1
        self.i = j + 1
        return ''.join(out)

    def parens(self):
        """At '(': returns the text up to the matching ')'."""
        start = j = self.i
        depth = 0
        while j < self.n:
            c = self.s[j]
            if c == '"':
                self.i = j
                self.quoted()
                j = self.i
                continue
            if c == '(':
                depth += 1
            elif c == ')':
                depth -= 1
                if depth == 0:
                    self.i = j + 1
                    return self.s[start + 1:j]
            j += 1
        raise ParseError('unterminated (')

    def skip_condition(self):
        """Skips a condition up to and including the rule's closing '}'."""
        while True:
            self.skip_ws()
            if self.i >= self.n:
                raise ParseError('rule has no closing }')
            c = self.s[self.i]
            if c == '}':
                self.i += 1
                return
            if c == '"':
                self.quoted()
            elif c == '/':        # comments are already skipped; '\' is YARA's division, so '/' starts a regex
                self.regex()
            else:
                self.i += 1


def unescape_text(raw):
    """YARA text-string escapes -> bytes."""
    esc = {'n': 10, 't': 9, 'r': 13, '\\': 92, '"': 34}
    out, i = bytearray(), 0
    while i < len(raw):
        c = raw[i]
        if c == '\\' and i + 1 < len(raw):
            d = raw[i + 1]
            if d == 'x' and re.fullmatch(r'[0-9a-fA-F]{2}', raw[i + 2:i + 4]):
                out.append(int(raw[i + 2:i + 4], 16))
                i += 4
                continue
            if d in esc:
                out.append(esc[d])
                i += 2
                continue
        out.append(ord(c))
        i += 1
    return bytes(out)


def parse_file(src):
    L, rules = Lexer(src), []
    while True:
        L.skip_ws()
        if L.i >= L.n:
            return rules
        w = L.ident()
        if w is None:
            if L.s[L.i] == '"':
                L.quoted()
            else:
                L.i += 1
            continue
        if w != 'rule':
            continue                      # import/include (string handled above), private, global
        name = L.ident()
        tags = []
        if L.peek() == ':':
            L.i += 1
            while L.peek() != '{':
                t = L.ident()
                if t is None:
                    raise ParseError(f'bad tag list in rule {name}')
                tags.append(t)
        L.expect('{')
        meta, strings = [], []
        while True:
            if L.peek() == '}':           # rule with no condition section (invalid YARA, be lenient)
                L.i += 1
                break
            sec = L.ident()
            if sec not in ('meta', 'strings', 'condition'):
                raise ParseError(f'rule {name}: unexpected {sec!r}')
            L.expect(':')
            if sec == 'condition':
                L.skip_condition()
                break
            if sec == 'meta':
                while True:
                    save = L.i
                    k = L.ident()
                    if k is None or L.peek() != '=':
                        L.i = save
                        break
                    L.i += 1
                    L.skip_ws()
                    if L.peek() == '"':
                        v = unescape_text(L.quoted()).decode('latin-1')
                    else:
                        m = re.compile(r'-?(?:0x[0-9a-fA-F]+|\d+)|true|false').match(L.s, L.i)
                        if not m:
                            raise ParseError(f'rule {name}: bad meta value for {k}')
                        L.i = m.end()
                        v = m.group()
                    meta.append((k, v))
            else:
                while L.peek() == '$':
                    L.i += 1
                    m = STRING_ID.match(L.s, L.i)
                    sid, L.i = m.group(), m.end()
                    L.expect('=')
                    c = L.peek()
                    if c == '"':
                        kind, val = 'text', L.quoted()
                    elif c == '{':
                        kind, val = 'hex', L.hexstr()
                    elif c == '/':
                        kind, val = 'regex', L.regex()
                    else:
                        raise ParseError(f'rule {name}: bad string ${sid}')
                    mods = {}
                    while True:
                        L.skip_ws()
                        m = IDENT.match(L.s, L.i)
                        if not m or m.group() not in MODS:
                            break
                        L.i = m.end()
                        mods[m.group()] = L.parens() if L.peek() == '(' else None
                    strings.append({'id': sid, 'kind': kind, 'value': val, 'mods': mods})
        rules.append({'name': name, 'tags': tags, 'meta': meta, 'strings': strings})


# ---------------------------------------------------------------- string -> pattern items
# items: ('b', byte) ('w',) any byte  ('seq', items)  ('alt', [items, ...])
#        ('rep', item, max) the item 0..max times   ('var',) unbounded gap

def parse_hex(body, approx):
    t, pos = re.sub(r'\s+', '', body), 0

    def seq(stops):
        nonlocal pos
        items = []
        while pos < len(t) and t[pos] not in stops:
            c = t[pos]
            if c == '(':
                pos += 1
                branches = [seq('|)')]
                while pos < len(t) and t[pos] == '|':
                    pos += 1
                    branches.append(seq('|)'))
                if pos >= len(t) or t[pos] != ')':
                    raise ParseError('unbalanced ( in hex string')
                pos += 1
                items.append(('alt', branches))
            elif c == '[':
                end = t.index(']', pos)
                m = re.fullmatch(r'(\d*)(?:(-)(\d*))?', t[pos + 1:end])
                if not m:
                    raise ParseError(f'bad jump {t[pos:end + 1]}')
                lo = int(m.group(1) or 0)
                hi = lo if not m.group(2) else (int(m.group(3)) if m.group(3) else None)
                items += [('w',)] * lo
                if hi is None:
                    items.append(('var',))
                elif hi > lo:
                    items.append(('rep', ('w',), hi - lo))
                pos = end + 1
            else:
                neg = c == '~'
                if neg:
                    pos += 1
                pair = t[pos:pos + 2]
                if not re.fullmatch(r'[0-9A-Fa-f?]{2}', pair):
                    raise ParseError(f'bad hex token {t[pos:pos + 8]!r}')
                pos += 2
                if neg:
                    approx.add('hex-not')
                    items.append(('w',))
                elif pair == '??':
                    items.append(('w',))
                elif '?' in pair:
                    approx.add('hex-nibble')
                    items.append(('w',))
                else:
                    items.append(('b', int(pair, 16)))
        return items

    items = seq('')
    if pos != len(t):
        raise ParseError('trailing junk in hex string')
    return items


def parse_regex(body, approx):
    pos, n = 0, len(body)
    simple_esc = {'n': 10, 't': 9, 'r': 13, 'f': 12, 'v': 11, 'a': 7, 'e': 27, '0': 0}

    def alternation():
        nonlocal pos
        branches = [sequence()]
        while pos < n and body[pos] == '|':
            pos += 1
            branches.append(sequence())
        return branches[0] if len(branches) == 1 else [('alt', branches)]

    def quant():
        nonlocal pos
        if pos >= n:
            return None
        c = body[pos]
        q = None
        if c == '*':
            q, pos = (0, None), pos + 1
        elif c == '+':
            q, pos = (1, None), pos + 1
        elif c == '?':
            q, pos = (0, 1), pos + 1
        elif c == '{':
            m = re.compile(r'\{(\d*)(,?)(\d*)\}').match(body, pos)
            if m and (m.group(1) or m.group(3)):
                lo = int(m.group(1) or 0)
                hi = lo if not m.group(2) else (int(m.group(3)) if m.group(3) else None)
                q, pos = (lo, hi), m.end()
        if q and pos < n and body[pos] == '?':   # lazy quantifier
            pos += 1
        return q

    def atom():
        nonlocal pos
        c = body[pos]
        if c == '(':
            pos += 1
            if body.startswith('?:', pos):
                pos += 2
            sub = alternation()
            if pos >= n or body[pos] != ')':
                raise ParseError('unbalanced ( in regex')
            pos += 1
            return ('seq', sub)
        if c == '[':
            j = pos + 1
            if j < n and body[j] == '^':
                j += 1
            if j < n and body[j] == ']':
                j += 1
            while j < n and body[j] != ']':
                j += 2 if body[j] == '\\' else 1
            if j >= n:
                raise ParseError('unterminated [ in regex')
            pos = j + 1
            approx.add('regex-class')
            return ('w',)
        if c == '.':
            pos += 1
            return ('w',)
        if c in '^$':
            pos += 1
            return None
        if c == '\\':
            if pos + 1 >= n:
                raise ParseError('trailing \\ in regex')
            d = body[pos + 1]
            if d == 'x' and re.fullmatch(r'[0-9a-fA-F]{2}', body[pos + 2:pos + 4]):
                pos += 4
                return ('b', int(body[pos - 2:pos], 16))
            pos += 2
            if d in simple_esc:
                return ('b', simple_esc[d])
            if d in 'dDwWsS':
                approx.add('regex-class')
                return ('w',)
            if d in 'bBAZz':
                return None
            return ('b', ord(d))
        pos += 1
        return ('b', ord(c))

    def sequence():
        nonlocal pos
        items = []
        while pos < n and body[pos] not in '|)':
            a = atom()
            if a is None:
                continue
            q = quant()
            lo, hi = q if q else (1, 1)
            for _ in range(lo):
                items.extend(a[1] if a[0] == 'seq' and all(x[0] in 'bw' for x in a[1]) else [a])
            if hi is None:
                items.append(('var',))
            elif hi > lo:
                items.append(('rep', a, hi - lo))
        return items

    items = alternation()
    if pos != n:
        raise ParseError(f'unexpected {body[pos]!r} in regex')
    return items


def expand(items, limit):
    """All concrete patterns (lists of byte|None), or None if unbounded or more than `limit`."""
    variants = [[]]
    for it in items:
        opts = item_options(it, limit)
        if opts is None:
            return None
        variants = [v + o for v in variants for o in opts]
        if len(variants) > limit:
            return None
    return variants


def item_options(it, limit):
    k = it[0]
    if k == 'b':
        return [[it[1]]]
    if k == 'w':
        return [[None]]
    if k == 'var':
        return None
    if k == 'seq':
        return expand(it[1], limit)
    branches = it[1] if k == 'alt' else [[it[1]] * j for j in range(it[2] + 1)]
    out = []
    for br in branches:
        e = expand(br, limit)
        if e is None:
            return None
        out += e
        if len(out) > limit:
            return None
    return out


def trim(p):
    s, e = 0, len(p)
    while s < e and p[s] is None:
        s += 1
    while e > s and p[e - 1] is None:
        e -= 1
    return p[s:e]


def fragments(items):
    """Runs of plain bytes/wildcards between the parts that cannot be expanded."""
    runs = [[]]
    for it in items:
        if it[0] == 'b':
            runs[-1].append(it[1])
        elif it[0] == 'w':
            runs[-1].append(None)
        elif it[0] == 'seq' and all(x[0] in 'bw' for x in it[1]):
            runs[-1] += [x[1] if x[0] == 'b' else None for x in it[1]]
        else:
            runs.append([])
    return [r for r in map(trim, runs) if r]


def is_stopword(p):
    if any(b is None for b in p):
        return False
    b = bytes(p)
    if len(b) % 2 == 0 and b[1::2] == bytes(len(b) // 2):     # UTF-16LE -> ASCII
        b = b[0::2]
    return b.rstrip(b'\x00').decode('latin-1').strip().lower() in STOPLIST


def strength(p):
    fixed = [b for b in p if b is not None and b != 0]
    return len(fixed), len(set(fixed))


def to_patterns(items, tags):
    """Concrete patterns for a parsed string; adds 'fragment' to tags when only part of it is kept."""
    if len(items) == 1 and items[0][0] == 'alt':          # top-level a|b|c: every branch is a full match
        out = []
        for br in items[0][1]:
            out += to_patterns(br, tags)
        return out
    variants = expand(items, MAX_VARIANTS)
    if variants is not None:
        return [trim(v) for v in variants]
    frags = fragments(items)
    if not frags:
        return []
    tags.add('fragment')
    return [max(frags, key=lambda f: (strength(f), len(f)))]


# ---------------------------------------------------------------- modifiers

def widen(p):
    return [x for c in p for x in (c, 0)]


def b64_variants(data, alphabet=None):
    """The three base64 strings YARA searches for: data at each alignment, minus the
    leading/trailing characters that depend on the bytes around it."""
    out = []
    for i in range(3):
        enc = base64.b64encode(b'\x00' * i + data).decode().rstrip('=')
        end = len(enc) - (1 if (i + len(data)) % 3 else 0)
        s = enc[(0, 2, 3)[i]:end]
        if alphabet:
            s = s.translate(str.maketrans(B64_STD, alphabet))
        out.append(list(s.encode('latin-1')))
    return out


def xor_includes_zero(arg):
    if arg is None:
        return True                                     # default key range is 0x00-0xff
    nums = [int(x, 0) for x in re.findall(r'0x[0-9a-fA-F]+|\d+', arg)]
    return bool(nums) and nums[0] == 0


def string_patterns(s, approx):
    """-> list of (pattern, tags). Raises ParseError, or returns [] when nothing usable is left."""
    mods, kind, tags = s['mods'], s['kind'], set()
    if kind == 'hex':
        return [(p, tags) for p in to_patterns(parse_hex(s['value'], approx), tags)]

    if kind == 'text':
        data = unescape_text(s['value'])
        base = [list(data)]
    else:
        body, flags = s['value']
        if 'i' in flags:
            approx.add('nocase')
        base = to_patterns(parse_regex(body, approx), tags)

    if 'nocase' in mods:
        approx.add('nocase')
    if 'fullword' in mods:
        approx.add('fullword')
    if 'xor' in mods:
        if not xor_includes_zero(mods['xor']):
            raise ParseError('xor without key 0: only xor-encoded forms, which the IDS cannot match')
        approx.add('xor-plaintext-only')

    if 'base64' in mods or 'base64wide' in mods:
        if kind != 'text':
            raise ParseError('base64 on a non-text string')
        out = []
        for m in ('base64', 'base64wide'):
            if m in mods:
                alpha = unescape_text(mods[m].strip()[1:-1]).decode('latin-1') if mods[m] else None
                if alpha is not None and len(alpha) != 64:
                    raise ParseError('bad base64 alphabet')
                for v in b64_variants(data, alpha):
                    out.append((widen(v) if m == 'base64wide' else v, tags | {m}))
        return out

    out = []
    if 'wide' in mods:
        out += [(widen(p), tags | {'wide'}) for p in base]
    if 'ascii' in mods or 'wide' not in mods:
        out += [(p, tags) for p in base]
    return out


# ---------------------------------------------------------------- metadata -> description / severity

SEV_WORDS = {'critical': 9, 'high': 7, 'medium-high': 6, 'medium': 5, 'moderate': 5,
             'low': 3, 'informational': 1, 'info': 1}


def meta_get(meta, *keys):
    for want in keys:
        for k, v in meta:
            if k.lower() == want and str(v).strip():
                return str(v).strip()
    return None


def severity(rule):
    meta = rule['meta']
    v = meta_get(meta, 'severity', 'threat_level')
    if v:
        if re.fullmatch(r'\d+', v):
            if (meta_get(meta, 'author') or '').startswith('Elastic'):    # Elastic: severity is 0-100
                return max(1, min(9, -(-int(v) * 9 // 100)))
            return max(1, min(9, int(v)))
        if v.lower() in SEV_WORDS:
            return SEV_WORDS[v.lower()]
    v = meta_get(meta, 'score')
    if v and re.fullmatch(r'\d+', v):
        return max(1, min(9, round(int(v) * 9 / 100)))
    for k in ('confidence', 'confidence_suggeree'):
        v = meta_get(meta, k)
        if v:
            word = re.match(r'[a-z-]+', v.lower())
            if word and word.group() in SEV_WORDS:
                return SEV_WORDS[word.group()]
    text = (rule['name'] + ' ' + (meta_get(meta, 'description') or '')).lower()
    if re.search(r'eicar|\btest(?:ing)?\b|_test\b', text):
        return 1
    if re.search(r'hunt|susp|generic|heur|anomal|packer|packed|obfusc|crypter|installer|capabilit|technique', text):
        return 4
    return 6


def clean_text(s):
    try:
        s = s.encode('latin-1').decode('utf-8')
    except UnicodeError:
        pass
    s = unicodedata.normalize('NFKD', s).encode('ascii', 'ignore').decode()
    s = re.sub(r'[^\x20-\x7e]', ' ', s).replace(';', ',')
    return re.sub(r'\s+', ' ', s).strip()


def description(source, rule):
    d = f'{source} {rule["name"]}'
    meta_desc = clean_text(meta_get(rule['meta'], 'description') or '')
    if not meta_desc and meta_get(rule['meta'], 'threat_name'):
        meta_desc = 'detects ' + clean_text(meta_get(rule['meta'], 'threat_name'))
    if meta_desc:
        d += f': {meta_desc}'
    return d if len(d) <= DESC_MAX else d[:DESC_MAX - 3].rstrip() + '...'


def family(rule):
    v = meta_get(rule['meta'], 'malpedia_family', 'family', 'famille', 'malware', 'malware_family', 'threat_name')
    if v:
        return v.lower()
    name = rule['name'].lower()
    name = re.sub(r'^(win|elf|osx|apk|js|ps1?|py|jar|vbs?|lnk|doc|xls|pdf|php|sh|mal|hktl|susp|apt)_', '', name)
    return re.sub(r'(_[a-z]?[0-9a-f]{2,}|_v?\d+)+$', '', name) or rule['name'].lower()


# ---------------------------------------------------------------- output encoding

def key_bytes(p):
    """The bytes rulesrv.py builds for this pattern (wildcard -> 0x3F)."""
    return bytes(0x3F if b is None else b for b in p)


def encode(p):
    if any(b is None for b in p):
        return '{' + ' '.join('??' if b is None else f'{b:02X}' for b in p) + '}'
    out = []
    for b in p:
        if b == 0x22:
            out.append('\\"')
        elif b == 0x5C:
            out.append('\\\\')
        elif 0x20 <= b <= 0x7E:
            out.append(chr(b))
        else:
            out.append(f'\\x{b:02X}')
    return '"' + ''.join(out) + '"'


def existing_rules(path):
    """(highest $rN number, set of pattern bytes, parents and children) of a yararules.txt, parsed by rulesrv.py itself."""
    from rulesrv import pattern_bytes, split_rule
    hi, seen = 0, set()
    for line in Path(path).read_text().splitlines():
        if not line.strip() or line.lstrip().startswith('//'):
            continue
        name, patterns, _ = split_rule(line)
        m = re.fullmatch(r'\$r(\d+)', name)
        if m:
            hi = max(hi, int(m.group(1)))
        seen.update(map(pattern_bytes, patterns))
    return hi, seen


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--source', action='append', required=True, metavar='LABEL=DIR[=HEADER]',
                    help='label, directory of .yar/.yara files, optional header comment text')
    ap.add_argument('--existing', required=True, help='current yararules.txt (numbering + de-duplication)')
    ap.add_argument('--out', required=True, help='write the new lines here (to be appended)')
    ap.add_argument('--report', required=True, help='write a JSON report here')
    ap.add_argument('--about', action='append', help='extra comment line(s) written under each source header')
    args = ap.parse_args()

    last, seen = existing_rules(args.existing)
    report = {'sources': {}, 'skipped': [], 'parse_errors': []}
    cands = []                 # (source, rule, string, pattern, tags)

    for spec in args.source:
        label, root, *hdr = spec.split('=', 2)
        st = report['sources'][label] = Counter()
        st['header'] = hdr[0] if hdr else ''
        files = sorted(p for p in Path(root).rglob('*') if p.suffix.lower() in ('.yar', '.yara') and p.is_file())
        for f in files:
            st['files'] += 1
            try:
                rules = parse_file(f.read_bytes().decode('latin-1'))
            except ParseError as e:
                report['parse_errors'].append({'source': label, 'file': str(f.relative_to(root)), 'error': str(e)})
                st['files_unparsed'] += 1
                continue
            for rule in rules:
                st['rules'] += 1
                if not rule['strings']:
                    st['rules_without_strings'] += 1
                for s in rule['strings']:
                    st['strings'] += 1
                    st[f'strings_{s["kind"]}'] += 1
                    approx = set()
                    try:
                        pats = string_patterns(s, approx)
                    except ParseError as e:
                        report['skipped'].append({'source': label, 'rule': rule['name'], 'string': '$' + s['id'],
                                                  'reason': str(e)})
                        st['skip_unsupported'] += 1
                        continue
                    for a in approx:
                        st[f'approx_{a}'] += 1
                    if not pats:
                        report['skipped'].append({'source': label, 'rule': rule['name'], 'string': '$' + s['id'],
                                                  'reason': 'no fixed bytes'})
                        st['skip_no_fixed_bytes'] += 1
                    for p, tags in pats:
                        cands.append((label, rule, s, p, frozenset(tags)))

    # patterns that show up in many unrelated families (API names, PE section names, ...) are not indicators
    fams = defaultdict(set)
    for label, rule, s, p, tags in cands:
        fams[key_bytes(p)].add(family(rule))

    accepted = defaultdict(dict)   # label -> {id(rule): (severity, first idx, rule, [encoded patterns])}
    kept = set()                   # id() of YARA strings that already have a pattern
    for idx, (label, rule, s, p, tags) in enumerate(cands):
        st = report['sources'][label]
        why = None
        if len(p) > MAX_RULE_LEN:
            p = trim(p[:MAX_RULE_LEN])
            tags = tags | {'truncated'}
        fixed, distinct = strength(p)
        k = key_bytes(p)
        # the IDS needs every child in the payload, and wide/ascii/base64/expanded versions of one string never all are
        if id(s) in kept:
            why = 'other version of a kept string'
        elif fixed < MIN_FIXED:
            why = f'too short ({fixed} fixed non-zero bytes, need {MIN_FIXED})'
        elif distinct < MIN_DISTINCT:
            why = f'too repetitive ({distinct} distinct byte values)'
        elif len(fams[k]) > MAX_FAMILIES and k not in FAMILY_OK:
            why = f'too generic (in {len(fams[k])} families)'
        elif is_stopword(p):
            why = 'too generic (common platform string)'
        elif k in seen:
            why = 'duplicate pattern'
        if why:
            st['skip_' + why.split(' (')[0].replace(' ', '_')] += 1
            if why != 'duplicate pattern':
                report['skipped'].append({'source': label, 'rule': rule['name'], 'string': '$' + s['id'],
                                          'reason': why, 'pattern': encode(p)[:120]})
            continue
        seen.add(k)
        kept.add(id(s))
        st['emitted'] += 1
        # one line per YARA rule: its first kept pattern is the parent, the rest are children
        accepted[label].setdefault(id(rule), (severity(rule), idx, rule, []))[3].append(encode(p))

    # the IDS keeps only the first MAX_NUMBER_OF_RULES rules it is served, so put the most severe first
    lines, number = defaultdict(list), last
    for label, groups in accepted.items():
        for sev, _, rule, pats in sorted(groups.values(), key=lambda e: (-e[0], e[1])):
            number += 1
            lines[label].append((rule['name'], f'$r{number} = {" ".join(pats)}#{description(label, rule)};{sev}'))

    with open(args.out, 'w', encoding='ascii') as out:
        for label, st in report['sources'].items():
            st['rules_with_output'] = len({name for name, _ in lines[label]})
            if not lines[label]:
                continue
            out.write(f'// ===== {st["header"] or label} =====\n')
            if args.about:
                for text in args.about:
                    out.write(f'// {text}\n')
            for _, line in lines[label]:
                out.write(line + '\n')

    report['sources'] = {k: dict(v) for k, v in report['sources'].items()}
    report['first_new'], report['last_new'] = f'$r{last + 1}', f'$r{number}'
    Path(args.report).write_text(json.dumps(report, indent=1))
    for label, st in report['sources'].items():
        print(label, json.dumps({k: v for k, v in st.items() if k != 'header'}, indent=1))
    print('parse errors:', len(report['parse_errors']), '| new rules:', number - last,
          f'($r{last + 1}..$r{number})')


if __name__ == '__main__':
    sys.exit(main())
