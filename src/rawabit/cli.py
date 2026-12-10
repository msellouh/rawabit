# Copyright (c) 2026 msellouh
"""rawabit: a dependency-free code map for HTML/JS/Python repositories (static analysis, no network access).

Commands:
  rawabit build <repo> [--full] [--no-html]
      Writes <repo>/.rawabit/graph.json, CODE_MAP.md, graph.html and fingerprint.
      When neither the sources nor the tool changed it prints "up to date, parsed=0"
      without parsing anything. --full ignores the fingerprint and rebuilds from scratch;
      --no-html skips graph.html (and deletes a stale one).
  rawabit explain|callers|impact|query NAME [--repo R] [--max-tokens 2000]
  rawabit community N [--repo R] [--max-tokens 2000]
      Members of community N (Louvain on the FLOW edges between functions).
  rawabit path A B [--repo R] [--max-tokens 2000]
      Shortest chain of FLOW edges from A to B (otherwise from B to A), one line per step:
      file:line src -kind/conf->. Exit code 4 when there is no path.

Exit codes: 0 answer, 3 ambiguous (several nodes share the name), 4 no match,
2 usage error or no map built yet.
Output is one item per line in the form file:line.
"""
import argparse
import ast
import base64
import bisect
import hashlib
import heapq
import json
import os
import posixpath
import re
import sys
import time
from collections import defaultdict, deque

from . import __version__

EXIT_OK, EXIT_USAGE, EXIT_AMBIG, EXIT_NONE = 0, 2, 3, 4
SKIP_DIRS = {'vendor', 'node_modules', '.rawabit', '__pycache__'}
WIN = ('window', 'self', 'globalThis')
DOTS = ('.', '?.')
KW = set('if for while switch catch function return typeof with new delete void throw else do in of '
         'instanceof case default try finally await async yield class const let var super this import '
         'export static get set'.split())
CTX_KW = {'get', 'set', 'static', 'async', 'of'}   # contextual keywords: followed by `(` (not `=>`) they are plain names, e.g. set(k) or get(){}
STMT_KW = set('const let var function return if for while switch class try throw do else break continue'.split())
REGEX_KW = {'return', 'typeof', 'case', 'in', 'of', 'void', 'delete', 'throw', 'new', 'else', 'do',
            'instanceof', 'yield', 'await'}
REF_PREV = {'(', ',', '=', ':', '[', '=>', '?', '||', '&&', '!', '??'}
REF_NEXT = {')', ',', ';', ']', '}', ''}
OPS3 = {'...', '===', '!=='}
OPS2 = {'=>', '==', '!=', '<=', '>=', '&&', '||', '??', '?.', '++', '--', '+=', '-=', '*=', '/=', '%=',
      '&=', '|=', '^=', '**', '<<', '>>'}
WS_RE = re.compile(r'[ \t\r\n\ufeff\xa0]+')   # written as escapes: a literal BOM or NBSP is easily lost in an editor
ID_RE = re.compile(r'(?:[^\W\d]|\$)[\w$]*')
NUM_RE = re.compile(r'\d[\w.]*')
FRAME_RE = re.compile(r'<i?frame\b[^>]*?\bsrc\s*=\s*(?:"([^"]*)"|\'([^\']*)\')', re.I)
TEXT_HANDLER_RE = re.compile(r'\bon[a-z]+\s*=\s*\\?["\']?\s*([A-Za-z_$][\w$]*)\s*\(')
BUILTIN_MEMBERS = set('set get has delete add pop shift unshift map filter forEach find some every reduce '
                      'then catch finally call apply bind join split slice splice concat indexOf includes keys values '
                      'entries test exec match replace trim sort reverse remove append appendChild click focus '
                      'preventDefault stopPropagation toString'.split())
BUILTIN_OBJS = set('Math JSON Object Array Number String Boolean Promise Symbol Reflect Date Intl URL URLSearchParams '
                   'Map Set WeakMap WeakSet RegExp Error console document location history navigator localStorage '
                   'sessionStorage performance crypto screen ctx Blob File FormData Notification'.split())
CONF_RANK = {'EXTRACTED': 0, 'INFERRED': 1, 'AMBIGUOUS': 2}
GOD_CALLERS = 40


# ---------------------------------------------------------------- JS lexer and parser
def tokenize(src):
    """(type, value, pos). Types: id num str p. A template `..${e}..` becomes str ( ... ) str."""
    toks = []
    n = len(src)
    i = 0
    tstack = []

    def regex_ok():
        if not toks:
            return True
        t, v, _ = toks[-1]
        if t in ('num', 'str'):
            return False
        if t == 'id':
            return v in REGEX_KW
        return v not in (')', ']')

    def scan_tpl(j):
        start = j
        while j < n:
            ch = src[j]
            if ch == '\\':
                j += 2
                continue
            if ch == '`':
                toks.append(('str', src[start:j], start))
                return j + 1
            if ch == '$' and src[j + 1:j + 2] == '{':
                toks.append(('str', src[start:j], start))
                toks.append(('p', '(', j))
                tstack.append(0)
                return j + 2
            j += 1
        toks.append(('str', src[start:j], start))
        return j

    while i < n:
        c = src[i]
        m = WS_RE.match(src, i)
        if m:
            i = m.end()
            continue
        two = src[i:i + 2]
        if two == '//':
            j = src.find('\n', i)
            i = n if j < 0 else j
            continue
        if two == '/*':
            j = src.find('*/', i + 2)
            i = n if j < 0 else j + 2
            continue
        if c == '"' or c == "'":
            j = i + 1
            while j < n and src[j] != c and src[j] != '\n':
                j += 2 if src[j] == '\\' else 1
            toks.append(('str', src[i + 1:j], i))
            i = j + 1
            continue
        if c == '`':
            i = scan_tpl(i + 1)
            continue
        if c == '}' and tstack:
            if tstack[-1] == 0:
                tstack.pop()
                toks.append(('p', ')', i))
                i = scan_tpl(i + 1)
                continue
            tstack[-1] -= 1
        elif c == '{' and tstack:
            tstack[-1] += 1
        if c == '/' and regex_ok():
            j = i + 1
            incls = False
            while j < n and src[j] != '\n':
                ch = src[j]
                if ch == '\\':
                    j += 2
                    continue
                if ch == '[':
                    incls = True
                elif ch == ']':
                    incls = False
                elif ch == '/' and not incls:
                    break
                j += 1
            if j < n and src[j] == '/':
                j += 1
                while j < n and src[j].isalpha():
                    j += 1
                toks.append(('num', '/re/', i))
                i = j
                continue
        m = ID_RE.match(src, i)
        if m:
            toks.append(('id', m.group(), i))
            i = m.end()
            continue
        m = NUM_RE.match(src, i)
        if m:
            toks.append(('num', m.group(), i))
            i = m.end()
            continue
        if src[i:i + 3] in OPS3:
            toks.append(('p', src[i:i + 3], i))
            i += 3
        elif two in OPS2:
            toks.append(('p', two, i))
            i += 2
        else:
            toks.append(('p', c, i))
            i += 1
    return toks


def match_brackets(toks):
    close_of, open_of = {}, {}
    enc = [-1] * len(toks)
    stack = []
    pairs = {')': '(', ']': '[', '}': '{'}
    for k, (t, v, _) in enumerate(toks):
        enc[k] = stack[-1] if stack else -1
        if t != 'p':
            continue
        if v in ('(', '[', '{'):
            stack.append(k)
        elif v in pairs:
            while stack and toks[stack[-1]][1] != pairs[v]:
                stack.pop()
            if stack:
                o = stack.pop()
                close_of[o] = k
                open_of[k] = o
                enc[k] = stack[-1] if stack else -1
    return close_of, open_of, enc


class Scope:
    def __init__(self, kind, parent, label):
        self.kind, self.parent, self.label = kind, parent, label
        self.defs = defaultdict(list)
        self.binders = set()
        self.elbind = {}
        self.tables = defaultdict(list)
        self.node = None
        self.modname = None
        self.params = {}            # parameter name -> (position, destructuring key or None), for calls_param


class Def:
    def __init__(self, name, qual, kind, file, line, end, sig, scope, member, glob):
        self.name, self.qual, self.kind, self.file = name, qual, kind, file
        self.line, self.end, self.sig, self.scope = line, end, sig, scope
        self.member, self.glob = member, glob
        self.id = None
        self.pcalls = set()         # (position, key) of parameters that are called inside the function
        self.iife = False


class FileInfo:
    def __init__(self, rel, is_html):
        self.rel, self.is_html = rel, is_html
        self.scope = Scope('file', None, '')
        self.defs, self.globdefs, self.sites = [], [], []
        self.aliases = set()
        self.modules = defaultdict(dict)
        self.elements = []      # (id, line)
        self.loads = []         # (rel, line)
        self.frames = []        # pages the file embeds in an iframe: (rel, line)
        self.deep = None        # line of the first function that exceeded MAX_DEPTH (only its body is skipped)
        self.by_name = defaultdict(list)


MAX_DEPTH = 150                     # maximum JS function nesting; deeper bodies are skipped and an error is recorded, the rest is still analysed


class DepthError(Exception):
    pass


class Parser:
    def __init__(self, fi, src, line0=1):
        self.f, self.src = fi, src
        self.toks = tokenize(src)
        self.n = len(self.toks)
        self.ls = [0] + [m.end() for m in re.finditer('\n', src)]
        self.line0 = line0
        self.close_of, self.open_of, self.enc = match_brackets(self.toks)
        self.objinfo = {}
        self.handled = set()
        self.depth = 0
        self.def_at = {}            # function start position -> Def (for literal calls_param arguments)
        self.pargs = []             # argument positions of pcall sites still waiting for def_at

    # -- helpers
    def line(self, k):
        if self.n == 0:
            return self.line0
        k = min(max(k, 0), self.n - 1)
        return self.line0 - 1 + bisect.bisect_right(self.ls, self.toks[k][2])

    def P(self, j):
        if 0 <= j < self.n and self.toks[j][0] == 'p':
            return self.toks[j][1]
        return ''

    def I(self, j):
        if 0 <= j < self.n and self.toks[j][0] == 'id':
            return self.toks[j][1]
        return ''

    def S(self, j):
        if 0 <= j < self.n and self.toks[j][0] == 'str':
            return self.toks[j][1]
        return None

    def ty(self, j):
        return self.toks[j][0] if 0 <= j < self.n else ''

    def site(self, *rec):
        self.f.sites.append(rec)

    def run(self):
        self.walk(0, self.n, self.f.scope)
        for args in self.pargs:
            for k, a in enumerate(args):
                if a[0] == 'at':
                    args[k] = ('def', self.def_at.get(a[1]))
                elif a[0] == 'obj':
                    for key, v in list(a[1].items()):
                        if v[0] == 'at':
                            a[1][key] = ('def', self.def_at.get(v[1]))

    def walk(self, lo, hi, scope):
        toks = self.toks
        i = lo
        while i < hi:
            t, val, _ = toks[i]
            r = None
            if t == 'id':
                r = self.on_id(i, hi, scope)
            elif t == 'p':
                if val == '=':
                    r = self.on_assign(i, scope)
                elif val == ':':
                    r = self.on_colon(i, scope)
                elif val == '=>':
                    r = self.on_arrow(i, scope)
                elif val == '(':
                    r = self.on_paren(i, scope)
                elif val == '{':
                    self.on_brace(i, scope)
            elif t == 'str':
                self.on_str(i, scope)
            i = r if (r is not None and r > i) else i + 1

    # -- token handlers
    def on_id(self, i, hi, scope):
        name = self.toks[i][1]
        prev, nxt = self.P(i - 1), self.P(i + 1)
        optcall = nxt == '?.' and self.P(i + 2) == '('
        if prev in DOTS:
            if nxt == '(' or optcall:
                self.member_call(i, scope)
            return i + 1
        if name == 'function':
            return self.parse_function(i, scope, 'function', self.cb_info(i, scope))
        if name == 'class':
            return self.on_class(i, scope)
        if name in ('const', 'let', 'var'):
            nm = self.I(i + 1)
            if nm:
                scope.binders.add(nm)
                k, lim = i + 2, self.close_of.get(self.enc[i], self.n)
                while k < lim and self.P(k) != ';':
                    if self.P(k) in ('(', '[', '{') and k in self.close_of:
                        k = self.close_of[k] + 1
                        continue
                    if self.ty(k) == 'id' and k > i + 2 and self.toks[k][1] in STMT_KW and self.line(k) > self.line(k - 1):
                        break
                    if self.P(k) == ',' and self.ty(k + 1) == 'id' and self.P(k + 2) in ('=', ',', ';'):
                        scope.binders.add(self.I(k + 1))
                    k += 1
            return i + 1
        if name == 'return' and nxt == '{' and scope.kind == 'iife' and scope.modname:
            self.objinfo[i + 1] = (scope.modname, scope)
            self.scan_object(i + 1, scope, scope.modname, exports_only=True)
            return i + 1
        if name in KW and not (name in CTX_KW and nxt == '(' and
                                self.P(self.close_of.get(i + 1, self.n) + 1) != '=>'):
            return i + 1
        if optcall:                                  # cb?.()
            self.param_call(name, scope, None)
            self.site('call', name, scope, self.line(i))
            return i + 1
        if nxt == '(':
            close = self.close_of.get(i + 1, self.n)
            if (self.P(close + 1) == '{' and
                    (prev in ('{', ',', ';', '}', '*') or i == 0 or self.I(i - 1) in ('async', 'static', 'get', 'set'))):
                return self.parse_function(i, scope, 'method', self.method_info(i))
            if name in self.f.aliases and self.S(i + 2) is not None:
                self.el_site(i, i, self.S(i + 2), scope)
                return i + 1
            self.param_call(name, scope, None)
            self.site('call', name, scope, self.line(i))
            args = self.call_args(i + 1)
            if args:
                self.site('pcall', name, args, scope, self.line(i))
            return i + 1
        if nxt == '=>' or i in self.handled or self.I(i - 2) == 'catch':
            return i + 1
        if (prev in REF_PREV or self.I(i - 1) == 'return') and (nxt in REF_NEXT or i + 1 >= self.n):
            if prev == ',' and self.S(i - 2) is not None and self.P(i - 3) == '(' and \
                    self.I(i - 4) == 'addEventListener' and self.P(i - 5) in DOTS:
                tgt = self.resolve_target(i - 6, scope)
                self.site('handles', tgt, ('id', name), scope, self.line(i))
            else:
                self.site('ref', name, scope, self.line(i))
        return i + 1

    def param_call(self, name, scope, key):
        """name() or name.key() where name is a parameter: records (position, key) on the owning function (calls_param)."""
        s = scope
        while s is not None:
            if name in s.defs:
                return
            if name in s.binders:
                spec = s.params.get(name)
                if spec and s.node is not None and (key is None or spec[1] is None):
                    s.node.pcalls.add(spec if key is None else (spec[0], key))
                return
            s = s.parent

    def arg_value(self, a, b):
        """Describe an argument between a and b: ('id', name), ('at', function start) or None."""
        if b == a + 1 and self.ty(a) == 'id' and self.I(a) not in KW:
            return ('id', self.I(a))
        form, fs = self.func_form(a)
        if form is not None:
            return ('at', fs)
        return None

    def call_args(self, popen):
        close = self.close_of.get(popen)
        if close is None or close == popen + 1:
            return None
        parts, a = [], popen + 1
        for k in range(popen + 1, close + 1):
            if k == close or (self.P(k) == ',' and self.enc[k] == popen):
                parts.append((a, k))
                a = k + 1
        args, useful = [], False
        for a, b in parts:
            v = None
            if self.P(a) == '{' and self.close_of.get(a) == b - 1:
                obj = {}
                k = a + 1
                while k < b - 1:
                    j = k
                    while j < b - 1 and not (self.P(j) == ',' and self.enc[j] == a):
                        j = self.close_of[j] + 1 if self.P(j) in ('(', '[', '{') and j in self.close_of else j + 1
                    if self.ty(k) in ('id', 'str'):
                        if self.P(k + 1) == ':':
                            vv = self.arg_value(k + 2, j)
                        elif j == k + 1 and self.ty(k) == 'id':
                            vv = ('id', self.I(k))
                        elif self.P(k + 1) == '(':      # shorthand method onRender(){...}
                            vv = ('at', k)
                        else:
                            vv = None
                        if vv:
                            obj[self.toks[k][1]] = vv
                    k = j + 1
                if obj:
                    v = ('obj', obj)
            else:
                v = self.arg_value(a, b)
            useful = useful or v is not None
            args.append(v or ('x',))
        if not useful:
            return None
        self.pargs.append(args)
        return args

    def method_info(self, i):
        oi = self.objinfo.get(self.enc[i]) if self.P(self.enc[i]) == '{' else None
        name = self.I(i)
        return {'name': name, 'qual': (oi[0] + '.' + name) if oi else name, 'member': True, 'obj': oi}

    def member_call(self, i, scope):
        f = self.I(i)
        j = i - 1
        chain = []
        while self.P(j) in DOTS and self.ty(j - 1) == 'id':
            chain.insert(0, self.I(j - 1))
            j -= 2
        if len(chain) == 1:
            self.param_call(chain[0], scope, f)
        if f == 'setAttribute' and self.S(i + 2) == 'src' and self.P(i + 3) == ',' and self.S(i + 4) is not None:
            self.frame_src(self.S(i + 4), i)
        if f == 'getElementById' and self.S(i + 2) is not None:
            self.el_site(i, i - 2 * len(chain), self.S(i + 2), scope)
            return
        if f == 'querySelector' and self.S(i + 2) is not None and re.fullmatch(r'#[\w-]+', self.S(i + 2)):
            self.el_site(i, i - 2 * len(chain), self.S(i + 2)[1:], scope)
            return
        self.site('mcall', f, tuple(chain), scope, self.line(i))

    def frame_src(self, val, i):
        src = re.split(r'[?#]', val)[0]
        if src.endswith(('.html', '.htm')) and '://' not in src and not src.startswith('//'):
            self.f.frames.append((src, self.line(i)))

    def el_site(self, i, start, eid, scope):
        self.site('el', eid, scope, self.line(i))
        if self.P(start - 1) == '=' and self.I(start - 2):
            scope.elbind[self.I(start - 2)] = eid

    def on_paren(self, i, scope):
        close = self.close_of.get(i)
        if close is not None and self.P(close + 1) == '=>':
            return close + 1
        if self.P(i - 1) == ']' and (i - 1) in self.open_of:
            ob = self.open_of[i - 1]
            base = self.I(ob - 1)
            inner = self.S(ob + 1) if ob + 2 == i - 1 else None
            if base and self.P(ob - 2) not in DOTS:
                if inner is not None and inner.isidentifier():
                    self.site('mcall', inner, (base,), scope, self.line(i))
                elif inner is None:
                    self.site('dyn', base, scope, self.line(i))
        return None

    def on_brace(self, i, scope):
        if (self.I(i + 1) == 'action' or self.S(i + 1) == 'action') and self.P(i + 2) == ':' \
                and self.S(i + 3) is not None and (self.P(i - 1) in ('(', ',', '=') or self.I(i - 1) == 'return'):
            self.site('endpoint', self.S(i + 3), scope, self.line(i))

    def on_str(self, i, scope):
        val = self.toks[i][1]
        if '<iframe' in val or '<frame' in val:
            for m in FRAME_RE.finditer(val):
                self.frame_src(m.group(1) or m.group(2), i)
        if 'on' not in val:
            return
        for m in TEXT_HANDLER_RE.finditer(val):
            self.site('thandler', m.group(1), scope, self.line(i) + val.count('\n', 0, m.start()))

    def func_form(self, r):
        r2 = r + 1 if self.I(r) == 'async' else r
        if self.I(r2) == 'function':
            return 'function', r2
        if self.P(r2) == '(' and r2 in self.close_of and self.P(self.close_of[r2] + 1) == '=>':
            return 'arrow', r2
        if self.ty(r2) == 'id' and self.P(r2 + 1) == '=>':
            return 'arrow', r2
        return None, r

    def on_assign(self, i, scope):
        if self.ty(i - 1) != 'id':
            return None
        chain = [self.I(i - 1)]
        j = i - 1
        while self.P(j - 1) in DOTS and self.ty(j - 2) == 'id':
            chain.insert(0, self.I(j - 2))
            j -= 2
        based = self.P(j - 1) in DOTS            # expression base such as $('x').onclick
        name = chain[-1]
        dotted = self.P(i - 2) in DOTS
        r = i + 1
        if name == 'src' and dotted and self.S(r) is not None:
            self.frame_src(self.S(r), i)
        if self.P(r) == '{':
            self.objinfo[r] = (name, scope)
            self.scan_object(r, scope, name)
            return None
        form, fs = self.func_form(r)
        is_on = dotted and re.fullmatch(r'on[a-z]+', name) is not None
        if form is None:
            if is_on and self.ty(r) == 'id' and (self.P(r + 1) in (';', ')', '}', ',') or
                                                  self.line(r + 1) > self.line(r) or r + 1 >= self.n):
                self.handled.add(r)
                self.site('handles', self.resolve_target(i - 3, scope), ('id', self.I(r)), scope, self.line(i))
            return None
        if is_on:
            info = {'handler': True, 'target': self.resolve_target(i - 3, scope), 'ev': name}
        else:
            glob = len(chain) == 2 and chain[0] in WIN and not based
            member = (len(chain) > 1 or based) and not glob
            info = {'name': name, 'qual': '.'.join(chain[-2:]) if member and len(chain) > 1 else name,
                    'member': member, 'glob': glob,
                    'plain': len(chain) == 1 and not based and self.I(i - 2) not in ('const', 'let', 'var')}
            if member and len(chain) > 1:
                info['obj'] = (chain[-2], scope)
        return self.parse_function(fs, scope, form, info)

    def on_colon(self, i, scope):
        k = i - 1
        if self.ty(k) not in ('id', 'str') or self.P(k - 1) not in ('{', ',') or self.P(self.enc[i]) != '{':
            return None
        form, fs = self.func_form(i + 1)
        if form is None:
            return None
        key = self.toks[k][1]
        oi = self.objinfo.get(self.enc[i])
        info = {'name': key, 'qual': (oi[0] + '.' + key) if oi else key, 'member': True, 'obj': oi}
        return self.parse_function(fs, scope, form, info)

    def on_arrow(self, i, scope):
        if self.P(i - 1) == ')' and (i - 1) in self.open_of:
            fs = self.open_of[i - 1]
        elif self.ty(i - 1) == 'id':
            fs = i - 1
        else:
            return None
        return self.parse_function(fs, scope, 'arrow', self.cb_info(fs, scope))

    def cb_info(self, fs, scope):
        if self.P(fs - 1) == ',' and self.S(fs - 2) is not None and self.P(fs - 3) == '(' and \
                self.I(fs - 4) == 'addEventListener' and self.P(fs - 5) in DOTS:
            return {'handler': True, 'target': self.resolve_target(fs - 6, scope), 'ev': self.S(fs - 2)}
        return None

    def resolve_target(self, k, scope):
        if k < 0:
            return None
        if self.P(k) == ')' and k in self.open_of:
            o = self.open_of[k]
            callee, arg = self.I(o - 1), self.S(o + 1)
            if arg is not None and o + 2 == k:
                if callee in self.f.aliases or callee == 'getElementById':
                    return ('el', arg)
                if callee == 'querySelector' and re.fullmatch(r'#[\w-]+', arg):
                    return ('el', arg[1:])
            return None
        if self.ty(k) == 'id':
            nm = self.I(k)
            s = scope
            while s is not None:
                if nm in s.elbind:
                    return ('el', s.elbind[nm])
                s = s.parent
            return ('lbl', nm)
        return None

    def on_class(self, i, scope):
        name = self.I(i + 1)
        if not name or name in KW:
            return i + 1
        j = i + 2
        while j < self.n and self.P(j) != '{':
            j = self.close_of[j] + 1 if self.P(j) in ('(', '[') and j in self.close_of else j + 1
        if j >= self.n or j not in self.close_of:
            return i + 1
        self.objinfo[j] = (name, scope)
        d = Def(name, name, 'function', self.f.rel, self.line(i), self.line(self.close_of[j]),
                'class ' + name, scope, False, False)
        scope.defs[name].append(d)
        self.f.defs.append(d)
        return i + 1

    def scan_object(self, brace, scope, objname, exports_only=False):
        end = self.close_of.get(brace)
        if end is None:
            return
        k = brace + 1
        while k < end:
            if self.ty(k) in ('id', 'str'):
                key = self.toks[k][1]
                nx = self.P(k + 1)
                target = None
                if nx == ':' and self.ty(k + 2) == 'id' and (self.P(k + 3) in (',', '}') or k + 3 == end):
                    target = ('name', self.I(k + 2), scope)
                elif (nx in (',', '}') or k + 1 == end) and self.ty(k) == 'id':
                    target = ('name', key, scope)
                if target:
                    self.f.modules[objname][key] = target
                    if not exports_only:
                        scope.tables[objname].append(target)
            j = k
            while j < end:
                if self.P(j) in ('(', '[', '{') and j in self.close_of:
                    j = self.close_of[j] + 1
                    continue
                if self.P(j) == ',':
                    break
                j += 1
            k = j + 1

    def expr_end(self, b):
        k = b
        while k < self.n:
            p = self.P(k)
            if p in ('(', '[', '{') and k in self.close_of:
                k = self.close_of[k] + 1
                continue
            if p in (',', ';', ')', ']', '}'):
                break
            if k > b and self.ty(k) == 'id' and self.toks[k][1] in STMT_KW and self.line(k) > self.line(k - 1):
                break
            k += 1
        return k

    def sig_of(self, name, popen):
        if popen is None or popen not in self.close_of:
            return name + '()'
        a, b = self.toks[popen][2], self.toks[self.close_of[popen]][2]
        return (name + ' '.join(self.src[a:b + 1].split()))[:90]

    def parse_function(self, fs, scope, form, info):
        popen = None
        if form == 'function':
            j = fs + 1
            if self.P(j) == '*':
                j += 1
            nm = None
            if self.ty(j) == 'id' and self.P(j + 1) == '(':
                nm = self.I(j)
                j += 1
            if self.P(j) != '(' or j not in self.close_of:
                return fs + 1
            popen = j
            if info is None and nm:
                info = {'name': nm, 'qual': nm, 'member': False}
        elif form == 'method':
            popen = fs + 1
        if form in ('function', 'method'):
            k = self.close_of[popen] + 1
            if self.P(k) != '{' or k not in self.close_of:
                return fs + 1
            blo, bhi, end, block = k + 1, self.close_of[k], self.close_of[k] + 1, True
        else:
            if self.P(fs) == '(':
                popen = fs
                ar = self.close_of[fs] + 1
            else:
                ar = fs + 1
            b = ar + 1
            if self.P(b) == '{' and b in self.close_of:
                blo, bhi, end, block = b + 1, self.close_of[b], self.close_of[b] + 1, True
            else:
                blo, bhi, block = b, self.expr_end(b), False
                end = bhi
        line = self.line(fs)
        endline = self.line(bhi if block else max(bhi - 1, 0))
        iife = None
        modname = None
        if info is None and block:
            if (self.P(end) == ')' and self.P(end + 1) == '(') or self.P(end) == '(':
                iife = True
                if self.P(fs - 1) == '(' and self.P(fs - 2) == '=' and self.ty(fs - 3) == 'id':
                    modname = self.I(fs - 3)
                elif self.P(fs - 1) == '=' and self.ty(fs - 2) == 'id':
                    modname = self.I(fs - 2)
        if info:
            label = info.get('name') or 'handler'
            sc = Scope('function', scope, label)
        elif iife:
            sc = Scope('iife', scope, modname or 'iife%d' % line)
            sc.modname = modname
        else:
            sc = Scope('callback', scope, 'cb%d' % line)
        # parameters
        if popen is not None:
            pidx = 0
            for k in range(popen + 1, self.close_of.get(popen, popen)):
                if self.P(k) == ',' and self.enc[k] == popen:
                    pidx += 1
                if self.ty(k) == 'id' and (self.P(k - 1) in ('(', ',', '...')) and self.enc[k] == popen:
                    sc.binders.add(self.I(k))
                    sc.params.setdefault(self.I(k), (pidx, None))
                elif self.ty(k) == 'id' and self.enc[k] > popen and self.P(self.enc[k]) in ('{', '[') and (
                        (self.P(k - 1) in ('{', '[', ',', '...') and self.P(k + 1) in (',', '}', ']', '=')) or
                        self.P(k - 1) == ':'):
                    sc.binders.add(self.I(k))        # destructured parameter such as {onRender}
                    if self.P(self.enc[k]) == '{' and self.enc[self.enc[k]] == popen:
                        key = self.I(k - 2) if self.P(k - 1) == ':' else self.I(k)
                        if key:
                            sc.params.setdefault(self.I(k), (pidx, key))
        elif form == 'arrow':
            sc.binders.add(self.I(fs))
            sc.params.setdefault(self.I(fs), (0, None))
        if info:
            if info.get('handler'):
                tgt = info.get('target')
                lbl = tgt[1] if tgt else 'handler'
                name = qual = '%s.%s' % (lbl, info['ev'])
                d = Def(name, qual, 'function', self.f.rel, line, endline, name + '()', scope, True, False)
                self.site('handles', tgt, ('def', d), scope, line)
            else:
                name, qual = info['name'], info['qual']
                member = info.get('member', False)
                d = Def(name, qual, 'method' if member else 'function', self.f.rel, line, endline,
                        self.sig_of(name, popen), scope, member, bool(info.get('glob')))
                if info.get('glob'):
                    self.f.globdefs.append(d)
                elif not member:
                    ds = scope
                    if info.get('plain'):            # assignment to a variable declared in an outer scope
                        s2 = scope
                        while s2 is not None and name not in s2.binders and name not in s2.defs:
                            s2 = s2.parent
                        ds = s2 or scope
                    d.scope = ds
                    ds.defs[name].append(d)
                oi = info.get('obj')
                if oi:
                    self.f.modules[oi[0]][name] = ('def', d)
                    oi[1].tables[oi[0]].append(('def', d))
            self.f.defs.append(d)
            self.def_at[fs] = d
            if form == 'function' and block and ((self.P(end) == ')' and self.P(end + 1) == '(') or self.P(end) == '('):
                d.iife = True                        # named function that invokes itself
            sc.node = d
            if form != 'method' and not info.get('handler') and bhi - blo < 40 and (
                    popen is None or sum(1 for k in range(popen + 1, self.close_of[popen]) if self.ty(k) == 'id') == 1):
                if any(self.I(k) == 'getElementById' for k in range(blo, bhi)):
                    self.f.aliases.add(info['name'])
        if self.depth >= MAX_DEPTH:              # do not descend further: the function and what surrounds it are kept
            if self.f.deep is None:
                self.f.deep = self.line(fs)
            return end
        self.depth += 1
        self.walk(blo, bhi, sc)
        self.depth -= 1
        return end


# ---------------------------------------------------------------- HTML
# One left-to-right scan: a script, a comment (even an unterminated one) or a plain tag with its quoted attributes,
# so that a `<!--` inside an attribute value is not read as a comment.
TAG_ANY = r'''<[a-zA-Z][\w-]*(?:[^>"']|"[^"]*"|'[^']*')*>'''
SCRIPT_RE = re.compile(r'<script\b([^>]*)>(.*?)</script\s*>|<!--(?:.*?-->|.*\Z)|' + TAG_ANY, re.S | re.I)
BLANK_RE = re.compile(r'<script\b.*?</script\s*>|<style\b.*?</style\s*>|<!--(?:.*?-->|.*\Z)|(' + TAG_ANY + ')', re.S | re.I)
TAG_RE = re.compile(r'<([a-zA-Z][\w-]*)((?:[^>"\']|"[^"]*"|\'[^\']*\')*)>')
ATTR_RE = re.compile(r'([\w:.-]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\')')
JS_TYPES = ('', 'module', 'text/javascript', 'application/javascript')


class BlockError(Exception):
    def __init__(self, block, line):
        Exception.__init__(self, block, line)
        self.block, self.line = block, line


def blank(m):
    if m.group(1):                                   # plain tag: kept as is
        return m.group()
    return re.sub(r'[^\n]', ' ', m.group())


def parse_html(fi, text, fileset, skip=()):
    """Fills fi: inline script blocks are parsed in the page scope, plus elements, loads and attribute handlers.
    skip: block numbers to bypass (they failed to parse earlier); a failing block raises BlockError with its number."""
    dirn = posixpath.dirname(fi.rel)
    for bi, m in enumerate(SCRIPT_RE.finditer(text)):
        if m.group(2) is None:                      # comment or plain tag
            continue
        attrs = {a: (b or c) for a, b, c in ATTR_RE.findall(m.group(1))}
        line = text.count('\n', 0, m.start()) + 1
        if 'src' in attrs:
            src = re.split(r'[?#]', attrs['src'])[0]
            if '://' in src or src.startswith('//'):
                continue
            path = posixpath.normpath(src.lstrip('/') if src.startswith('/') else posixpath.join(dirn, src))
            if path in fileset:
                fi.loads.append((path, line))
        elif attrs.get('type', '').lower() in JS_TYPES:
            if bi in skip:
                continue
            body_line = text.count('\n', 0, m.start(2)) + 1
            try:
                Parser(fi, m.group(2), body_line).run()
            except (DepthError, RecursionError):
                raise BlockError(bi, body_line)
    markup = BLANK_RE.sub(blank, text)
    page_handlers = []
    for m in TAG_RE.finditer(markup):
        attrs = {a.lower(): (b or c) for a, b, c in ATTR_RE.findall(m.group(2))}
        line = markup.count('\n', 0, m.start()) + 1
        if attrs.get('id'):
            fi.elements.append((attrs['id'], line))
        if m.group(1).lower() in ('iframe', 'frame') and attrs.get('src'):
            src = re.split(r'[?#]', attrs['src'])[0]
            if src.endswith(('.html', '.htm')) and '://' not in src and not src.startswith('//'):
                fi.frames.append((src, line))
        for a, v in attrs.items():
            if a.startswith('on') and len(a) > 2:
                page_handlers.append((attrs.get('id'), line, v))
    return page_handlers


# ---------------------------------------------------------------- Project
def collect_files(repo):
    out = []
    for root, dirs, names in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if not d.startswith('.') and d not in SKIP_DIRS)
        py_ok = not PY_SKIP_DIRS.intersection(os.path.relpath(root, repo).replace(os.sep, '/').split('/'))
        for nm in sorted(names):
            if '.min.' in nm or nm.startswith('.'):
                continue
            if nm.endswith(('.html', '.htm', '.js', '.mjs')) or (py_ok and nm.endswith('.py')):
                out.append(posixpath.normpath(os.path.relpath(os.path.join(root, nm), repo).replace(os.sep, '/')))
    return out


class Project:
    def __init__(self, repo):
        self.repo = repo
        rels = collect_files(repo)
        self.pyfiles = [r for r in rels if r.endswith('.py')]
        rels = [r for r in rels if not r.endswith('.py')]
        fileset = set(rels)
        self.stats = defaultdict(int)
        self.files = {}
        self.page_handlers = {}
        for rel in rels:
            with open(os.path.join(repo, rel), encoding='utf-8', errors='replace') as fh:
                text = fh.read()
            is_html = rel.endswith(('.html', '.htm'))
            fi = FileInfo(rel, is_html)
            if is_html:
                skip = set()
                while True:                             # a block that exceeds the nesting limit is skipped on its own and the page is re-parsed cleanly
                    try:
                        self.page_handlers[rel] = parse_html(fi, text, fileset, skip)
                        break
                    except BlockError as ex:
                        self.parse_fail(rel, ex.line)
                        skip.add(ex.block)
                        fi = FileInfo(rel, is_html)
            else:
                try:
                    Parser(fi, text, 1).run()
                except (DepthError, RecursionError) as ex:  # safety net: recursion outside parse_function
                    self.parse_fail(rel, getattr(ex, 'line', None) or 1)
                    fi = FileInfo(rel, is_html)         # only the file node remains
            if fi.deep is not None:
                self.parse_fail(rel, fi.deep)
            self.files[rel] = fi
        for fi in self.files.values():
            for d in fi.defs:
                fi.by_name[d.name].append(d)
        self._pagesets = {}
        self._hosts = None

    def parse_fail(self, rel, line):
        self.stats['errors'] += 1
        print('rawabit: %s:%d nesting deeper than %d levels, skipping this part' % (rel, line, MAX_DEPTH), file=sys.stderr)

    def pageset(self, fi):
        if fi.rel in self._pagesets:
            return self._pagesets[fi.rel]
        if fi.is_html:
            rels = [fi.rel] + [r for r, _ in fi.loads]
        else:
            rels = [fi.rel]
            for p in self.files.values():
                if p.is_html and any(r == fi.rel for r, _ in p.loads):
                    rels += [p.rel] + [r for r, _ in p.loads]
        seen, out = set(), []
        for r in rels:
            if r not in seen:
                seen.add(r)
                out.append(self.files[r])
        self._pagesets[fi.rel] = out
        return out

    def universe(self, fi, name):
        out = []
        for g in self.pageset(fi):
            out += [d for d in g.scope.defs.get(name, [])]
            out += [d for d in g.globdefs if d.name == name]
        return out

    def lex(self, name, scope):
        s = scope
        while s is not None:
            if name in s.defs:
                return s.defs[name]
            if name in s.binders:
                return []
            s = s.parent
        return None

    def bare(self, fi, name, scope):
        r = self.lex(name, scope)
        if r is None:
            r = self.universe(fi, name)
        return r

    def build(self):
        nodes, edges = {}, []
        # function identifiers
        groups = defaultdict(list)
        for fi in self.files.values():
            for d in fi.defs:
                groups[(fi.rel, d.qual)].append(d)
        for (rel, qual), ds in groups.items():
            if len(ds) == 1:
                ds[0].id = '%s#%s' % (rel, qual)
                continue
            for d in ds:
                lab = d.scope.label if d.scope.kind != 'file' else ''
                d.id = '%s#%s@%s' % (rel, qual, lab) if lab else '%s#%s' % (rel, qual)
            cnt = defaultdict(int)
            for d in ds:
                cnt[d.id] += 1
            for d in ds:
                if cnt[d.id] > 1:
                    d.id += ':%d' % d.line
        for fi in self.files.values():
            nodes[fi.rel] = {'id': fi.rel, 'kind': 'page' if fi.is_html else 'file', 'file': fi.rel,
                             'line': 1, 'end': 1, 'sig': '', 'name': fi.rel}
            for d in fi.defs:
                nodes[d.id] = {'id': d.id, 'kind': d.kind, 'file': d.file, 'line': d.line, 'end': d.end,
                               'sig': d.sig, 'name': d.qual}
        els = {}
        for fi in self.files.values():
            for eid, line in fi.elements:
                nid = '%s#%s' % (fi.rel, eid)
                if nid in nodes:
                    nid += '@el'
                if nid in nodes:
                    continue
                nodes[nid] = {'id': nid, 'kind': 'element', 'file': fi.rel, 'line': line, 'end': line,
                              'sig': '', 'name': eid}
                els[(fi.rel, eid)] = nid

        def add(src, dst, kind, conf, fi, line):
            edges.append({'src': src, 'dst': dst, 'kind': kind, 'conf': conf, 'file': fi.rel, 'line': line})

        def conf_of(n):
            return 'EXTRACTED' if n == 1 else 'INFERRED'

        def src_of(scope, fi):
            s = scope
            while s is not None:
                if s.node is not None:
                    return s.node.id
                s = s.parent
            return fi.rel

        def find_els(fi, eid):
            return [els[(g.rel, eid)] for g in self.pageset(fi) if (g.rel, eid) in els]

        def modtargets(files, mod, key):
            out = []
            for g in files:
                t = g.modules.get(mod, {}).get(key)
                if t is None:
                    continue
                if t[0] == 'def':
                    out.append(t[1])
                else:
                    out += self.lex(t[1], t[2]) or []
            return out

        allfiles = list(self.files.values())
        for fi in allfiles:
            for d in fi.defs:
                add(fi.rel, d.id, 'defines', 'EXTRACTED', fi, d.line)
            for rel, line in fi.loads:
                add(fi.rel, rel, 'loads', 'EXTRACTED', fi, line)
            for rec in fi.sites:
                k = rec[0]
                if k == 'call':
                    _, name, scope, line = rec
                    ds = self.bare(fi, name, scope)
                    for d in ds:
                        add(src_of(scope, fi), d.id, 'calls', conf_of(len(ds)), fi, line)
                elif k == 'ref':
                    _, name, scope, line = rec
                    ds = self.bare(fi, name, scope)
                    s = src_of(scope, fi)
                    for d in ds:
                        if d.id != s:
                            add(s, d.id, 'references', conf_of(len(ds)), fi, line)
                elif k == 'mcall':
                    self.member_edges(fi, rec, add, src_of, conf_of, modtargets, allfiles)
                elif k == 'el':
                    _, eid, scope, line = rec
                    es = find_els(fi, eid)
                    for e in es:
                        add(src_of(scope, fi), e, 'references', conf_of(len(es)), fi, line)
                    if not es:
                        self.stats['unresolved_element'] += 1
                elif k == 'endpoint':
                    _, act, scope, line = rec
                    nid = 'endpoint:' + act
                    if nid not in nodes:
                        nodes[nid] = {'id': nid, 'kind': 'endpoint', 'file': fi.rel, 'line': line,
                                      'end': line, 'sig': '', 'name': nid}
                    add(src_of(scope, fi), nid, 'calls_server', 'EXTRACTED', fi, line)
                elif k == 'dyn':
                    _, base, scope, line = rec
                    s, tabs = scope, None
                    while s is not None and tabs is None:
                        tabs = s.tables.get(base)
                        s = s.parent
                    if not tabs:
                        self.stats['unresolved_dynamic'] += 1
                        continue
                    seen = set()
                    for t in tabs:
                        ds = [t[1]] if t[0] == 'def' else (self.lex(t[1], t[2]) or [])
                        for d in ds:
                            if d.id not in seen:
                                seen.add(d.id)
                                add(src_of(scope, fi), d.id, 'calls', 'AMBIGUOUS', fi, line)
                elif k == 'pcall':
                    _, name, args, scope, line = rec
                    ds = self.bare(fi, name, scope)
                    if len(ds) != 1 or not ds[0].pcalls:  # the receiver must resolve to a single definition
                        continue
                    d = ds[0]
                    for idx, key in sorted(d.pcalls, key=lambda t: (t[0], t[1] or '')):
                        a = args[idx] if idx < len(args) else ('x',)
                        if key is not None:
                            a = a[1].get(key, ('x',)) if a[0] == 'obj' else ('x',)
                        if a[0] == 'id':
                            ts = self.bare(fi, a[1], scope)
                        elif a[0] == 'def' and a[1] is not None:
                            ts = [a[1]]
                        else:
                            ts = []
                        for t in ts:
                            if t.id != d.id:
                                add(d.id, t.id, 'calls_param', 'INFERRED', fi, line)
                elif k == 'thandler':
                    _, name, scope, line = rec
                    for d in self.bare(fi, name, scope):
                        add(src_of(scope, fi), d.id, 'handles', 'AMBIGUOUS', fi, line)
                elif k == 'handles':
                    _, tgt, dst, scope, line = rec
                    if dst[0] == 'def':
                        dds, cf = [dst[1]], 'EXTRACTED'
                    else:
                        dds = self.bare(fi, dst[1], scope)
                        cf = conf_of(len(dds))
                    if tgt and tgt[0] == 'el':
                        srcs = find_els(fi, tgt[1]) or [src_of(scope, fi)]
                        if len(srcs) > 1:
                            cf = 'INFERRED'
                    else:
                        srcs = [src_of(scope, fi)]       # the function that registered the handler
                    for sn in srcs:
                        for d in dds:
                            add(sn, d.id, 'handles', cf, fi, line)
        # attribute handlers in HTML
        for rel, hs in self.page_handlers.items():
            fi = self.files[rel]
            for eid, line, code in hs:
                src = els.get((rel, eid)) if eid else None
                toks = tokenize(code)
                for k, (t, v, _) in enumerate(toks):
                    if t == 'id' and v not in KW and k + 1 < len(toks) and toks[k + 1][1] == '(' \
                            and not (k and toks[k - 1][1] in DOTS):
                        ds = self.bare(fi, v, fi.scope)
                        for d in ds:
                            add(src or rel, d.id, 'handles', conf_of(len(ds)), fi, line)
        if self.pyfiles:
            PyReader(self.repo, self.pyfiles, self.stats).build(nodes, edges)
        seen, uniq = set(), []
        for e in edges:
            key = (e['src'], e['dst'], e['kind'], e['file'], e['line'])
            if key not in seen and e['dst'] in nodes and e['src'] in nodes:
                seen.add(key)
                uniq.append(e)
        uniq.sort(key=lambda e: (e['file'], e['line'], e['src'], e['dst'], e['kind']))
        modules = defaultdict(set)
        for fi in allfiles:
            for mod, tab in fi.modules.items():
                for key, t in tab.items():
                    for d in ([t[1]] if t[0] == 'def' else (self.lex(t[1], t[2]) or [])):
                        modules['%s.%s' % (mod, key)].add(d.id)
        modules = {k: sorted(v) for k, v in sorted(modules.items())}
        meta = {'files': len(self.files), 'nodes': len(nodes), 'edges': len(uniq),
                'unresolved_dynamic': self.stats['unresolved_dynamic'],
                'unresolved_element': self.stats['unresolved_element']}
        for key in ('errors', 'unresolved_cross_frame'):
            if self.stats[key]:
                meta[key] = self.stats[key]
        self.not_dead = set(d.id for fi in allfiles for d in fi.defs if d.iife or d.glob)
        self.not_dead.update(i for ids in modules.values() for i in ids)
        if self.pyfiles:
            meta['files'] += len(self.pyfiles)
            meta['py_files'] = len(self.pyfiles)
            meta['parse_errors'] = self.stats['parse_errors']
        for key in ('conf', 'kind'):
            c = defaultdict(int)
            for e in uniq:
                c[e[key]] += 1
            meta['by_' + key] = dict(sorted(c.items()))
        return {'version': 1, 'meta': meta, 'nodes': sorted(nodes.values(), key=lambda n: n['id']), 'edges': uniq,
                'modules': modules}

    def frame_hosts(self, fi, top):
        """Pages that embed page fi in an iframe (parent), or the roots of that chain (top)."""
        if self._hosts is None:
            self._hosts = defaultdict(set)
            for p in self.files.values():
                if not p.is_html:
                    continue
                for g in self.pageset(p):
                    base = posixpath.dirname(g.rel)
                    for src, _ in g.frames:
                        tgt = posixpath.normpath(src.lstrip('/') if src.startswith('/') else posixpath.join(base, src))
                        if tgt in self.files and self.files[tgt].is_html and tgt != p.rel:
                            self._hosts[tgt].add(p.rel)
        pages = [fi.rel] if fi.is_html else [p.rel for p in self.files.values()
                                             if p.is_html and any(r == fi.rel for r, _ in p.loads)]
        hosts = set()
        for pg in pages:
            hosts |= self._hosts.get(pg, set())
        if top:
            seen, frontier, roots = set(hosts), list(hosts), set()
            while frontier:
                h = frontier.pop()
                ups = self._hosts.get(h, set())
                if not ups:
                    roots.add(h)
                for u in ups - seen:
                    seen.add(u)
                    frontier.append(u)
            hosts = roots
        out = []
        for h in sorted(hosts):
            for g in self.pageset(self.files[h]):
                if g not in out:
                    out.append(g)
        return out

    def member_edges(self, fi, rec, add, src_of, conf_of, modtargets, allfiles):
        _, f, chain, scope, line = rec
        ps = self.pageset(fi)
        ch = list(chain)
        cross = False
        via_win = bool(ch) and ch[0] in WIN
        if via_win:
            ch = ch[1:]
            if not ch:
                ds = self.universe(fi, f)
                for d in ds:
                    add(src_of(scope, fi), d.id, 'calls', conf_of(len(ds)), fi, line)
                return
        if ch and ch[0] in ('parent', 'top') and (via_win or self.lex(ch[0], scope) is None):   # a local variable named parent/top is not a frame
            cross, top, ch = True, ch[0] == 'top', ch[1:]
        src = src_of(scope, fi)
        if cross:
            hostfiles = self.frame_hosts(fi, top)
            if not hostfiles:
                self.stats['unresolved_cross_frame'] += 1      # no known page embeds this one: no guessing
                return
            ds = modtargets(hostfiles, ch[-1], f) if ch else []
            if not ds:
                for g in hostfiles:
                    ds += g.scope.defs.get(f, []) + [d for d in g.globdefs if d.name == f]
            for d in ds:
                add(src, d.id, 'cross_frame', 'INFERRED', fi, line)
            return
        ds = modtargets(ps, ch[-1], f) if ch else []
        if ds:
            for d in ds:
                add(src, d.id, 'calls', conf_of(len(ds)), fi, line)
            return
        if f in BUILTIN_MEMBERS:
            return
        if ch and ch != ['this'] and (ch[0] in BUILTIN_OBJS or self.lex(ch[0], scope) == []):
            return                                  # built-in object or a variable the analyser does not track
        ds = fi.by_name.get(f, [])                  # inference within the same file only
        for d in ds:
            if d.member:
                add(src, d.id, 'calls', 'INFERRED', fi, line)


# ---------------------------------------------------------------- Python reader
PY_SKIP_DIRS = {'venv', 'env', 'site-packages'}


class PyScope:
    def __init__(self, kind, parent, node_id=None, qual=''):
        self.kind, self.parent, self.node_id, self.qual = kind, parent, node_id, qual
        self.defs = defaultdict(list)     # name -> [node id]
        self.imports = {}                 # name -> ('mod', rel) | ('sym', rel, name) | ('pkg', dotted) | ('ext',)
        self.locals = set()
        self.globals, self.nonlocals = set(), set()
        self.selfname = None              # name of the first parameter of a method
        self.cls = None                   # scope of the class that owns the method
        self.bases = []                   # base-class expressions of the class


def _target_names(t, out):
    if isinstance(t, ast.Name):
        out.add(t.id)
    elif isinstance(t, (ast.Tuple, ast.List)):
        for x in t.elts:
            _target_names(x, out)
    elif isinstance(t, ast.Starred):
        _target_names(t.value, out)


def _args_names(a):
    out = [x.arg for x in getattr(a, 'posonlyargs', []) + a.args + a.kwonlyargs]
    out += [x.arg for x in (a.vararg, a.kwarg) if x is not None]
    return out


def _dotted(e):
    parts = []
    while isinstance(e, ast.Attribute):
        parts.append(e.attr)
        e = e.value
    if not isinstance(e, ast.Name):
        return None
    parts.append(e.id)
    return '.'.join(reversed(parts))


class PyFile:
    def __init__(self, reader, rel, text):
        self.r, self.rel, self.text = reader, rel, text
        self.lines = text.splitlines()
        self.module = PyScope('module', None, rel)
        self.sites = []                   # (kind, name|base, attr, scope, line)
        self.scope_of = {}                # id(ast node) -> its inner scope
        self.defs = []                    # (qual, kind, node, scope)

    # ---------------- first pass: scopes, definitions and local names
    def collect(self, tree):
        self._body(tree.body, self.module)

    def _body(self, stmts, scope):
        for st in stmts:
            self._stmt(st, scope)

    def _def(self, node, scope, kind):
        qual = scope.qual + '.' + node.name if scope.qual else node.name
        scope.defs[node.name].append(None)          # filled with the identifier later
        idx = len(scope.defs[node.name]) - 1
        self.defs.append((qual, kind, node, scope, idx))
        for d in getattr(node, 'decorator_list', []):
            self._expr(d, scope)
        inner = PyScope('class' if kind == 'class' else 'function', scope, None, qual)
        self.scope_of[id(node)] = inner
        if kind == 'class':
            inner.bases = list(node.bases)
            for b in node.bases + [k.value for k in node.keywords]:
                self._expr(b, scope)
            self._body(node.body, inner)
        else:
            a = node.args
            for dflt in a.defaults + [x for x in a.kw_defaults if x is not None]:
                self._expr(dflt, scope)
            for x in getattr(a, 'posonlyargs', []) + a.args + a.kwonlyargs + [a.vararg, a.kwarg]:
                if x is not None and x.annotation is not None:
                    self._expr(x.annotation, scope)
            if node.returns is not None:
                self._expr(node.returns, scope)
            inner.locals.update(_args_names(a))
            if kind == 'method':
                pos = getattr(a, 'posonlyargs', []) + a.args
                static = any(_dotted(d) in ('staticmethod', 'builtins.staticmethod')
                             for d in node.decorator_list)
                if pos and not static:
                    inner.selfname = pos[0].arg
                inner.cls = scope
            self._body(node.body, inner)

    def _stmt(self, st, scope):
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._def(st, scope, 'method' if scope.kind == 'class' else 'function')
        elif isinstance(st, ast.ClassDef):
            self._def(st, scope, 'class')
        elif isinstance(st, ast.Global):
            scope.globals.update(st.names)
        elif isinstance(st, ast.Nonlocal):
            scope.nonlocals.update(st.names)
        elif isinstance(st, ast.Import):
            for a in st.names:
                if a.asname:
                    scope.imports[a.asname] = self.r.mod_ref(self.rel, a.name, 0)
                else:
                    head = a.name.split('.')[0]
                    scope.imports[head] = self.r.mod_ref(self.rel, head, 0) if head == a.name else ('pkg', head)
        elif isinstance(st, ast.ImportFrom):
            for a in st.names:
                if a.name == '*':
                    continue
                scope.imports[a.asname or a.name] = self.r.sym_ref(self.rel, st.module or '', st.level, a.name)
        else:
            for f, v in ast.iter_fields(st):
                if f in ('targets', 'target') and v is not None:
                    names = set()
                    for t in (v if isinstance(v, list) else [v]):
                        _target_names(t, names)
                        if not isinstance(t, ast.Name):
                            self._expr(t, scope)            # ws["A1"].font = ...: a read of ws
                    scope.locals.update(names)
                elif f == 'items' and isinstance(st, (ast.With, ast.AsyncWith)):
                    for it in v:
                        self._expr(it.context_expr, scope)
                        if it.optional_vars is not None:
                            n = set()
                            _target_names(it.optional_vars, n)
                            scope.locals.update(n)
                elif f == 'handlers':
                    for h in v:
                        if h.type is not None:
                            self._expr(h.type, scope)
                        if h.name:
                            scope.locals.add(h.name)
                        self._body(h.body, scope)
                elif isinstance(v, list) and v and isinstance(v[0], ast.stmt):
                    self._body(v, scope)
                elif isinstance(v, ast.expr):
                    self._expr(v, scope)
                elif isinstance(v, list):
                    for x in v:
                        if isinstance(x, ast.expr):
                            self._expr(x, scope)
                        elif isinstance(x, ast.match_case if hasattr(ast, 'match_case') else ()):
                            for pn in ast.walk(x.pattern):
                                for an in ('name', 'rest'):
                                    if isinstance(getattr(pn, an, None), str):
                                        scope.locals.add(getattr(pn, an))
                            if x.guard is not None:
                                self._expr(x.guard, scope)
                            self._body(x.body, scope)

    def _expr(self, e, scope):
        """Records the sites; lambda and comprehensions are scopes without a node."""
        if isinstance(e, ast.Lambda):
            inner = PyScope('lambda', scope)
            inner.locals.update(_args_names(e.args))
            for dflt in e.args.defaults + [x for x in e.args.kw_defaults if x is not None]:
                self._expr(dflt, scope)
            self._expr(e.body, inner)
            return
        if isinstance(e, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = PyScope('lambda', scope)
            for k, g in enumerate(e.generators):
                self._expr(g.iter, scope if k == 0 else inner)
                n = set()
                _target_names(g.target, n)
                inner.locals.update(n)
                for c in g.ifs:
                    self._expr(c, inner)
            for x in ([e.key, e.value] if isinstance(e, ast.DictComp) else [e.elt]):
                self._expr(x, inner)
            return
        if isinstance(e, ast.NamedExpr):
            s = scope
            while s.kind == 'lambda' and s.parent is not None:
                s = s.parent
            s.locals.add(e.target.id)
            self._expr(e.value, scope)
            return
        if isinstance(e, ast.Call):
            f = e.func
            if isinstance(f, ast.Name):
                self.sites.append(('call', f.id, None, scope, e.lineno))
            elif isinstance(f, ast.Attribute):
                self.sites.append(('mcall', _dotted(f.value), f.attr, scope, e.lineno))
                if _dotted(f.value) is None:
                    self._expr(f.value, scope)
            else:
                self._expr(f, scope)
            for a in e.args:
                self._expr(a, scope)
            for k in e.keywords:
                self._expr(k.value, scope)
            return
        if isinstance(e, ast.Name):
            if isinstance(e.ctx, ast.Load):
                self.sites.append(('ref', e.id, None, scope, e.lineno))
            return
        if isinstance(e, ast.Attribute):
            d = _dotted(e.value)
            if d is not None and isinstance(e.ctx, ast.Load):
                self.sites.append(('mref', d, e.attr, scope, e.lineno))
            else:
                self._expr(e.value, scope)
            return
        for child in ast.iter_child_nodes(e):
            if isinstance(child, ast.expr):
                self._expr(child, scope)
            elif isinstance(child, ast.comprehension):
                self._expr(child.iter, scope)
            elif isinstance(child, ast.keyword):
                self._expr(child.value, scope)


class PyReader:
    def __init__(self, repo, rels, stats):
        self.repo, self.rels, self.stats = repo, rels, stats
        self.relset = set(rels)
        self.files = {}

    # ---------------- resolving modules inside the repository
    def find_module(self, rel, dotted, level):
        parts = [p for p in dotted.split('.') if p]
        if level:
            base = posixpath.dirname(rel)
            for _ in range(level - 1):
                base = posixpath.dirname(base)
            bases = [base]
        else:
            bases = [posixpath.dirname(rel), '']
        for b in bases:
            p = posixpath.join(b, *parts) if parts else b
            for cand in (p + '.py', posixpath.join(p, '__init__.py')):
                cand = posixpath.normpath(cand)
                if cand in self.relset:
                    return cand
        return None

    def mod_ref(self, rel, dotted, level):
        m = self.find_module(rel, dotted, level)
        return ('mod', m) if m else ('ext',)

    def sym_ref(self, rel, dotted, level, name):
        sub = self.find_module(rel, (dotted + '.' + name) if dotted else name, level)
        if sub:
            return ('mod', sub)
        m = self.find_module(rel, dotted, level)
        return ('sym', m, name) if m else ('ext',)

    # ---------------- build
    def build(self, nodes, edges):
        for rel in self.rels:
            with open(os.path.join(self.repo, rel), encoding='utf-8', errors='replace') as fh:
                text = fh.read().lstrip('\ufeff')
            pf = PyFile(self, rel, text)
            self.files[rel] = pf
            nodes[rel] = {'id': rel, 'kind': 'module', 'file': rel, 'line': 1,
                          'end': max(1, len(pf.lines)), 'sig': '', 'name': rel}
            try:
                tree = ast.parse(text, filename=rel)
            except (SyntaxError, ValueError, RecursionError, MemoryError) as ex:
                self.stats['parse_errors'] += 1
                print('rawabit: could not parse %s (%s), keeping the module node only' % (rel, type(ex).__name__), file=sys.stderr)
                continue
            for st in tree.body:                    # each top-level statement on its own: one complex statement does not drop the file
                try:
                    pf._stmt(st, pf.module)
                except RecursionError:
                    self.stats['parse_errors'] += 1
                    print('rawabit: %s:%d nested too deeply, skipping the rest of this statement' % (rel, st.lineno), file=sys.stderr)
                    pf.defs = [d for d in pf.defs if id(d[2]) in pf.scope_of]
        for pf in self.files.values():
            cnt = defaultdict(int)
            for qual, *_ in pf.defs:
                cnt[qual] += 1
            for qual, kind, node, scope, idx in pf.defs:
                nid = '%s#%s' % (pf.rel, qual)
                if cnt[qual] > 1:
                    nid += ':%d' % node.lineno
                scope.defs[node.name][idx] = nid
                pf.scope_of[id(node)].node_id = nid
                hdr = pf.lines[node.lineno - 1].strip() if node.lineno <= len(pf.lines) else ''
                nodes[nid] = {'id': nid, 'kind': kind, 'file': pf.rel, 'line': node.lineno,
                              'end': getattr(node, 'end_lineno', node.lineno) or node.lineno,
                              'sig': hdr[:160], 'name': qual}
                edges.append({'src': pf.rel, 'dst': nid, 'kind': 'defines', 'conf': 'EXTRACTED',
                              'file': pf.rel, 'line': node.lineno})
        self.classes = {}
        for pf in self.files.values():
            for qual, kind, node, scope, idx in pf.defs:
                if kind == 'class':
                    self.classes[scope.defs[node.name][idx]] = (pf, pf.scope_of[id(node)])
        for pf in self.files.values():
            for kind, name, attr, scope, line in pf.sites:
                self.site_edges(pf, kind, name, attr, scope, line, edges)

    def resolve(self, pf, name, scope):
        """Returns ('defs', [ids]) or ('imp', ref) or None (local/builtin/external)."""
        s, first = scope, True
        while s is not None:
            if s.kind == 'class' and not first:
                s = s.parent
                continue
            if name in s.globals:
                s = pf.module
            if name in s.defs:
                return ('defs', list(s.defs[name]))
            if name in s.imports:
                return ('imp', s.imports[name])
            if name in s.locals and name not in s.nonlocals:
                return None
            first = False
            s = s.parent
        return None

    def mod_attr(self, modrel, attr, hops=0):
        pf = self.files.get(modrel)
        if pf is None or hops > 3:
            return []
        if attr in pf.module.defs:
            return list(pf.module.defs[attr])
        ref = pf.module.imports.get(attr)
        return self.ref_targets(ref, hops + 1) if ref else []

    def ref_targets(self, ref, hops=0):
        if ref[0] == 'sym':
            return self.mod_attr(ref[1], ref[2], hops)
        return [ref[1]] if ref[0] == 'mod' else []

    def class_member(self, cid, attr, seen=None):
        seen = seen or set()
        if cid in seen or cid not in self.classes:
            return []
        seen.add(cid)
        pf, cs = self.classes[cid]
        if attr in cs.defs:
            return list(cs.defs[attr])
        out = []
        for b in cs.bases:
            d = _dotted(b)
            for bid in (self.expr_targets(pf, d, cs.parent) if d else []):
                out += self.class_member(bid, attr, seen)
        return out

    def expr_targets(self, pf, dotted, scope):
        """Targets of a dotted expression such as C, mod.f or mod.C."""
        head, *rest = dotted.split('.')
        r = self.resolve(pf, head, scope)
        if r is None:
            return []
        if r[0] == 'defs':
            cur = r[1]
        elif r[1][0] == 'pkg':
            if not rest:
                return []
            for k in range(len(rest), -1, -1):
                m = self.find_module(pf.rel, '.'.join([head] + rest[:k]), 0)
                if m:
                    cur, rest = [m], rest[k:]
                    break
            else:
                return []
        else:
            cur = self.ref_targets(r[1])
        for a in rest:
            nxt = []
            for t in cur:
                if t in self.files:
                    nxt += self.mod_attr(t, a)
                elif t in self.classes:
                    nxt += self.class_member(t, a)
            cur = nxt
        return cur

    def site_edges(self, pf, kind, name, attr, scope, line, edges):
        s = scope
        while s is not None and s.node_id is None:
            s = s.parent
        src = s.node_id if s is not None else pf.rel
        conf = 'EXTRACTED'
        if kind in ('call', 'ref'):
            ds = self.expr_targets(pf, name, scope)
        elif name is None:
            return
        else:
            ds = []
            head = name.split('.')[0]
            m = scope
            while m is not None and m.selfname is None and m.kind != 'module':
                if name in m.locals:
                    m = None
                    break
                m = m.parent if m.kind in ('lambda', 'function') else None
            if m is not None and m.selfname and name == m.selfname and m.cls is not None \
                    and self.resolve(pf, head, scope) is None:
                cid = m.cls.node_id
                ds, conf = self.class_member(cid, attr), 'INFERRED'
            else:
                ds = self.expr_targets(pf, name + '.' + attr, scope)
        ds = [d for d in dict.fromkeys(ds) if d is not None and d not in self.files and (d != src or kind in ('call', 'mcall'))]
        if not ds:
            return
        if len(ds) > 1:
            conf = 'AMBIGUOUS'
        ek = 'calls' if kind in ('call', 'mcall') else 'references'
        for d in ds:
            edges.append({'src': src, 'dst': d, 'kind': ek, 'conf': conf, 'file': pf.rel, 'line': line})


def atomic_write(path, text):
    """Atomic write: a temp file in the same directory, then os.replace; no temp file is left behind on failure."""
    tmp = os.path.join(os.path.dirname(path), '.%s.%d.tmp' % (os.path.basename(path), os.getpid()))
    try:
        with open(tmp, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(text)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def fingerprints(repo):
    """(content fingerprint, build fingerprint): the first is the SHA-256 over the sorted paths and each file's content,
    the second also mixes in the source of this module.

    The tool must stay a single module: the build fingerprint hashes only this file, so code moved to another
    module would no longer invalidate cached output when it changes."""
    h = hashlib.sha256()
    for rel in sorted(collect_files(repo)):
        with open(os.path.join(repo, rel), 'rb') as fh:
            h.update(rel.encode('utf-8') + b'\0' + hashlib.sha256(fh.read()).hexdigest().encode() + b'\n')
    content = h.hexdigest()
    with open(os.path.abspath(__file__), 'rb') as fh:
        tool = hashlib.sha256(fh.read()).hexdigest()
    return content, hashlib.sha256((content + '\0' + tool).encode()).hexdigest()


def graph_text(graph):
    return ''.join([
        '{"version":1,\n"meta":%s,\n"nodes":[\n' % json.dumps(graph['meta'], ensure_ascii=False, sort_keys=True),
        ',\n'.join(json.dumps(n, ensure_ascii=False, sort_keys=True) for n in graph['nodes']),
        '\n],\n"edges":[\n',
        ',\n'.join(json.dumps(e, ensure_ascii=False, sort_keys=True) for e in graph['edges']),
        '\n],\n"modules":%s}\n' % json.dumps(graph['modules'], ensure_ascii=False, sort_keys=True)])


def build_command(repo, full=False, html=True):
    t0 = time.time()
    out_dir = os.path.join(repo, '.rawabit')
    fp_path = os.path.join(out_dir, 'fingerprint')
    html_path = os.path.join(out_dir, 'graph.html')
    content_fp, fp = fingerprints(repo)

    def outputs_fp():                                # outputs and the html mode are part of the fingerprint: a missing, edited or corrupt output forces a rebuild
        h = ['html' if html else 'no-html']
        for x in ('graph.json', 'CODE_MAP.md') + (('graph.html',) if html else ()):
            with open(os.path.join(out_dir, x), 'rb') as fh:
                h.append(hashlib.sha256(fh.read()).hexdigest())
        return '\n'.join(h)
    if not full:
        try:
            with open(fp_path, encoding='utf-8') as fh:
                old = fh.read().strip()
            cur = fp + '\n' + outputs_fp()
        except (OSError, UnicodeDecodeError):
            old, cur = '', None
        if old == cur and (html or not os.path.exists(html_path)):   # with --no-html a leftover graph.html forces a rebuild that deletes it
            print('up to date, parsed=0')
            return EXIT_OK
    proj = Project(repo)
    graph = proj.build()
    analyze(graph)                                   # sets community on function nodes before graph_text
    os.makedirs(out_dir, exist_ok=True)
    atomic_write(os.path.join(out_dir, 'graph.json'), graph_text(graph))
    atomic_write(os.path.join(out_dir, 'CODE_MAP.md'), code_map_md(graph, proj.not_dead, content_fp))
    if html:
        atomic_write(html_path, html_text(graph))
    elif os.path.exists(html_path):
        os.remove(html_path)                         # do not leave a stale visual map that looks current
    atomic_write(fp_path, fp + '\n' + outputs_fp() + '\n')   # written last: an interruption before this point means a full build next time
    m = graph['meta']
    print('built %d files, %d nodes, %d edges in %.2fs, parsed=%d' % (m['files'], m['nodes'], m['edges'],
                                                                     time.time() - t0, m['files']))
    print('conf=%s kinds=%s' % (json.dumps(m['by_conf']), json.dumps(m['by_kind'])))
    return EXIT_OK


# ---------------------------------------------------------------- Structure: communities and bridges
COPYRIGHT_LINE = 'Copyright (c) 2026 msellouh'     # first line of CODE_MAP.md and graph.html; change it here only
FUNC_KINDS = ('function', 'method')
THIN_COHESION, THIN_MIN = 0.5, 5


def flow_pairs(nodes, edges):
    """FLOW edges between two functions/methods, without self loops: (function nodes, undirected pairs weighted by edge count, outgoing neighbours)."""
    fs = set(i for i, n in nodes.items() if n['kind'] in FUNC_KINDS)
    w, out = defaultdict(int), defaultdict(set)
    for e in edges:
        a, b = e['src'], e['dst']
        if e['kind'] in FLOW and a != b and a in fs and b in fs:
            w[(a, b) if a < b else (b, a)] += 1
            out[a].add(b)
    return fs, w, out


def louvain(nodes, w):
    """Deterministic Louvain on an undirected weighted graph: nodes are visited in order (sorted by id), a move needs a gain > 1e-12,
    ties go to the smallest community number, and weights are integers so edge order does not matter. Returns the community number of each node, in the same order."""
    idx = {x: i for i, x in enumerate(nodes)}
    adj = [defaultdict(int) for _ in nodes]
    for (a, b), x in sorted(w.items()):
        adj[idx[a]][idx[b]] += x
        adj[idx[b]][idx[a]] += x
    member = list(range(len(nodes)))
    while True:
        n = len(adj)
        k = [sum(a.values()) for a in adj]
        m2 = sum(k)
        if not m2:
            break
        comm, tot, moved, improved = list(range(n)), k[:], False, True
        while improved:
            improved = False
            for i in range(n):
                ci, wto = comm[i], defaultdict(int)
                for j, x in adj[i].items():
                    if j != i:
                        wto[comm[j]] += x
                tot[ci] -= k[i]
                best, bg = ci, wto.get(ci, 0) - tot[ci] * k[i] / m2
                for c in sorted(wto):
                    gain = wto[c] - tot[c] * k[i] / m2
                    if gain > bg + 1e-12:
                        best, bg = c, gain
                tot[best] += k[i]
                if best != ci:
                    comm[i], improved, moved = best, True, True
        if not moved:
            break
        lab = {}
        for c in comm:
            lab.setdefault(c, len(lab))
        new = [defaultdict(int) for _ in lab]
        for i in range(n):
            for j, x in adj[i].items():
                new[lab[comm[i]]][lab[comm[j]]] += x
        member, adj = [lab[comm[m]] for m in member], new
    return member


def betweenness(fs, out):
    """Directed Brandes without weights, exact over all sources; neighbours are sorted so the result is deterministic."""
    nb = {v: sorted(out.get(v, ())) for v in fs}
    cb = dict.fromkeys(fs, 0.0)
    for s in sorted(fs):
        if not nb[s]:
            continue
        stack, pred, sig, dist, q = [], defaultdict(list), defaultdict(int), {s: 0}, deque([s])
        sig[s] = 1
        while q:
            v = q.popleft()
            stack.append(v)
            for x in nb[v]:
                if x not in dist:
                    dist[x] = dist[v] + 1
                    q.append(x)
                if dist[x] == dist[v] + 1:
                    sig[x] += sig[v]
                    pred[x].append(v)
        delta = defaultdict(float)
        while stack:
            x = stack.pop()
            for v in pred[x]:
                delta[v] += sig[v] / sig[x] * (1 + delta[x])
            if x != s:
                cb[x] += delta[x]
    return cb


def comm_table(nodes, w, out):
    """Describes communities from the community field: size, cohesion = internal / (internal + cut) over pairs,
    the dominant file and its share, members by internal degree, and the label (comm_labels)."""
    groups = defaultdict(list)
    for i in sorted(nodes):
        if nodes[i].get('community') is not None:
            groups[nodes[i]['community']].append(i)
    deg, inner, cut = defaultdict(int), defaultdict(int), defaultdict(int)
    for a, b in w:
        ca, cb = nodes[a].get('community'), nodes[b].get('community')
        if ca == cb:
            inner[ca] += 1
            deg[a] += 1
            deg[b] += 1
        else:
            cut[ca] += 1
            cut[cb] += 1
    res = {}
    for c, v in sorted(groups.items()):
        fc = defaultdict(int)
        for x in v:
            fc[nodes[x]['file']] += 1
        f = min(fc, key=lambda k: (-fc[k], k))
        top = sorted(v, key=lambda x: (-deg[x], x))
        t = inner[c] + cut[c]
        res[c] = {'n': c, 'size': len(v), 'label': '',
                  'cohesion': inner[c] / t if t else 1.0, 'file': f, 'share': fc[f] / len(v), 'members': top,
                  'deg': {x: deg[x] for x in v}}
    comm_labels(nodes, w, out, res)
    return res


def comm_labels(nodes, w, out, res):
    """Label = the two highest-ranked coordinator nodes. Helpers are excluded (nothing called inside the community, called from more than
    one other community, or among the top 10 neighbour counts with >= HUB); the rest are ranked by out-degree inside the community, then
    by internal degree. Duplicates are broken by dominant file, then a third node, then the community number, so no two communities share a label."""
    nb = defaultdict(set)
    for a, b in w:
        nb[a].add(b)
        nb[b].add(a)
    gods = set(sorted((x for x in nb if len(nb[x]) >= HUB), key=lambda x: (-len(nb[x]), x))[:10])
    used = set()
    for c, r in sorted(res.items()):
        cin = lambda x: [y for y in out.get(x, ()) if nodes[y].get('community') == c]
        callers = lambda x: set(nodes[y]['community'] for y in nb[x] if x in out.get(y, ()) and nodes[y].get('community') != c)
        key = lambda x: (-len(cin(x)), -r['deg'][x], x)
        ok = sorted((x for x in r['members'] if cin(x) and x not in gods and len(callers(x)) <= 1), key=key)
        rank = ok + sorted((x for x in r['members'] if x not in ok), key=key)   # fallback: a community made only of helpers
        names = [nodes[x]['name'] for x in rank]
        cands = [', '.join(names[:2]), '%s (%s)' % (', '.join(names[:2]), os.path.basename(r['file'])),
                 '%s (%s)' % (', '.join(names[:3]), os.path.basename(r['file']))]
        lab = next((x for x in cands if x not in used), '%s #%d' % (cands[-1], c))
        used.add(lab)
        r['label'] = lab


def analyze(graph):
    """Communities and bridges over the FLOW edges between functions. Sets community (numbered from 1 by size descending, then by smallest id,
    or null for isolated functions) on every function/method node and keeps the result in graph['_analysis'] (not written to graph.json)."""
    nodes = {n['id']: n for n in graph['nodes']}
    fs, w, out = flow_pairs(nodes, graph['edges'])
    linked = sorted(set(x for p in w for x in p))
    groups = defaultdict(list)
    for x, c in zip(linked, louvain(linked, w)):
        groups[c].append(x)
    ranked = sorted(groups.values(), key=lambda v: (-len(v), v[0]))
    num = {x: k + 1 for k, v in enumerate(ranked) for x in v}
    for i in fs:
        nodes[i]['community'] = num.get(i)
    info = {'comms': comm_table(nodes, w, out), 'isolated': len(fs) - len(linked), 'bc': betweenness(fs, out)}
    graph['_analysis'] = info
    return info


# ---------------------------------------------------------------- graph.html
HTML_TEMPLATE = r'''<!-- __COPYRIGHT__ -->
<!DOCTYPE html>
<html lang="en" dir="ltr"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src '__SCRIPT_HASH__'; style-src '__STYLE_HASH__'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>rawabit</title>
<style>
html,body{margin:0;height:100%}
body{display:flex;flex-direction:column;font:13px/1.45 system-ui,"Segoe UI",Tahoma,sans-serif;background:#f7f7f5;color:#1f2328}
#bar{display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center;padding:8px 12px;background:#fff;border-bottom:1px solid #ddd}
#bar b{font-size:14px}#bar label{white-space:nowrap}
#bar input[type=search]{width:220px;padding:4px 6px}#bar select{max-width:280px}
#main{flex:1;display:flex;min-height:0}
#cv{flex:1;min-width:0;cursor:grab;display:block}
#side{width:330px;overflow:auto;padding:10px 12px;background:#fff;border-inline-start:1px solid #ddd}
#side h3{margin:10px 0 4px;font-size:13px}#side .id{font-weight:600;word-break:break-all;direction:ltr}
#side button{display:block;width:100%;text-align:start;border:0;background:none;padding:2px 0;cursor:pointer;color:#0a5bd3;
direction:ltr;font:12px ui-monospace,monospace;word-break:break-all}
#side button:hover{text-decoration:underline}.muted{color:#666}
</style></head><body>
<div id="bar"><b>rawabit</b>
<input id="q" type="search" placeholder="Search by name...">
<select id="comm"></select>
<span id="kinds"></span>
<label><input id="unc" type="checkbox"> <span id="unclab"></span></label>
<span id="stat" class="muted"></span></div>
<div id="main"><canvas id="cv"></canvas><div id="side"></div></div>
<script type="application/json" id="data">__DATA__</script>
<script>
'use strict';
const D=JSON.parse(document.getElementById('data').textContent);
const N=D.n.length,E=D.e,cv=document.getElementById('cv'),ctx=cv.getContext('2d'),side=document.getElementById('side');
const X=new Float64Array(N),Y=new Float64Array(N),VX=new Float64Array(N),VY=new Float64Array(N),deg=new Int32Array(N);
const ins=Array.from({length:N},()=>[]),outs=Array.from({length:N},()=>[]);
for(let k=0;k<E.length;k++){const e=E[k];outs[e[0]].push(k);ins[e[1]].push(k);deg[e[0]]++;deg[e[1]]++;}
const label={};for(const c of D.c)label[c[0]]=c[1];
function color(c){return c?'hsl('+((c*137.508)%360).toFixed(1)+',62%,'+(c%2?46:58)+'%)':'#9a9a9a';}
// deterministic initial positions: community centres on a golden spiral, members around them at the golden angle by index
const slot={},cnt={};
for(let i=0;i<N;i++){const c=D.n[i][4];if(!(c in slot))slot[c]=Object.keys(slot).length;cnt[c]=(cnt[c]||0)+1;
 const j=slot[c],a=j*2.39996,r=90*Math.sqrt(j),m=cnt[c]-1,b=m*2.39996,s=7*Math.sqrt(m);
 X[i]=r*Math.cos(a)+s*Math.cos(b);Y[i]=r*Math.sin(a)+s*Math.sin(b);}
let tick=0,s=1,tx=0,ty=0,touched=false,sel=-1,fc=0,ek={},showUnc=false;
for(const k of D.k)ek[k]=true;
function nodeOn(i){return fc===0||(fc===-1?D.n[i][4]===0:D.n[i][4]===fc);}
function edgeOn(e){return ek[D.k[e[2]]]&&(showUnc||!e[3])&&nodeOn(e[0])&&nodeOn(e[1]);}
function step(){
 for(let i=0;i<N;i++)for(let j=i+1;j<N;j++){const dx=X[i]-X[j],dy=Y[i]-Y[j],q=dx*dx+dy*dy+0.01;if(q>90000)continue;
  const f=40/q;VX[i]+=dx*f;VY[i]+=dy*f;VX[j]-=dx*f;VY[j]-=dy*f;}
 for(const e of E){const a=e[0],b=e[1],dx=X[b]-X[a],dy=Y[b]-Y[a],k=D.n[a][4]&&D.n[a][4]===D.n[b][4]?0.012:0.0015;
  VX[a]+=dx*k;VY[a]+=dy*k;VX[b]-=dx*k;VY[b]-=dy*k;}
 for(let i=0;i<N;i++){VX[i]-=X[i]*0.0015;VY[i]-=Y[i]*0.0015;X[i]+=VX[i];Y[i]+=VY[i];VX[i]*=0.5;VY[i]*=0.5;}
 tick++;}
function fit(){let x0=1e9,x1=-1e9,y0=1e9,y1=-1e9,any=false;
 for(let i=0;i<N;i++)if(nodeOn(i)){any=true;x0=Math.min(x0,X[i]);x1=Math.max(x1,X[i]);y0=Math.min(y0,Y[i]);y1=Math.max(y1,Y[i]);}
 if(!any)return;const w=cv.clientWidth,h=cv.clientHeight;s=Math.min(w/(x1-x0+40),h/(y1-y0+40),4);
 tx=w/2-s*(x0+x1)/2;ty=h/2-s*(y0+y1)/2;}
function resize(){const r=window.devicePixelRatio||1;cv.width=cv.clientWidth*r;cv.height=cv.clientHeight*r;draw();}
function near(i){if(sel<0)return true;if(i===sel)return true;
 for(const k of outs[sel])if(E[k][1]===i)return true;for(const k of ins[sel])if(E[k][0]===i)return true;return false;}
function draw(){const r=window.devicePixelRatio||1;ctx.setTransform(r,0,0,r,0,0);ctx.clearRect(0,0,cv.clientWidth,cv.clientHeight);
 ctx.setTransform(r*s,0,0,r*s,r*tx,r*ty);ctx.lineWidth=0.6/s;
 ctx.strokeStyle=sel<0?'rgba(90,90,90,0.18)':'rgba(90,90,90,0.06)';ctx.beginPath();
 for(const e of E)if(edgeOn(e)){ctx.moveTo(X[e[0]],Y[e[0]]);ctx.lineTo(X[e[1]],Y[e[1]]);}ctx.stroke();
 if(sel>=0){ctx.lineWidth=1.4/s;ctx.strokeStyle='#d1242f';ctx.beginPath();
  for(const k of outs[sel].concat(ins[sel])){const e=E[k];if(edgeOn(e)){ctx.moveTo(X[e[0]],Y[e[0]]);ctx.lineTo(X[e[1]],Y[e[1]]);}}ctx.stroke();}
 for(let i=0;i<N;i++){if(!nodeOn(i))continue;const rad=(2+Math.sqrt(deg[i]))/Math.sqrt(s);
  ctx.globalAlpha=near(i)?1:0.15;ctx.fillStyle=color(D.n[i][4]);ctx.beginPath();ctx.arc(X[i],Y[i],rad,0,6.2832);ctx.fill();}
 ctx.globalAlpha=1;ctx.fillStyle='#1f2328';ctx.font=(11/s)+'px system-ui,sans-serif';ctx.direction='ltr';
 for(let i=0;i<N;i++)if(nodeOn(i)&&(i===sel||(sel>=0&&near(i))||(s>2.2&&sel<0)))ctx.fillText(D.n[i][1],X[i]+4/s,Y[i]-4/s);
 ctx.setTransform(1,0,0,1,0,0);if(tick>=300)updStat();}
function frame(){if(tick<300){for(let k=0;k<6&&tick<300;k++)step();if(!touched)fit();draw();requestAnimationFrame(frame);}
 else updStat();}
function updStat(){let n=0,m=0;for(let i=0;i<N;i++)if(nodeOn(i))n++;for(const e of E)if(edgeOn(e))m++;
 document.getElementById('stat').textContent=(n===N&&m===E.length?N+' functions | '+E.length+' edges':n+' / '+N+' functions | '+m+' / '+E.length+' edges');}
function el(t,txt,cls){const x=document.createElement(t);if(txt!==undefined)x.textContent=txt;if(cls)x.className=cls;return x;}
function nodeBtn(i,extra){const b=el('button',D.n[i][0]+(extra||''));b.onclick=()=>select(i,true);return b;}
function select(i,center){if(i>=0&&!nodeOn(i)){fc=0;cs.value='0';}sel=i;side.replaceChildren();
 if(i<0){side.append(el('p','Click a node or search by name to see its location and neighbours.','muted'));draw();return;}
 const n=D.n[i];side.append(el('div',n[0],'id'),el('div',n[2]+':'+n[3]+' | '+n[5],'muted'),
  el('div',n[4]?'Community '+n[4]+' | '+label[n[4]]:'Isolated (no community)','muted'));
 for(const [title,list,end] of [['Callers',ins[i],0],['Callees',outs[i],1]]){side.append(el('h3',title+' ('+list.length+')'));
  for(const k of list){const e=E[k];side.append(nodeBtn(e[end],' ['+D.k[e[2]]+(e[3]?' ?':'')+']'));}}
 if(center){touched=true;tx=cv.clientWidth/2-s*X[i];ty=cv.clientHeight/2-s*Y[i];}draw();}
// Filters
const cs=document.getElementById('comm');
for(const [v,t] of [[0,'All communities ('+D.c.length+')']].concat(D.c.map(c=>[c[0],c[0]+' | '+c[1]+' ('+c[2]+')'])).concat([[-1,'Isolated']])){
 const o=el('option',t);o.value=v;cs.append(o);}
cs.onchange=()=>{fc=+cs.value;if(sel>=0&&!nodeOn(sel))select(-1);fit();draw();};
const ks=document.getElementById('kinds');
for(const k of D.k){const l=el('label'),c=el('input');c.type='checkbox';c.checked=true;c.onchange=()=>{ek[k]=c.checked;draw();};
 l.append(c,' '+k);ks.append(l,' ');}
const unc=document.getElementById('unc');document.getElementById('unclab').textContent='Show unconfirmed ('+E.filter(e=>e[3]).length+')';
unc.onchange=()=>{showUnc=unc.checked;draw();};
// Search
const q=document.getElementById('q');
function matches(){const t=q.value.trim().toLowerCase();if(!t)return[];const r=[];
 for(let i=0;i<N&&r.length<30;i++)if(nodeOn(i)&&D.n[i][0].toLowerCase().includes(t))r.push(i);return r;}
q.oninput=()=>{const r=matches();if(!q.value.trim()){select(sel);return;}side.replaceChildren(el('h3','Results ('+r.length+(r.length===30?'+':'')+')'));
 for(const i of r)side.append(nodeBtn(i));};
q.onkeydown=ev=>{if(ev.key==='Enter'){const r=matches();if(r.length)select(r[0],true);}};
// Drag, zoom and click
let down=null;
cv.onmousedown=ev=>{down={x:ev.offsetX,y:ev.offsetY,tx,ty,moved:false};cv.style.cursor='grabbing';};
window.onmouseup=ev=>{if(down&&!down.moved&&ev.target===cv){let best=-1,bd=100;
  for(let i=0;i<N;i++){if(!nodeOn(i))continue;const dx=X[i]*s+tx-ev.offsetX,dy=Y[i]*s+ty-ev.offsetY,d=dx*dx+dy*dy;if(d<bd){bd=d;best=i;}}
  select(best,false);}down=null;cv.style.cursor='grab';};
cv.onmousemove=ev=>{if(!down)return;const dx=ev.offsetX-down.x,dy=ev.offsetY-down.y;if(Math.abs(dx)+Math.abs(dy)>3)down.moved=true;
 if(down.moved){touched=true;tx=down.tx+dx;ty=down.ty+dy;draw();}};
cv.addEventListener('wheel',ev=>{ev.preventDefault();touched=true;const f=Math.exp(-ev.deltaY*0.0015),ns=Math.min(40,Math.max(0.05,s*f));
 tx=ev.offsetX-(ev.offsetX-tx)*ns/s;ty=ev.offsetY-(ev.offsetY-ty)*ns/s;s=ns;draw();},{passive:false});
window.onresize=resize;resize();select(-1);frame();
</script></body></html>
'''


def html_text(graph):
    """A single deterministic page with no network access: function/method nodes and the FLOW edges between them, packed into arrays and indexes.
    The data sits in <script type="application/json"> with every `<` turned into \\u003c so it cannot break the parser; all text is inserted via textContent."""
    info = graph.get('_analysis') or analyze(graph)
    fn = sorted((n for n in graph['nodes'] if n['kind'] in FUNC_KINDS), key=lambda n: n['id'])
    ix = {n['id']: k for k, n in enumerate(fn)}
    best = {}
    for e in graph['edges']:
        if e['kind'] in FLOW and e['src'] != e['dst'] and e['src'] in ix and e['dst'] in ix:
            key = (e['src'], e['dst'], e['kind'])
            if key not in best or CONF_RANK[e['conf']] < CONF_RANK[best[key]]:
                best[key] = e['conf']
    kinds = sorted(set(k for _, _, k in best))
    data = {'n': [[n['id'], n['name'], n['file'], n['line'], n.get('community') or 0, n['kind']] for n in fn],
            'e': [[ix[a], ix[b], kinds.index(k), int(best[(a, b, k)] != 'EXTRACTED')] for a, b, k in sorted(best)],
            'k': kinds,
            'c': [[c['n'], c['label'], c['size']] for c in info['comms'].values()]}
    blob = json.dumps(data, ensure_ascii=False, separators=(',', ':'), sort_keys=True).replace('<', '\\u003c')
    return csp_hashed(HTML_TEMPLATE).replace('__COPYRIGHT__', COPYRIGHT_LINE).replace('__DATA__', blob)


def csp_hashed(page):
    """CSP without 'unsafe-inline': a sha256 hash of the static <script> and <style> bodies, so an injected script or on* handler does not run.
    The application/json data block is never executed and needs no hash."""
    def h(tag):
        body = re.search(r'<%s>(.*?)</%s>' % (tag, tag), page, re.S).group(1)
        return 'sha256-' + base64.b64encode(hashlib.sha256(body.encode('utf-8')).digest()).decode('ascii')
    return page.replace('__SCRIPT_HASH__', h('script')).replace('__STYLE_HASH__', h('style'))


# ---------------------------------------------------------------- CODE_MAP.md
MD_BUDGET = 2000
CONF_SCORE = {'AMBIGUOUS': 3, 'INFERRED': 2, 'EXTRACTED': 1}
NOT_SYMBOL = ('file', 'page', 'module', 'element', 'endpoint')
DEAD_LIST_MAX = 30
HUB, LEAF = 5, 2


def plural(n, word):
    return word if n == 1 else word + 's'


def short(s, n=80):
    return s if len(s) <= n else s[:n - 3] + '...'


def code_map_md(graph, not_dead, content_fp):
    """Deterministic summary of the map (no timings): the same graph gives the same file, at most MD_BUDGET approximate tokens."""
    nodes = {n['id']: n for n in graph['nodes']}
    flow = [e for e in graph['edges'] if e['kind'] in FLOW]
    nb, inflow = defaultdict(set), defaultdict(int)
    nin, nout = defaultdict(set), defaultdict(set)
    for e in flow:
        inflow[e['dst']] += 1
        if e['src'] != e['dst']:
            nb[e['src']].add(e['dst'])
            nb[e['dst']].add(e['src'])
            nout[e['src']].add(e['dst'])
            nin[e['dst']].add(e['src'])

    def deg(i):
        return len(nb.get(i, ()))

    def at(e):
        return '%s:%d' % (e['file'], e['line'])

    info = graph.get('_analysis') or analyze(graph)
    m = graph['meta']
    tot = sum(m['by_conf'].values()) or 1
    out = ['<!-- %s -->' % COPYRIGHT_LINE, '# CODE_MAP', '', '## Summary',
           '- Files: %d, nodes: %d, edges: %d (FLOW: %d)' % (m['files'], m['nodes'], m['edges'], len(flow)),
           '- Confidence: ' + ', '.join('%s %.1f%%' % (c, 100.0 * m['by_conf'].get(c, 0) / tot)
                                     for c in ('EXTRACTED', 'INFERRED', 'AMBIGUOUS')),
           '- Content fingerprint: %s' % content_fp[:12]]
    # god nodes: number of distinct FLOW neighbours (>= HUB), split into in (callers) and out (what the node coordinates)
    gods = sorted((n for n in graph['nodes'] if n['kind'] not in NOT_SYMBOL and deg(n['id']) >= HUB),
                  key=lambda n: (-deg(n['id']), n['id']))[:10]
    out += ['', '## God nodes (top 10 by FLOW neighbours, in/out)']
    out += ['%d. `%s`: %d neighbours (in %d, out %d), %s:%d' % (
        k + 1, short(n['id']), deg(n['id']), len(nin.get(n['id'], ())), len(nout.get(n['id'], ())), n['file'], n['line'])
            for k, n in enumerate(gods)] or ['(none)']
    # communities: Louvain on FLOW edges between functions; cohesion = internal / (internal + cut)
    comms = list(info['comms'].values())
    out += ['', '## Communities: %d (%d with >=%d nodes) + %d isolated %s' % (
        len(comms), sum(1 for c in comms if c['size'] >= THIN_MIN), THIN_MIN, info['isolated'],
        plural(info['isolated'], 'function'))]
    if comms:
        out += ['| # | Label | Nodes | Cohesion | Main file |', '|---|---|---|---|---|']
        out += ['| %d | %s | %d | %.2f | %s %d%% |' % (c['n'], short(c['label'], 50), c['size'], c['cohesion'],
                                                      c['file'], round(100 * c['share'])) for c in comms[:10]]
        out += ['', 'Members of community N with their internal degree: `rawabit community N`']
    # surprising links
    groups = defaultdict(set)
    for e in graph['edges']:
        if e['kind'] == 'loads':
            groups[e['src']].update((e['src'], e['dst']))

    def expected(a, b):
        return any(a in g and b in g for g in groups.values())

    def top(f):
        return f.split('/')[0] if '/' in f else '.'

    cand, seen = [], set()
    for e in flow:
        s, d = nodes[e['src']], nodes[e['dst']]
        if s['file'] == d['file'] or 'endpoint' in (s['kind'], d['kind']):
            continue
        if e['conf'] == 'EXTRACTED' and expected(s['file'], d['file']):
            continue                                    # library loaded by <script src> in the same page: expected structure
        ds, dd = deg(e['src']), deg(e['dst'])
        score = (CONF_SCORE[e['conf']] + 2 * (posixpath.splitext(s['file'])[1] != posixpath.splitext(d['file'])[1])
                 + 2 * (top(s['file']) != top(d['file'])) + ((ds <= LEAF and dd >= HUB) or (dd <= LEAF and ds >= HUB)))
        cand.append((-score, dd, e['src'], e['dst'], e['kind'], e['file'], e['line'], e))
    surp = []
    for c in sorted(cand, key=lambda c: c[:7]):
        key = c[2:5]
        if key not in seen:
            seen.add(key)
            surp.append(c)
        if len(surp) == 5:
            break
    if surp:                                            # no candidates, no heading
        out += ['', '## Surprising links (top 5 across two files)']
        out += ['- `%s` -> `%s` [%s %s] %s score %d' % (short(c[2]), short(c[3]), c[4], c[7]['conf'], at(c[7]), -c[0])
                for c in surp]
    # file coupling: FLOW edges between each pair of files; top 5 by count, then every notable pair (library->library, library->page, frame)
    pairs, frames = defaultdict(int), set()
    for e in flow:
        s, d = nodes[e['src']], nodes[e['dst']]
        if s['file'] != d['file'] and 'endpoint' not in (s['kind'], d['kind']):
            pairs[(s['file'], d['file'])] += 1
            if e['kind'] == 'cross_frame':
                frames.add((s['file'], d['file']))

    def is_page(f):
        return f.endswith(('.html', '.htm'))

    def note(a, b):
        if (a, b) in frames:
            return 'via frame'
        if not is_page(a) and not is_page(b):
            return 'library -> library: fixes the load order'
        if not is_page(a):
            return 'library -> page: reverse dependency'
        return ''
    ranked = sorted(pairs, key=lambda k: (-pairs[k], k))
    rows = ranked[:5] + [k for k in ranked[5:] if note(*k)][:5]
    out += ['', '## File coupling (FLOW edges between two files; top 5, then notable pairs)']
    if rows:
        out += ['| From | To | Edges | Note |', '|---|---|---|---|']
        out += ['| %s | %s | %d | %s |' % (a, b, pairs[(a, b)], note(a, b)) for a, b in rows]
    else:
        out.append('(none)')
    # ambiguous edges: grouped by call site
    amb = [e for e in graph['edges'] if e['conf'] == 'AMBIGUOUS']
    sites = defaultdict(list)
    for e in amb:
        sites[(e['src'], e['file'], e['line'], e['kind'])].append(e['dst'])
    ranked_sites = sorted(sites.items(), key=lambda kv: (-len(kv[1]), kv[0][1], kv[0][2], kv[0][0], kv[0][3]))
    out += ['', '## Ambiguous edges: %d at %d %s' % (len(amb), len(sites), plural(len(sites), 'site'))]
    out += ['- %s:%d `%s` -> %d candidates [%s]: %s' % (
        f, ln, short(s), len(ds), k, ', '.join('`%s`' % short(x, 40) for x in sorted(ds)[:3]) + (', ...' if len(ds) > 3 else ''))
            for (s, f, ln, k), ds in ranked_sites[:5]]
    # dead-code candidates: functions (not methods, nor members of an object/dispatch table) with no incoming FLOW edge, not an IIFE and not exported
    dead = sorted((n for n in graph['nodes'] if n['kind'] == 'function' and not inflow.get(n['id'])
                   and n['id'] not in not_dead), key=lambda n: (n['file'], n['line'], n['id']))
    ndead = len(dead)
    out += ['', '## Dead-code candidates (approximate): %d' % len(dead)]
    if len(dead) > DEAD_LIST_MAX:
        out.append('Largest:')
        dead = sorted(dead, key=lambda n: (-(n['end'] - n['line']), n['id']))[:5]
    else:
        dead = dead[:10]
    out += ['- %s:%d `%s` (%d lines)' % (n['file'], n['line'], short(n['id']), n['end'] - n['line'] + 1) for n in dead]
    # suggested questions
    qs = []
    if sites:
        (s, f, ln, _), ds = ranked_sites[0]
        qs.append('Most ambiguous site `%s` (%s:%d) has %d candidates: would an explicit name or a resolution rule settle it?' % (short(s), f, ln, len(ds)))
    inf = defaultdict(int)
    for e in flow:
        if e['conf'] == 'INFERRED':
            inf[e['src']] += 1
            inf[e['dst']] += 1
    hubs = sorted((i for i, c in inf.items() if c >= 2 and deg(i) >= HUB and nodes[i]['kind'] not in NOT_SYMBOL),
                  key=lambda i: (-inf[i], i))[:2]
    qs += ['Are the %d inferred edges around hub `%s` correct?' % (inf[i], short(i)) for i in hubs]
    if ndead:                                           # the same set as in the dead-code section
        qs.append('%d dead-code candidates above (e.g. `%s`): dead, or called dynamically?' % (ndead, short(dead[0]['id'])))
    namb = sum(1 for e in flow if e['conf'] == 'AMBIGUOUS')
    if flow and namb * 5 > len(flow):
        qs.append('Ambiguity is %.0f%% of FLOW edges: which dynamic patterns deserve a resolution rule?' % (100.0 * namb / len(flow)))
    godset, bc = set(n['id'] for n in gods), info['bc']             # bridges: directed betweenness outside the god nodes
    bridges = sorted((i for i in bc if bc[i] > 0 and i not in godset), key=lambda i: (-bc[i], i))[:3]
    if bridges:
        qs.append('Bridges (highest directed betweenness outside the god nodes): %s: intended coordinators, or coupling worth splitting?' % ', '.join(
            '`%s` (%d) %s:%d' % (short(i, 50), round(bc[i]), nodes[i]['file'], nodes[i]['line']) for i in bridges))
    thin = [c for c in comms if c['size'] >= THIN_MIN and c['cohesion'] < THIN_COHESION][:2]
    if thin:
        qs.append('Thin communities (cohesion <%.1f): %s: a real unit, or scattered code to redistribute?' % (THIN_COHESION, ', '.join(
            '%d "%s" %.2f' % (c['n'], short(c['label'], 40), c['cohesion']) for c in thin)))
    out += ['', '## Suggested questions']
    out += ['%d. %s' % (k + 1, q) for k, q in enumerate(qs[:7])] or ['(none)']
    if est_tokens('\n'.join(out)) > MD_BUDGET:
        while est_tokens('\n'.join(out + ['... (truncated at the token limit)'])) > MD_BUDGET and len(out) > 1:
            out.pop()
        out.append('... (truncated at the token limit)')
    return '\n'.join(out) + '\n'


# ---------------------------------------------------------------- Queries
FLOW = ('calls', 'references', 'handles', 'cross_frame', 'calls_server', 'calls_param')


def est_tokens(s):
    return len(s) // 3 + 1


def emit(lines, max_tokens):
    used = 0
    for k, ln in enumerate(lines):
        cost = est_tokens(ln)
        if used + cost > max_tokens:
            print('... output cut at about %d tokens; %d lines remain (raise --max-tokens)' % (max_tokens, len(lines) - k))
            return
        print(ln)
        used += cost


class Graph:
    def __init__(self, path):
        with open(path, encoding='utf-8') as fh:
            g = json.load(fh)
        self.nodes = {n['id']: n for n in g['nodes']}
        self.out, self.inn = defaultdict(list), defaultdict(list)
        for e in g['edges']:
            self.out[e['src']].append(e)
            self.inn[e['dst']].append(e)
        self.meta = g.get('meta', {})
        self.modules = g.get('modules', {})
        self.edges = g['edges']
        self._comms = None

    def comms(self):
        if self._comms is None:
            self._comms = comm_table(self.nodes, *flow_pairs(self.nodes, self.edges)[1:])
        return self._comms

    def find(self, q):
        if q in self.nodes:
            return [self.nodes[q]]
        c = [n for n in self.nodes.values() if n['name'] == q or re.sub(r':\d+$', '', n['id'].split('@')[0]) == q
             or ('#' in q and n['id'].startswith(q))]
        pref = [n for n in c if n['kind'] in ('function', 'method', 'class', 'page', 'file', 'module', 'endpoint')]
        c = pref or c
        if not c:
            c = [self.nodes[i] for i in self.modules.get(q, []) if i in self.nodes]
        if not c and '.' not in q and '#' not in q:    # bare method name: `get` lists o.get, A.get, ... as suggestions
            c = [n for n in self.nodes.values() if n['kind'] == 'method' and n['name'].rsplit('.', 1)[-1] == q]
        return sorted(c, key=lambda n: (n['file'], n['line'], n['id']))


def loc(n):
    return '%s:%d' % (n['file'], n['line'])


def pick(g, q):
    c = g.find(q)
    if not c:
        print('no match: %s' % q, file=sys.stderr)
        return None, EXIT_NONE
    if len(c) > 1:
        print('ambiguous: %d nodes match %s, repeat the query with the full id:' % (len(c), q))
        for n in c:
            print('%s %s %s' % (loc(n), n['kind'], n['id']))
        return None, EXIT_AMBIG
    return c[0], EXIT_OK


def cmd_callers(g, n, mt):
    es = sorted((e for e in g.inn[n['id']] if e['kind'] in FLOW), key=lambda e: (e['file'], e['line']))
    emit(['%s:%d %s [%s %s]' % (e['file'], e['line'], e['src'], e['kind'], e['conf']) for e in es]
         or ['(no callers)'], mt)


def group_lines(g, es, end, nid):
    """One line per counterpart function, with the call lines grouped: kpiBox :3742,3750 [calls EXTRACTED]."""
    grp = {}
    for e in es:
        o = e[end]
        key = (o, e['file'] if e['file'] != g.nodes[o]['file'] else '', e['kind'], e['conf'])
        grp.setdefault(key, set()).add(e['line'])
    rows = sorted(grp.items(), key=lambda kv: (g.nodes[kv[0][0]]['file'], g.nodes[kv[0][0]]['line'], kv[0]))
    return ['%s %s:%s [%s %s]' % (o, f, ','.join(str(x) for x in sorted(ls)), k, c)
            for (o, f, k, c), ls in rows]


def cmd_explain(g, n, mt):
    lines = ['%s %s %s (to line %d)' % (loc(n), n['kind'], n['id'], n['end'])]
    if n['sig']:
        lines.append('sig: ' + n['sig'])
    ins = [e for e in g.inn[n['id']] if e['kind'] in FLOW]
    outs = [e for e in g.out[n['id']] if e['kind'] in FLOW]
    gi, go = group_lines(g, ins, 'src', n['id']), group_lines(g, outs, 'dst', n['id'])
    if 'community' in n:
        c = g.comms().get(n['community'])
        lines.append('community: %d "%s" (%d nodes, cohesion %.2f)' % (c['n'], c['label'], c['size'], c['cohesion'])
                     if c else 'community: - (isolated: no FLOW edge to another function)')
    lines.append('callers (%d):' % len(gi))
    lines += gi
    lines.append('callees (%d):' % len(go))
    lines += go
    emit(lines, mt)


def cmd_community(g, num, mt):
    c = g.comms().get(num)
    if c is None:
        print('no community numbered %d (communities 1..%d)' % (num, len(g.comms())), file=sys.stderr)
        return EXIT_NONE
    lines = ['community %d "%s": %d nodes, cohesion %.2f, %s %d%%' % (
        c['n'], c['label'], c['size'], c['cohesion'], c['file'], round(100 * c['share']))]
    lines += ['%s %s %s (internal %d)' % (loc(g.nodes[x]), g.nodes[x]['kind'], x, c['deg'][x]) for x in c['members']]
    emit(lines, mt)
    return EXIT_OK


def cmd_impact(g, n, mt, depth=3):
    start = n['id']
    seen = {start: (0, 'EXTRACTED')}
    dq = deque([start])
    gods = {}
    sites = defaultdict(set)                  # module -> call lines (module-level code in Python)
    while dq:
        cur = dq.popleft()
        d, cf = seen[cur]
        if d >= depth:
            continue
        cn = g.nodes[cur]
        callers = [e for e in g.inn[cur] if e['kind'] in FLOW
                   and not (e['kind'] == 'references' and cn['kind'] == 'element')]
        if cur != start and len(set(e['src'] for e in callers)) > GOD_CALLERS:
            gods[cur] = len(set(e['src'] for e in callers if e['src'] not in seen))
            continue
        for e in callers:
            if g.nodes[e['src']]['kind'] == 'module':
                sites[e['src']].add(e['line'])
            if e['src'] not in seen:
                worst = max(cf, e['conf'], key=lambda c: CONF_RANK[c])
                seen[e['src']] = (d + 1, worst)
                dq.append(e['src'])
    items = sorted(((d, cf, g.nodes[i]) for i, (d, cf) in seen.items() if i != start),
                   key=lambda t: (t[0], t[2]['file'], t[2]['line']))
    ext = [t for t in items if t[1] == 'EXTRACTED']
    oth = [t for t in items if t[1] != 'EXTRACTED']
    lines = ['impact of %s: %d (depth<=%d; EXTRACTED %d, other %d)' % (start, len(items), depth, len(ext), len(oth))]
    lines.append('by depth: ' + ' '.join('d%d=%d' % (k, sum(1 for t in items if t[0] == k)) for k in range(1, depth + 1)))
    byf = defaultdict(int)
    for _, _, x in items:
        byf[x['file']] += 1
    lines.append('by file: ' + ' '.join('%s=%d' % kv for kv in sorted(byf.items(), key=lambda kv: (-kv[1], kv[0]))))
    for gid, cnt in sorted(gods.items()):
        lines.append('god function not expanded: %s (>%d callers), %d more callers beyond it' % (gid, GOD_CALLERS, cnt))
    lines.append('EXTRACTED (%d):' % len(ext))
    def at(x):
        ls = sorted(sites.get(x['id'], ()))
        return ' at :' + ','.join(map(str, ls[:15])) + (',...' if len(ls) > 15 else '') if ls else ''
    lines += ['%s %s %s d=%d%s' % (loc(x), x['kind'], x['id'], d, at(x)) for d, _, x in ext]
    lines.append('INFERRED/AMBIGUOUS (%d):' % len(oth))
    lines += ['%s %s %s d=%d [%s]%s' % (loc(x), x['kind'], x['id'], d, cf, at(x)) for d, cf, x in oth]
    emit(lines, mt)


def shortest(g, s, t):
    """Shortest chain on FLOW from s to t (call direction): fewest steps, then fewest ambiguous edges, ties broken by edge order."""
    best, prev, heap = {s: (0, 0)}, {}, [(0, 0, s)]
    while heap:
        h, am, cur = heapq.heappop(heap)
        if (h, am) != best[cur]:
            continue
        if cur == t:
            break
        for e in sorted((e for e in g.out[cur] if e['kind'] in FLOW),
                        key=lambda e: (CONF_RANK[e['conf']], e['file'], e['line'], e['dst'], e['kind'])):
            c, nx = (h + 1, am + (e['conf'] == 'AMBIGUOUS')), e['dst']
            if nx not in best or c < best[nx]:
                best[nx], prev[nx] = c, e
                heapq.heappush(heap, (c[0], c[1], nx))
    if t not in best:
        return None
    chain, cur = [], t
    while cur != s:
        chain.append(prev[cur])
        cur = prev[cur]['src']
    return chain[::-1]


def cmd_path(g, a, b, mt):
    if a['id'] == b['id']:
        emit(['%s %s (zero-length path)' % (loc(a), a['id'])], mt)
        return EXIT_OK
    chain = shortest(g, a['id'], b['id'])
    lines = []
    if chain is None:
        chain = shortest(g, b['id'], a['id'])
        if chain is None:
            print('no path on FLOW edges between %s and %s in either direction' % (a['id'], b['id']), file=sys.stderr)
            return EXIT_NONE
        lines.append('no path from %s to %s; a reverse path from %s to %s exists:' % (a['id'], b['id'], b['id'], a['id']))
    lines.append('path (%d %s):' % (len(chain), plural(len(chain), 'step')))
    lines += ['%s:%d %s -%s/%s->' % (e['file'], e['line'], e['src'], e['kind'], e['conf']) for e in chain]
    last = g.nodes[chain[-1]['dst']]
    lines.append('%s %s' % (loc(last), last['id']))
    emit(lines, mt)
    return EXIT_OK


def cmd_query(g, word, mt):
    w = word.lower()
    hits = sorted((n for n in g.nodes.values() if w in n['id'].lower()),
                  key=lambda n: (n['name'].lower() != w, n['file'], n['line']))
    if not hits:
        print('no match: %s' % word, file=sys.stderr)
        return EXIT_NONE
    lines = ['%s %s %s' % (loc(n), n['kind'], n['id']) for n in hits]
    ids = set(n['id'] for n in hits)
    for n in hits:
        for e in g.out[n['id']] + g.inn[n['id']]:
            if e['kind'] in FLOW and (e['src'] in ids or e['dst'] in ids):
                lines.append('%s:%d %s -> %s [%s %s]' % (e['file'], e['line'], e['src'], e['dst'], e['kind'], e['conf']))
    emit(list(dict.fromkeys(lines)), mt)
    return EXIT_OK


def main(argv=None):
    ap = argparse.ArgumentParser(prog='rawabit')
    ap.add_argument('--version', action='version', version='rawabit %s' % __version__)
    sub = ap.add_subparsers(dest='cmd', required=True)
    b = sub.add_parser('build')
    b.add_argument('repo')
    b.add_argument('--full', action='store_true')
    b.add_argument('--no-html', action='store_true')
    s = sub.add_parser('community')
    s.add_argument('num', type=int)
    s.add_argument('--repo', default='.')
    s.add_argument('--max-tokens', type=int, default=2000)
    s = sub.add_parser('path')
    s.add_argument('a')
    s.add_argument('b')
    s.add_argument('--repo', default='.')
    s.add_argument('--max-tokens', type=int, default=2000)
    for name in ('explain', 'callers', 'impact', 'query'):
        s = sub.add_parser(name)
        s.add_argument('name')
        s.add_argument('--repo', default='.')
        s.add_argument('--max-tokens', type=int, default=2000)
        if name == 'impact':
            s.add_argument('--depth', type=int, default=3)
    a = ap.parse_args(argv)
    if a.cmd == 'build':
        if not os.path.isdir(a.repo):
            print('directory not found: %s' % a.repo, file=sys.stderr)
            return EXIT_USAGE
        return build_command(a.repo, a.full, not a.no_html)
    path = os.path.join(a.repo, '.rawabit', 'graph.json')
    if not os.path.isfile(path):
        print('no map: run build first (%s)' % path, file=sys.stderr)
        return EXIT_USAGE
    try:
        g = Graph(path)
    except (ValueError, KeyError, TypeError, AttributeError):    # JSONDecodeError and UnicodeDecodeError are ValueErrors
        print('corrupt map: %s - run build --full' % path, file=sys.stderr)
        return EXIT_USAGE
    if a.cmd == 'query':
        return cmd_query(g, a.name, a.max_tokens)
    if a.cmd == 'community':
        return cmd_community(g, a.num, a.max_tokens)
    if a.cmd == 'path':
        na, rc = pick(g, a.a)
        if na is None:
            return rc
        nb, rc = pick(g, a.b)
        if nb is None:
            return rc
        return cmd_path(g, na, nb, a.max_tokens)
    n, rc = pick(g, a.name)
    if n is None:
        return rc
    if a.cmd == 'impact':
        cmd_impact(g, n, a.max_tokens, a.depth)
    else:
        {'explain': cmd_explain, 'callers': cmd_callers}[a.cmd](g, n, a.max_tokens)
    return EXIT_OK


def run(argv=None):
    """Console entry point: main() plus quiet handling of a closed output pipe (for example `rawabit explain X | head`)."""
    try:
        return main(argv)
    except BrokenPipeError:
        sys.stderr.close()
        return EXIT_OK

