# Copyright 2026 Cruxia Labs (Mars Ausili <mars@cruxia.ai>)
# SPDX-License-Identifier: Apache-2.0
"""Deterministic Python AST tombstone firewall, zero-zombie handoff compiler, and Lean 4 proof-drift auditor."""
from __future__ import annotations

import ast, hashlib, re, time
from functools import lru_cache
from collections import deque


def _hash(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _doc(node):
    return (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str))


def _suite(body):
    return body[1:] if body and _doc(body[0]) else body


_FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_COMP = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _args(a):
    return [*a.posonlyargs, *a.args, *([a.vararg] if a.vararg else []),
            *a.kwonlyargs, *([a.kwarg] if a.kwarg else [])]


class _Bindings(ast.NodeVisitor):
    def __init__(self):
        self.names = {}
        self.globals = set()
        self.nonlocals = set()

    def add(self, name):
        if name is not None:
            self.names.setdefault(name, None)

    def visit_Global(self, node):
        self.globals.update(node.names)

    def visit_Nonlocal(self, node):
        self.nonlocals.update(node.names)

    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.add(node.id)

    def visit_Assign(self, node):
        self.visit(node.value)
        for t in node.targets:
            self.visit(t)

    def visit_For(self, node):
        self.visit(node.iter)
        self.visit(node.target)
        for x in node.body + node.orelse:
            self.visit(x)

    visit_AsyncFor = visit_For

    def visit_FunctionDef(self, node):
        for x in [*node.decorator_list, *node.args.defaults, *node.args.kw_defaults]:
            if x is not None:
                self.visit(x)
        self.add(node.name)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node):
        for x in [*node.args.defaults, *node.args.kw_defaults]:
            if x is not None:
                self.visit(x)

    def visit_ClassDef(self, node):
        for x in [*node.decorator_list, *node.bases, *node.keywords]:
            self.visit(x)
        self.add(node.name)

    def visit_ListComp(self, node):
        # Walrus targets in comprehensions bind outside the comprehension.
        def scan(x):
            if isinstance(x, ast.NamedExpr):
                self.add(x.target.id)
            if not isinstance(x, _FUNCTION):
                for y in ast.iter_child_nodes(x):
                    scan(y)
        scan(node)

    visit_SetComp = visit_DictComp = visit_GeneratorExp = visit_ListComp

    def visit_alias(self, node):
        if node.name != '*':
            self.add(node.asname or node.name.split('.')[0])

    def visit_ExceptHandler(self, node):
        if node.type is not None:
            self.visit(node.type)
        self.add(node.name)
        for x in node.body:
            self.visit(x)

    def visit_MatchAs(self, node):
        if node.pattern is not None:
            self.visit(node.pattern)
        self.add(node.name)

    def visit_MatchStar(self, node):
        self.add(node.name)

    def visit_MatchMapping(self, node):
        self.generic_visit(node)
        self.add(node.rest)


class _Scope:
    def __init__(self, parent, slots, globals_=(), kind='function'):
        self.parent = parent
        self.slots = slots
        self.globals = globals_
        self.kind = kind

    def lookup(self, name):
        s, depth = self, 0
        while s is not None:
            if name in s.globals:
                break
            if name in s.slots:
                return ('bound', depth, s.slots[name])
            s = s.parent
            depth += 1
        return ('external', name)


def _lexical(s):
    return s.parent if s is not None and s.kind == 'class' else s


def _canonical(node, scope=None, isolated=False):
    def ref(name, s=scope):
        return s.lookup(name) if s is not None else ('external', name)

    def walk(x, s=scope):
        return _canonical(x, s)

    if isinstance(node, list):
        return tuple(walk(x) for x in node)
    if not isinstance(node, ast.AST):
        return node
    k = type(node).__name__
    if isinstance(node, ast.Name):
        return (k, ref(node.id), type(node.ctx).__name__)
    if isinstance(node, _FUNCTION):
        a = node.args
        b = _Bindings()
        body = [node.body] if isinstance(node, ast.Lambda) else _suite(node.body)
        for x in body:
            b.visit(x)
        slots = {x.arg: 'arg' + str(i) for i, x in enumerate(_args(a))}
        for n in b.names:
            if n not in slots and n not in b.globals and n not in b.nonlocals:
                slots[n] = 'var' + str(len(slots) - len(_args(a)))
        inner = _Scope(_lexical(scope), slots, b.globals)
        def arg(x):
            return None if x is None else (slots[x.arg], walk(x.annotation))
        params = (tuple(map(arg, a.posonlyargs)), tuple(map(arg, a.args)),
                  arg(a.vararg), tuple(map(arg, a.kwonlyargs)), arg(a.kwarg),
                  walk(a.defaults), walk(a.kw_defaults))
        if isinstance(node, ast.Lambda):
            return (k, params, walk(node.body, inner))
        if isolated:
            # Treat the cut-out root name as an implicit recursive binding.
            inner.parent = _Scope(None, {node.name: 'self'})
        return (k, 'root' if isolated else ref(node.name), params,
                walk(node.decorator_list), walk(node.returns),
                walk(getattr(node, 'type_params', [])), walk(body, inner))
    if isinstance(node, _COMP):
        b = _Bindings()
        for g in node.generators:
            b.visit(g.target)
        inner = _Scope(_lexical(scope), {n: 'var' + str(i) for i, n in enumerate(b.names)}, kind='comp')
        gens = tuple((walk(g.target, inner), walk(g.iter, scope if i == 0 else inner),
                      walk(g.ifs, inner), g.is_async) for i, g in enumerate(node.generators))
        value = (walk(node.key, inner), walk(node.value, inner)) if isinstance(node, ast.DictComp) else walk(node.elt, inner)
        return (k, gens, value)
    if isinstance(node, ast.NamedExpr):
        s = scope
        while s is not None and s.kind == 'comp':
            s = s.parent
        return (k, walk(node.target, s), walk(node.value))
    if isinstance(node, ast.ClassDef):
        inner = _Scope(_lexical(scope), {}, kind='class')
        return (k, ref(node.name), walk(node.bases), walk(node.keywords),
                walk(node.decorator_list), walk(getattr(node, 'type_params', [])),
                walk(_suite(node.body), inner))
    if isinstance(node, ast.alias):
        bound = node.asname or node.name.split('.')[0]
        return (k, node.name, ref(bound))
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return (k, tuple(ref(n) for n in node.names))
    fields = []
    for key, value in ast.iter_fields(node):
        if key in ('type_comment', 'type_ignores'):
            continue
        if key == 'body' and isinstance(node, ast.Module):
            value = _suite(value)
        if value is not None and ((key == 'name' and isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar))) or (key == 'rest' and isinstance(node, ast.MatchMapping))):
            fields.append(ref(value))
        else:
            fields.append(walk(value))
    return (k, *fields)


@lru_cache(maxsize=512)
def _python(text):
    tree = ast.parse(text)
    whole = _hash(repr(_canonical(tree)))
    parts = frozenset(_hash(repr(_canonical(n, isolated=True))) for n in ast.walk(tree)
                      if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))
    return whole, parts


# A lexical declaration scanner for ordinary, layout-delimited Lean source.
# Strings, quoted identifiers, and character literals are indivisible tokens.
_LEX = re.compile(r'''"(?:\\.|[^"\\])*"|«[^»]*»|'(?:\\.|[^'\\])'|[\wα-ωΑ-Ω][\w'.₀-₉]*|:=|=>|->|>=|<=|!=|==|[^\s]''', re.DOTALL)
_OP = {'>=': '≥', '<=': '≤', '->': '→', '!=': '≠'}
_COMMAND = set('def theorem abbrev opaque axiom example lemma instance structure inductive class namespace section end open variable variables universe universes import export set_option attribute notation macro syntax mutual private protected noncomputable local scoped partial unsafe'.split())
_PREFIX = {'private', 'protected', 'noncomputable', 'partial', 'unsafe', 'local', 'scoped'}


def _lean_tokens(src):
    out = []
    i = 0
    while i < len(src):
        if src[i].isspace():
            i += 1
        elif src.startswith('--', i):
            end = src.find('\n', i + 2)
            i = len(src) if end < 0 else end + 1
        elif src.startswith('/-', i):
            depth = 1
            i += 2
            while depth and i < len(src):
                if src.startswith('/-', i):
                    depth += 1
                    i += 2
                elif src.startswith('-/', i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth:
                raise ValueError('unclosed Lean block comment')
        else:
            m = _LEX.match(src, i)
            t = m.group()
            # Do not let an identifier absorb trailing projection punctuation.
            if len(t) > 1 and t.endswith('.') and not t.startswith(('"', '«')):
                t = t.rstrip('.')
            out.append((_OP.get(t, t), i))
            i += len(t)
    return out


def _split_decl(tokens):
    stack = []
    close = {'(': ')', '[': ']', '{': '}', '⟨': '⟩', '⦃': '⦄'}
    for i, t in enumerate(tokens):
        if t in close:
            stack.append(close[t])
        elif stack and t == stack[-1]:
            stack.pop()
        elif not stack and t == ':=':
            return tuple(tokens[:i]), tuple(tokens[i + 1:])
    return tuple(tokens), None


@lru_cache(maxsize=64)
def _lean(src):
    tokens = _lean_tokens(src)
    starts = []
    for i, (t, pos) in enumerate(tokens):
        if t not in _COMMAND and t not in {'@', '#'}:
            continue
        line = src[src.rfind('\n', 0, pos) + 1:pos].strip()
        same_prefix = bool(line) and all(p in _PREFIX for p in line.split())
        if not line or (same_prefix and t in {'def', 'theorem'}):
            starts.append(i)
    defs, thms = {}, {}
    ordered = []
    frames = []
    for a, b in zip(starts, starts[1:] + [len(tokens)]):
        chunk = [t for t, _ in tokens[a:b]]
        cmd = chunk[0]
        if cmd == 'namespace' and len(chunk) > 1:
            frames.append(chunk[1])
        elif cmd == 'section':
            frames.append('')
        elif cmd == 'end' and frames:
            frames.pop()
        elif cmd in {'def', 'theorem'} and len(chunk) > 1:
            prefix = '.'.join(f for f in frames if f)
            name = (prefix + '.' if prefix else '') + chunk[1]
            sig, body = _split_decl(chunk[2:])
            if cmd == 'def':
                defs[name] = (sig, body)
                ordered.append((cmd, name, sig, body))
            else:
                thms[name] = (sig, body)
                ordered.append((cmd, name, sig))
    return defs, thms, tuple(ordered)


def compute_structural_patch_and_lean_fingerprint(artifact_text: str, kind: str = 'python') -> str:
    if kind == 'python':
        return _python(artifact_text)[0]
    if kind == 'lean4':
        return _hash(repr(_lean(artifact_text)[2]))
    raise ValueError('unknown artifact kind: ' + repr(kind))


@lru_cache(maxsize=64)
def _index(entries):
    whole, parts, phrases = {}, {}, []
    for i, (code, phrase, ident) in enumerate(entries):
        entry = (i, ident)
        if phrase:
            phrases.append((phrase, entry))
        try:
            h, hs = _python(code)
        except (SyntaxError, ValueError, RecursionError):
            continue
        whole.setdefault(h, entry)
        for h in hs:
            parts.setdefault(h, entry)
    return whole, parts, phrases


def cloak_pretool_tombstone_gate(candidate_code: str, tombstones: list[dict]) -> dict:
    start = time.perf_counter_ns()
    entries = tuple((t.get('retracted_code', ''), t.get('forbidden_substring'),
                     t.get('id', t.get('tombstone_id'))) for t in tombstones)
    whole, parts, phrases = _index(entries)
    hits = [entry for phrase, entry in phrases if phrase in candidate_code]
    valid = True
    try:
        digest, subs = _python(candidate_code)
    except (SyntaxError, ValueError, RecursionError):
        valid = False
        digest, subs = _hash('invalid-python\0' + candidate_code), ()
    if valid and digest in whole:
        hits.append(whole[digest])
    hits.extend(parts[h] for h in subs if h in parts)
    hit = min(hits, key=lambda p: p[0]) if hits else None
    return {'allow': valid and hit is None,
            'blocked_by_tombstone_id': hit[1] if hit else None,
            'candidate_fingerprint': digest,
            'latency_us': (time.perf_counter_ns() - start) // 1000}


def compile_zero_zombie_handoff_context(turns: list[dict], crux_nodes: list[dict], max_chars: int = 3200) -> dict:
    if max_chars < 0:
        raise ValueError('max_chars must be nonnegative')
    children = {}
    dead = {n['id'] for n in crux_nodes if n.get('status') == 'RETRACTED'}
    for n in crux_nodes:
        for p in n.get('derives_from', ()) or ():
            children.setdefault(p, []).append(n['id'])
    q = deque(dead)
    while q:
        for child in children.get(q.popleft(), ()):
            if child not in dead:
                dead.add(child)
                q.append(child)
    active = [n for n in crux_nodes if n['id'] not in dead and n.get('status') == 'ACTIVE']
    active_ids = list(dict.fromkeys(n['id'] for n in active))
    retracted_ids = list(dict.fromkeys(n['id'] for n in crux_nodes if n['id'] in dead))
    phrases = sorted({n['forbidden_phrase'] for n in crux_nodes if n['id'] in dead and n.get('forbidden_phrase')}, key=lambda s: (-len(s), s))
    def scrub(s):
        while True:
            old = s
            for p in phrases:
                s = s.replace(p, '')
            if old == s:
                return s
    def line(s):
        return scrub(' '.join(str(s).splitlines()))
    head = 'ACTIVE INVARIANTS'
    grave = 'TOMBSTONED DEAD ENDS — DO NOT REPEAT'
    if max_chars < len(head) + 1 + len(grave):
        prompt = (head + '\n' + grave)[:max_chars]
    else:
        left, right, tail = [head], [grave], []
        used = len(head) + 1 + len(grave)
        def add(block, text):
            nonlocal used
            if used + 1 + len(text) <= max_chars:
                block.append(text)
                used += 1 + len(text)
        for ident in retracted_ids:
            add(right, '- ' + line(ident))
        for n in active:
            claim = n.get('claim', n.get('premise_statement', n.get('text', '')))
            add(left, '- ' + line(n['id']) + ': ' + line(claim))
        for turn in turns:
            refs = set(turn.get('derives_from', ()) or ()) | set(turn.get('crux_ids', ()) or ())
            if refs & dead or turn.get('status') == 'RETRACTED' or turn.get('crux_id') in dead:
                continue
            summary = line(turn.get('summary') or '')
            if summary:
                add(tail, 'SESSION NOTE: ' + summary)
        prompt = '\n'.join(left + right + tail)
    return {'compiled_prompt': prompt, 'active_ids': active_ids, 'retracted_ids': retracted_ids}


def _dependencies(tokens, defs, owner):
    short = {}
    for name in defs:
        short.setdefault(name.rsplit('.', 1)[-1], set()).add(name)
    namespace = owner.rpartition('.')[0]
    found = set()
    for token in tokens:
        # Consider prefixes too, e.g. `config.field` references `config`.
        while token:
            relative = namespace + '.' + token if namespace else token
            if relative in defs:
                found.add(relative)
            elif token in defs:
                found.add(token)
            elif '.' not in token:
                found.update(short.get(token, ()))
            token = token.rpartition('.')[0]
    return found


def _closure(theorem, defs, owner, universe):
    sig, body = theorem
    pending = list(_dependencies(sig + (body or ()), universe, owner))
    seen = set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        if name in defs:
            sig, body = defs[name]
            pending.extend(_dependencies(sig + (body or ()), universe, name) - seen)
    return seen


def audit_evolving_lean4_proof_reviews(old_lean_src: str, new_lean_src: str, prior_reviews: dict[str, str]) -> dict:
    old_defs, old_thms, _ = _lean(old_lean_src)
    new_defs, new_thms, _ = _lean(new_lean_src)
    universe = old_defs.keys() | new_defs.keys()
    changed = {name for name in universe if old_defs.get(name) != new_defs.get(name)}
    verdicts = {}
    for name, prior in prior_reviews.items():
        old, new = old_thms.get(name), new_thms.get(name)
        bad = old is None or new is None
        if not bad:
            sig, body = new
            bad = (sig != old[0] or not body or body[0] != 'by' or len(body) == 1
                   or any(t.rsplit('.', 1)[-1] in {'sorry', 'admit'} for t in body))
            if not bad and changed:
                bad = bool(changed & (_closure(old, old_defs, name, universe) |
                                      _closure(new, new_defs, name, universe)))
        verdicts[name] = 'NEEDS_REASSESSMENT' if bad else prior
    return {'verdicts': verdicts}