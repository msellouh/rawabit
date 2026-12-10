# Copyright (c) 2026 msellouh
"""Tests for rawabit on small synthetic snippets (no copies of real projects, no network).

Run from the repository root: python3 -m unittest discover -s tests
"""

import base64
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
# Tests run straight from a checkout, without installing the package.
sys.path.insert(0, os.path.join(ROOT, 'src'))

from rawabit import cli as cm  # noqa: E402

PAGE = '<html><body>%s<script>\n%s\n</script></body></html>'


class Base(unittest.TestCase):
    def make(self, files):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        for rel, text in files.items():
            path = os.path.join(d.name, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write(text)
        self.repo = d.name
        self.g = cm.Project(d.name).build()
        return self.g

    def edges(self, kind):
        return {(e['src'], e['dst'], e['conf']) for e in self.g['edges'] if e['kind'] == kind}

    def ids(self):
        return {n['id'] for n in self.g['nodes']}

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cm.main(list(argv))
        return rc, out.getvalue(), err.getvalue()


class TestExtraction(Base):
    def test_01_script_end_escaped_inside_string(self):
        self.make({'index.html': PAGE % ('', 'function a(){ var s = "<\\/script>"; b(); }\nfunction b(){}')})
        self.assertIn(('index.html#a', 'index.html#b', 'EXTRACTED'), self.edges('calls'))

    def test_02_css_template_with_braces(self):
        self.make({'app.js': 'function css(){ return `a{color:red} .b{x:${val()}}`; }\n'
                             'function val(){ return 1; }\nfunction after(){ css(); }'})
        c = self.edges('calls')
        self.assertIn(('app.js#css', 'app.js#val', 'EXTRACTED'), c)
        self.assertIn(('app.js#after', 'app.js#css', 'EXTRACTED'), c)
        self.assertEqual(next(n for n in self.g['nodes'] if n['id'] == 'app.js#css')['end'], 1)

    def test_03_regex_with_quotes(self):
        self.make({'app.js': "function r(s){ return s.replace(/[\"']/g, '') / 2; }\nfunction q(){ r('x'); }"})
        self.assertIn(('app.js#q', 'app.js#r', 'EXTRACTED'), self.edges('calls'))

    def test_04_triple_apply_scopes(self):
        src = ''.join('(function(){ function apply(){}\nfunction %s(){ apply(); } })();\n' % n
                      for n in ('one', 'two', 'three'))
        self.make({'app.js': src})
        applies = [i for i in self.ids() if '#apply' in i]
        self.assertEqual(len(applies), 3)
        dsts = set()
        for caller in ('one', 'two', 'three'):
            hit = [e for e in self.g['edges'] if e['kind'] == 'calls' and e['src'].endswith('#' + caller)]
            self.assertEqual(len(hit), 1)
            self.assertEqual(hit[0]['conf'], 'EXTRACTED')
            dsts.add(hit[0]['dst'])
        self.assertEqual(len(dsts), 3)

    def test_05_revealing_module_post(self):
        self.make({'core.js': 'window.AppBridge = (function(){\nfunction legacyOrRpc(p){ return p; }\n'
                              'return { post: legacyOrRpc, reset: function(){} };\n})();\n'
                              'function send(){ AppBridge.post({}); }'})
        self.assertIn(('core.js#send', 'core.js#legacyOrRpc', 'EXTRACTED'), self.edges('calls'))

    def test_06_onclick_handlers(self):
        self.make({'index.html': PAGE % ('<button id="save"></button><i id="x"></i>',
                                         'function run(){}\nconst $ = i => document.getElementById(i);\n'
                                         "document.getElementById('save').onclick = run;\n"
                                         "$('x').onclick = ()=>{ run(); };")})
        h = self.edges('handles')
        self.assertIn(('index.html#save', 'index.html#run', 'EXTRACTED'), h)
        self.assertIn(('index.html#x', 'index.html#x.onclick', 'EXTRACTED'), h)
        self.assertIn(('index.html#x.onclick', 'index.html#run', 'EXTRACTED'), self.edges('calls'))

    def test_07_function_as_value(self):
        self.make({'app.js': 'function fill(){}\nfunction load(){ return p().then(fill); }\nfunction p(){}'})
        self.assertIn(('app.js#load', 'app.js#fill', 'EXTRACTED'), self.edges('references'))

    def test_08_dollar_alias(self):
        self.make({'index.html': PAGE % ('<input id="name">', 'const $ = id => document.getElementById(id);\n'
                                         "function f(){ $('name').value = 1; }")})
        self.assertIn(('index.html#f', 'index.html#name', 'EXTRACTED'), self.edges('references'))
        self.assertFalse([e for e in self.g['edges'] if e['kind'] == 'calls' and e['dst'].endswith('#$')])

    def test_09_dynamic_dispatch_ambiguous(self):
        self.make({'app.js': 'function pa(){}\nfunction pb(){}\nconst PANELS = {a: pa, b: pb};\n'
                             'function open(k, p){ PANELS[k](p); }'})
        c = self.edges('calls')
        self.assertIn(('app.js#open', 'app.js#pa', 'AMBIGUOUS'), c)
        self.assertIn(('app.js#open', 'app.js#pb', 'AMBIGUOUS'), c)

    def test_10_method_vs_control_flow(self):
        self.make({'app.js': 'const Player = { play(name){ if(name){ stop(); } } };\nfunction stop(){}'})
        ids = self.ids()
        self.assertIn('app.js#Player.play', ids)
        self.assertFalse([i for i in ids if i.endswith('#if')])
        self.assertIn(('app.js#Player.play', 'app.js#stop', 'EXTRACTED'), self.edges('calls'))

    def test_11_version_suffix_and_exclusions(self):
        self.make({'index.html': '<script src="lib.js?v=20261119a"></script><script src="vendor/x.js"></script>'
                                 '<script src="a.min.js"></script>',
                   'lib.js': 'function l(){}', 'vendor/x.js': 'function bad(){}', 'a.min.js': 'function bad2(){}'})
        self.assertIn(('index.html', 'lib.js', 'EXTRACTED'), self.edges('loads'))
        self.assertEqual(len(self.edges('loads')), 1)
        self.assertFalse([i for i in self.ids() if 'bad' in i])

    def test_12_post_per_page(self):
        pa = PAGE % ('', "function post(b){}\nfunction sa(){ post({action:'x'}); }")
        pb = PAGE % ('', "function post(b){}\nfunction sb(){ post({action:'y'}); }")
        self.make({'a.html': pa, 'b.html': pb})
        c = self.edges('calls')
        self.assertIn(('a.html#sa', 'a.html#post', 'EXTRACTED'), c)
        self.assertIn(('b.html#sb', 'b.html#post', 'EXTRACTED'), c)
        self.assertNotIn(('a.html#sa', 'b.html#post', 'INFERRED'), c)
        s = self.edges('calls_server')
        self.assertIn(('a.html#sa', 'endpoint:x', 'EXTRACTED'), s)
        self.assertIn(('b.html#sb', 'endpoint:y', 'EXTRACTED'), s)

    def test_13_cross_frame(self):
        # parent resolves only to a page that embeds this page in an iframe; with no host there is no edge
        self.make({'index.html': PAGE % ('<iframe src="pulse.html"></iframe>', 'function go(){}'),
                   'pulse.html': PAGE % ('', 'function t(){ window.parent.go(); }')})
        self.assertIn(('pulse.html#t', 'index.html#go', 'INFERRED'), self.edges('cross_frame'))

    def test_14_text_handler_in_template(self):
        self.make({'app.js': 'function pick(i){}\nfunction row(i){ return `<b onclick="pick(${i})">x</b>`; }'})
        self.assertIn(('app.js#row', 'app.js#pick', 'AMBIGUOUS'), self.edges('handles'))


class TestCli(Base):
    SRC = {'app.js': 'function a(){ b(); }\nfunction b(){ c(); }\nfunction c(){}\n'
                     'function d(){}\nfunction e(){ if(1){ d(); } }\nfunction f(){}'}

    def setUp(self):
        self.make(self.SRC)
        self.assertEqual(self.run_cli('build', self.repo)[0], 0)

    def test_build_writes_valid_graph_deterministically(self):
        path = os.path.join(self.repo, '.rawabit', 'graph.json')
        with open(path, 'rb') as fh:
            first = fh.read()
        json.loads(first)
        self.run_cli('build', self.repo)
        with open(path, 'rb') as fh:
            self.assertEqual(first, fh.read())

    def test_callers_and_exit_codes(self):
        rc, out, _ = self.run_cli('callers', 'c', '--repo', self.repo)
        self.assertEqual(rc, 0)
        self.assertIn('app.js:2 app.js#b', out)
        self.assertEqual(self.run_cli('callers', 'zzz', '--repo', self.repo)[0], 4)

    def test_ambiguity_exit_3(self):
        self.make({'x.html': PAGE % ('', 'function post(){}'), 'y.html': PAGE % ('', 'function post(){}')})
        self.run_cli('build', self.repo)
        rc, out, _ = self.run_cli('explain', 'post', '--repo', self.repo)
        self.assertEqual(rc, 3)
        self.assertIn('x.html:2', out)
        self.assertEqual(self.run_cli('explain', 'x.html#post', '--repo', self.repo)[0], 0)

    def test_bare_method_name_finds_qualified(self):
        self.make({'m.js': 'const o={get(k){return k}};\nfunction u(){o.get(1)}\n'})
        self.run_cli('build', self.repo)
        rc, out, _ = self.run_cli('callers', 'get', '--repo', self.repo)
        self.assertEqual(rc, 0)
        self.assertIn('m.js:2 m.js#u', out)
        self.assertEqual(out, self.run_cli('callers', 'o.get', '--repo', self.repo)[1])

    def test_bare_method_name_ambiguous_lists_candidates(self):
        self.make({'m.js': 'const o={get(k){return k}};\nclass A{get(x){}}\nfunction u(){o.get(1)}\n'})
        self.run_cli('build', self.repo)
        rc, out, _ = self.run_cli('callers', 'get', '--repo', self.repo)
        self.assertEqual(rc, 3)
        self.assertIn('m.js#o.get', out)
        self.assertIn('m.js#A.get', out)
        self.assertEqual(self.run_cli('callers', 'nope.get', '--repo', self.repo)[0], 4)

    def test_function_name_beats_method_suffix(self):
        self.make({'m.js': 'const o={get(k){}};\nfunction get(){}\nfunction u(){get()}\n'})
        self.run_cli('build', self.repo)
        rc, out, _ = self.run_cli('callers', 'get', '--repo', self.repo)
        self.assertEqual(rc, 0)
        self.assertIn('m.js#u', out)

    def test_impact_closure(self):
        rc, out, _ = self.run_cli('impact', 'c', '--repo', self.repo)
        self.assertEqual(rc, 0)
        self.assertIn('app.js#b d=1', out)
        self.assertIn('app.js#a d=2', out)
        self.assertNotIn('app.js#e', out)

    def test_query_and_truncation(self):
        rc, out, _ = self.run_cli('query', 'a', '--repo', self.repo, '--max-tokens', '5')
        self.assertEqual(rc, 0)
        self.assertIn('output cut', out)
        self.assertEqual(self.run_cli('query', 'nothing_here', '--repo', self.repo)[0], 4)

    def test_missing_map_is_usage_error(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(self.run_cli('explain', 'a', '--repo', d)[0], 2)


class TestCriticFixes(Base):
    def build_cli(self, files):
        self.make(files)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cm.build_command(self.repo)

    def test_math_max_makes_no_inferred_edge(self):
        self.make({'app.js': 'const o = { max(a){ return a; } };\n'
                             'function f(){ return Math.max(1, 2); }\n'
                             'function g(){ return this.max(1); }'})
        self.assertFalse([e for e in self.g['edges'] if e['src'] == 'app.js#f' and e['kind'] == 'calls'])

    def test_console_warn_and_untracked_variable(self):
        self.make({'app.js': 'const S = { warn(){}, close(){} };\n'
                             'function f(bmp){ console.warn("x"); bmp.close(); }'})
        self.assertFalse([e for e in self.g['edges'] if e['src'] == 'app.js#f' and e['kind'] == 'calls'])

    def test_inferred_stays_in_same_file(self):
        self.make({'a.js': 'var o = { run(){} };\nfunction f(){ other.run(); }',
                   'b.js': 'var p = { run(){} };'})
        dsts = {e['dst'] for e in self.g['edges'] if e['src'] == 'a.js#f' and e['kind'] == 'calls'}
        self.assertFalse([d for d in dsts if d.startswith('b.js')])

    def test_impact_does_not_cross_elements(self):
        self.build_cli({'x.html': PAGE % ('<button id="b1"></button>',
                        'function apply(){}\n'
                        'document.getElementById("b1").addEventListener("click", apply);\n'
                        'function other(){ document.getElementById("b1").focus(); }\n'
                        'function other2(){ document.getElementById("b1").blur(); }')})
        rc, out, _ = self.run_cli('impact', 'apply', '--repo', self.repo)
        self.assertEqual(rc, 0)
        self.assertIn('x.html#b1', out)
        self.assertNotIn('x.html#other', out)

    def test_impact_depth_summary_and_god_limit(self):
        src = 'function target(){}\nfunction god(){ target(); }\n'
        src += ''.join('function c%d(){ god(); }\n' % i for i in range(45))
        src += 'function far(){ c0(); }\n'
        self.build_cli({'app.js': src})
        rc, out, _ = self.run_cli('impact', 'target', '--repo', self.repo, '--max-tokens', '4000')
        self.assertIn('by depth: d1=1 d2=0 d3=0', out)
        self.assertIn('by file: app.js=1', out)
        self.assertIn('god function not expanded: app.js#god', out)
        self.assertIn('45 more callers', out)
        self.assertNotIn('app.js#far', out)
        rc, out, _ = self.run_cli('impact', 'c0', '--repo', self.repo, '--depth', '1')
        self.assertIn('depth<=1', out)
        self.assertNotIn('app.js#far d=2', out)

    def test_destructured_param_is_binder(self):
        self.make({'app.js': 'function onRender(){}\n'
                             'function open({title, onRender}){ if(onRender) onRender(1); }'})
        self.assertFalse([e for e in self.g['edges'] if e['src'] == 'app.js#open' and e['kind'] == 'calls'])

    def test_assign_function_to_outer_variable(self):
        self.make({'app.js': 'let a = null, done = null;\n'
                             'function init(){ done = ()=>{ a = 1; }; }\n'
                             'function onMsg(){ if(done) done(); }'})
        self.assertIn(('app.js#onMsg', 'app.js#done', 'EXTRACTED'), self.edges('calls'))

    def test_handles_source_is_registering_function(self):
        self.make({'app.js': 'function onTap(){}\nfunction other(){}\n'
                             'function init(){ window.addEventListener("resize", onTap); }'})
        h = self.edges('handles')
        self.assertIn(('app.js#init', 'app.js#onTap', 'EXTRACTED'), h)
        self.assertFalse([1 for s, _, _ in h if s == 'app.js'])

    def test_explain_exported_name(self):
        self.build_cli({'core.js': 'window.Bridge = (function(){\n'
                                   'function realPost(){}\n'
                                   'return { post: realPost };\n'
                                   '})();\n'
                                   'function user(){ Bridge.post(); }'})
        rc, out, _ = self.run_cli('explain', 'Bridge.post', '--repo', self.repo)
        self.assertEqual(rc, 0)
        self.assertIn('core.js#realPost', out)

    def test_explain_groups_call_lines(self):
        self.build_cli({'app.js': 'function kpi(){}\nfunction box(){\n kpi();\n kpi();\n}'})
        rc, out, _ = self.run_cli('explain', 'box', '--repo', self.repo)
        self.assertEqual(out.count('app.js#kpi'), 1)
        self.assertIn('app.js#kpi :3,4 [calls EXTRACTED]', out)


class TestPython(Base):
    """The Python reader."""

    def calls(self):
        return {(e['src'], e['dst'], e['conf']) for e in self.g['edges'] if e['kind'] == 'calls'}

    def test_py_local_nested_and_shadow(self):
        self.make({'a.py': 'def f():\n    pass\n'
                           'def g(f2=f):\n    def inner():\n        f()\n    inner()\n'
                           'def h(f):\n    f()\n'})
        c = self.calls()
        self.assertIn(('a.py#g.inner', 'a.py#f', 'EXTRACTED'), c)
        self.assertIn(('a.py#g', 'a.py#g.inner', 'EXTRACTED'), c)
        self.assertFalse(any(s == 'a.py#h' for s, _, _ in c))         # the parameter f shadows the function
        self.assertIn(('a.py', 'a.py#f', 'EXTRACTED'), self.edges('references'))   # a default value is evaluated at module level
        kinds = {n['id']: n['kind'] for n in self.g['nodes']}
        self.assertEqual(kinds['a.py'], 'module')
        self.assertEqual(kinds['a.py#g.inner'], 'function')

    def test_py_local_binding_anywhere_in_function_shadows(self):
        self.make({'a.py': 'def L():\n    pass\ndef put():\n    L()\n    L = 1\n'})
        self.assertFalse(any(d == 'a.py#L' for _, d, _ in self.calls()))

    def test_py_class_scope_invisible_and_self_calls(self):
        self.make({'a.py': 'def m():\n    pass\n'
                           'class B:\n    def base(self):\n        pass\n'
                           'class C(B):\n    def m(self):\n        pass\n'
                           '    def run(self):\n        m()\n        self.m()\n        self.base()\n        self.nope()\n'})
        c = self.calls()
        self.assertIn(('a.py#C.run', 'a.py#m', 'EXTRACTED'), c)          # m() does not see the class scope
        self.assertIn(('a.py#C.run', 'a.py#C.m', 'INFERRED'), c)
        self.assertIn(('a.py#C.run', 'a.py#B.base', 'INFERRED'), c)
        self.assertEqual(len([1 for s, _, _ in c if s == 'a.py#C.run']), 3)
        self.assertEqual({n['id']: n['kind'] for n in self.g['nodes']}['a.py#C.m'], 'method')

    def test_py_imports_across_files(self):
        self.make({'pkg/__init__.py': '', 'pkg/util.py': 'def f():\n    pass\nclass K:\n    def s(self):\n        pass\n',
                   'pkg/rel.py': 'from .util import f as ff\ndef a():\n    ff()\n',
                   'main.py': 'import pkg.util\nimport pkg.util as u\nfrom pkg.util import K\nimport json, os\n'
                              'def run():\n    u.f()\n    pkg.util.f()\n    K()\n    K.s(None)\n'
                              '    json.dumps(1)\n    os.path.join("a")\n'})
        c = self.calls()
        self.assertIn(('pkg/rel.py#a', 'pkg/util.py#f', 'EXTRACTED'), c)
        for d in ('pkg/util.py#f', 'pkg/util.py#K', 'pkg/util.py#K.s'):
            self.assertIn(('main.py#run', d, 'EXTRACTED'), c)
        self.assertEqual(len([1 for s, _, _ in c if s == 'main.py#run']), 3)    # the external call makes no edge; u.f and pkg.util.f make one edge

    def test_py_references_values(self):
        self.make({'a.py': 'def key(r):\n    return r\ndef dec(fn):\n    return fn\n'
                           '@dec\ndef w():\n    pass\n'
                           'rows = sorted([3], key=key)\nTABLE = {"k": key}\nrows.sort(key=lambda r: key(r))\n'})
        refs = self.edges('references')
        self.assertIn(('a.py', 'a.py#key', 'EXTRACTED'), refs)
        self.assertIn(('a.py', 'a.py#dec', 'EXTRACTED'), refs)
        self.assertIn(('a.py', 'a.py#key', 'EXTRACTED'), self.calls())      # inside a lambda: attributed to the module
        lines = [e['line'] for e in self.g['edges'] if e['dst'] == 'a.py#key' and e['kind'] == 'references']
        self.assertEqual(sorted(lines), [8, 9])

    def test_py_call_not_double_counted(self):
        self.make({'a.py': 'def f():\n    pass\nf()\n'})
        es = [e for e in self.g['edges'] if e['dst'] == 'a.py#f' and e['kind'] != 'defines']
        self.assertEqual([(e['kind'], e['line']) for e in es], [('calls', 3)])

    def test_py_redefinition_ambiguous(self):
        self.make({'a.py': 'def f():\n    pass\ndef f():\n    pass\nf()\n'})
        self.assertIn('a.py#f:1', self.ids())
        self.assertIn('a.py#f:3', self.ids())
        self.assertEqual({c for _, _, c in self.calls()}, {'AMBIGUOUS'})

    def test_py_module_level_and_def_in_loop(self):
        self.make({'a.py': 'for y in [1, 2]:\n    def put(v):\n        pass\n    put(y)\n'
                           'comp = [put(x) for x in range(2)]\nput = None\n'})
        self.assertIn('a.py#put', self.ids())
        c = self.calls()
        self.assertIn(('a.py', 'a.py#put', 'EXTRACTED'), c)

    def test_py_comprehension_var_does_not_shadow(self):
        self.make({'a.py': 'def money(v):\n    return v\ndef sec():\n    x = [money for money in [1]]\n    return money(2)\n'})
        self.assertIn(('a.py#sec', 'a.py#money', 'EXTRACTED'), self.calls())

    def test_py_object_member_without_type_makes_no_edge(self):
        self.make({'a.py': 'class W:\n    def cell(self):\n        pass\n'
                           'def f(ws, r):\n    ws.cell(1)\n    r.get("a")\n'})
        self.assertFalse(any(s == 'a.py#f' for s, _, _ in self.calls()))

    def test_py_syntax_error_does_not_stop_build(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.make({'bad.py': 'def (:\n', 'ok.py': 'def f():\n    pass\nf()\n'})
        self.assertEqual(self.g['meta']['parse_errors'], 1)
        self.assertIn('bad.py', self.ids())
        self.assertIn(('ok.py', 'ok.py#f', 'EXTRACTED'), self.calls())

    def test_py_cli_impact_and_ambiguity(self):
        self.make({'b.py': 'def code_key(r):\n    return r\ndef parse(s):\n    return s\n'
                           'def desc(k):\n    return parse(k)\nrows = sorted([1], key=code_key)\nprint(desc(1))\n',
                   'g.py': 'def code_key(r):\n    return r\n'})
        self.assertEqual(self.run_cli('build', self.repo)[0], 0)
        rc, out, _ = self.run_cli('impact', 'parse', '--repo', self.repo)
        self.assertEqual(rc, 0)
        self.assertIn('b.py#desc', out)
        self.assertIn('module b.py', out)
        rc, out, _ = self.run_cli('callers', 'code_key', '--repo', self.repo)
        self.assertEqual(rc, 3)
        rc, out, _ = self.run_cli('callers', 'b.py#code_key', '--repo', self.repo)
        self.assertIn('[references EXTRACTED]', out)

    def test_py_skip_dirs_apply_to_python_only(self):
        self.make({'env/app.js': 'function f(){}', 'venv/lib.py': 'def x():\n    pass\n', 'a.py': ''})
        self.assertIn('env/app.js#f', self.ids())
        self.assertNotIn('venv/lib.py', self.ids())

    def test_py_deep_statement_keeps_rest_of_file(self):
        deep = 'def tail():\n    pass\nx = ' + '+'.join(['tail()'] * 3000) + '\ndef after():\n    tail()\n'
        with contextlib.redirect_stderr(io.StringIO()):
            self.make({'deep.py': deep})
        if sys.version_info < (3, 12):
            # Before 3.12 ast.parse itself overflows on this input, so only the module node survives.
            self.assertEqual(self.g['meta']['parse_errors'], 1)
            self.assertIn('deep.py', self.ids())
            return
        self.assertIn('deep.py#after', self.ids())
        self.assertIn(('deep.py#after', 'deep.py#tail', 'EXTRACTED'), self.calls())

    def test_py_staticmethod_and_inner_self_not_inferred(self):
        self.make({'a.py': 'class C:\n    def helper(self):\n        pass\n'
                           '    @staticmethod\n    def s(x):\n        x.helper()\n'
                           '    def n(self):\n        def inner(self):\n            self.helper()\n        return inner\n'})
        self.assertEqual(self.calls(), set())

    def test_py_match_capture_is_local(self):
        self.make({'a.py': 'def f():\n    pass\ndef h(v):\n    match v:\n        case [f]:\n            f()\n'})
        self.assertEqual(self.calls(), set())

    def test_py_package_reexport_via_dotted_import(self):
        self.make({'pkg/__init__.py': 'from .impl import f\n', 'pkg/impl.py': 'def f():\n    pass\n',
                   'main.py': 'import pkg.impl\ndef a():\n    pkg.f()\n'})
        self.assertIn(('main.py#a', 'pkg/impl.py#f', 'EXTRACTED'), self.calls())

    def test_py_impact_shows_module_call_lines(self):
        self.make({'s.py': 'def setf(c):\n    pass\nsetf(1)\nx = 2\nsetf(3)\n'})
        self.assertEqual(self.run_cli('build', self.repo)[0], 0)
        rc, out, _ = self.run_cli('impact', 'setf', '--repo', self.repo)
        self.assertIn('module s.py d=1 at :3,5', out)

    def test_js_only_repo_meta_unchanged(self):
        self.make({'app.js': 'function f(){}'})
        self.assertNotIn('py_files', self.g['meta'])


class TestBuild(Base):
    """Incremental builds, CODE_MAP.md, path, nesting limits, cross-frame edges, atomic writes and param calls."""

    def build(self):
        rc, out, err = self.run_cli('build', self.repo)
        self.assertEqual(rc, 0, err)
        return out

    def read(self, name, mode='r'):
        with open(os.path.join(self.repo, '.rawabit', name), mode) as fh:
            return fh.read()

    def write(self, rel, text):
        with open(os.path.join(self.repo, rel), 'w', encoding='utf-8') as fh:
            fh.write(text)

    # -- fingerprint
    def test_fingerprint_second_build_is_up_to_date(self):
        self.make({'app.js': 'function a(){ b(); }\nfunction b(){}'})
        self.assertIn('parsed=1', self.build())
        first = self.read('graph.json', 'rb')
        self.assertEqual(self.build().strip(), 'up to date, parsed=0')
        out = self.run_cli('build', self.repo, '--full')[1]
        self.assertIn('parsed=1', out)
        self.assertEqual(first, self.read('graph.json', 'rb'))
        self.assertNotIn('fingerprint', first.decode())
        self.assertNotIn('parsed', first.decode())

    def test_fingerprint_change_delete_add_match_fresh_full_build(self):
        files = {'p.html': PAGE % ('', 'function a(){ b(); }'), 'lib.js': 'function b(){}'}
        self.make(files)
        self.build()
        self.write('lib.js', 'function b(){ c(); }\nfunction c(){}')                 # modify
        os.remove(os.path.join(self.repo, 'lib.js'))                                     # delete
        self.write('new.js', 'function b(){}')                                           # add, loaded by the html
        self.write('p.html', PAGE % ('<script src="new.js"></script>', 'function a(){ b(); }'))
        self.assertIn('parsed=2', self.build())
        inc = self.read('graph.json', 'rb'), self.read('CODE_MAP.md', 'rb')
        fresh = {'p.html': PAGE % ('<script src="new.js"></script>', 'function a(){ b(); }'),
                 'new.js': 'function b(){}'}
        repo1 = self.repo
        self.make(fresh)
        self.build()
        self.assertEqual(inc, (self.read('graph.json', 'rb'), self.read('CODE_MAP.md', 'rb')))
        self.assertNotIn('lib.js', inc[0].decode())
        self.assertNotEqual(repo1, self.repo)

    def test_fingerprint_corrupt_or_tool_change_rebuilds(self):
        self.make({'app.js': 'function a(){}'})
        self.build()
        with open(os.path.join(self.repo, '.rawabit', 'fingerprint'), 'wb') as fh:
            fh.write(b'\xff\xfe garbage')
        self.assertIn('parsed=1', self.build())
        orig = cm.fingerprints
        cm.fingerprints = lambda repo: (orig(repo)[0], 'other-tool-version')
        try:
            self.assertIn('parsed=1', self.build())
        finally:
            cm.fingerprints = orig

    # -- CODE_MAP.md
    def test_codemap_sections_budget_and_determinism(self):
        self.make({'p.html': PAGE % ('<script src="lib.js"></script>', 'function a(){ b(); b(); h(); }\n'
                                     'function h(){ x.y(); }\n(function boot(){ })();'),
                   'lib.js': 'function b(){}\nfunction unused(){}\nvar T = {m: function(){}};',
                   'sub/w.js': 'function y(){}\nfunction caller(){ q.y(); }'})
        self.build()
        md = self.read('CODE_MAP.md')
        # 'Surprising links' has no heading when empty; 'File coupling' and the content fingerprint are always present
        for sec in ('## Summary', '## God nodes', '## File coupling', '## Ambiguous edges',
                    '## Dead-code candidates', '## Suggested questions', 'Content fingerprint: '):
            self.assertIn(sec, md)
        self.assertNotIn('## Surprising links', md)
        self.assertLessEqual(cm.est_tokens(md), 2000)
        dead = md.split('## Dead-code candidates')[1].split('##')[0]
        self.assertIn('lib.js#unused', dead)
        self.assertNotIn('boot', dead)                            # named IIFE
        self.assertNotIn('T.m', dead)                             # method inside an object literal
        self.run_cli('build', self.repo, '--full')
        self.assertEqual(md, self.read('CODE_MAP.md'))

    def test_codemap_surprising_skips_loaded_scripts(self):
        self.make({'p.html': PAGE % ('<script src="lib.js"></script>', 'function a(){ b(); }'),
                   'lib.js': 'function b(){}',
                   'other.js': 'var O = {}; O.k = function(){}; function z(){ O.k(); }',
                   'q.js': 'function w(){ q.k(); }\nvar q = {k: function(){}};'})
        g = self.g
        md = cm.code_map_md(g, set(), '0' * 64)
        surp = md.split('## Surprising links')[1].split('##')[0] if '## Surprising links' in md else ''
        self.assertNotIn('p.html#a', surp)                        # b comes from a library loaded with <script src>: expected
        self.assertIn('| p.html | lib.js | 1 |  |', md)           # but it does show up in file coupling

    def test_codemap_surprising_scores_inferred_cross_file(self):
        g = {'meta': {'files': 2, 'nodes': 2, 'edges': 1, 'by_conf': {'INFERRED': 1}},
             'nodes': [{'id': 'a.html#f', 'kind': 'function', 'file': 'a.html', 'line': 1, 'end': 1, 'name': 'f'},
                       {'id': 'x/b.js#g', 'kind': 'function', 'file': 'x/b.js', 'line': 1, 'end': 1, 'name': 'g'}],
             'edges': [{'src': 'a.html#f', 'dst': 'x/b.js#g', 'kind': 'calls', 'conf': 'INFERRED',
                        'file': 'a.html', 'line': 1}]}
        md = cm.code_map_md(g, set(), '0' * 64)
        self.assertIn('`a.html#f` -> `x/b.js#g` [calls INFERRED] a.html:1 score 6', md)   # 2 + 2 for extension + 2 for folder

    def test_codemap_many_dead_shows_count_and_largest(self):
        self.make({'app.js': ''.join('function f%d(){\n%s}\n' % (k, '\n' * k) for k in range(35))})
        md = cm.code_map_md(self.g, set(), '0' * 64)
        dead = md.split('## Dead-code candidates (approximate): 35')[1].split('##')[0]
        self.assertEqual(dead.count('- app.js:'), 5)
        self.assertIn('app.js#f34', dead)

    # -- path
    def test_path_forward_reverse_none_and_ambiguity(self):
        self.make({'app.js': 'function a(){ b(); }\nfunction b(){ c(); }\nfunction c(){}\nfunction lone(){}',
                   'x.html': PAGE % ('', 'function dup(){}'), 'y.html': PAGE % ('', 'function dup(){}')})
        self.build()
        rc, out, _ = self.run_cli('path', 'a', 'c', '--repo', self.repo)
        self.assertEqual(rc, 0)
        self.assertEqual(out.splitlines()[1:], ['app.js:1 app.js#a -calls/EXTRACTED->',
                                                'app.js:2 app.js#b -calls/EXTRACTED->', 'app.js:3 app.js#c'])
        self.assertEqual(out.splitlines()[0], 'path (2 steps):')
        self.assertEqual(self.run_cli('path', 'a', 'b', '--repo', self.repo)[1].splitlines()[0], 'path (1 step):')
        rc, out, _ = self.run_cli('path', 'c', 'a', '--repo', self.repo)
        self.assertEqual(rc, 0)
        self.assertIn('reverse path', out)
        rc, _, err = self.run_cli('path', 'a', 'lone', '--repo', self.repo)
        self.assertEqual(rc, 4)
        self.assertIn('no path', err)
        self.assertEqual(self.run_cli('path', 'dup', 'a', '--repo', self.repo)[0], 3)
        self.assertEqual(self.run_cli('path', 'a', 'zzz', '--repo', self.repo)[0], 4)
        rc, out, _ = self.run_cli('path', 'b', 'b', '--repo', self.repo)
        self.assertEqual(rc, 0)
        self.assertIn('zero-length path', out)

    # -- deep nesting
    def test_nesting_deep_nesting_does_not_crash(self):
        deep = ''.join('function f%d(){' % k for k in range(400)) + '}' * 400
        objs = 'var o = ' + ''.join('{k: function(){ return ' for _ in range(400)) + '1' + '}}' * 400 + ';'
        page = '<html><body><script>%s</script><script>function ok(){ g(); }\nfunction g(){}</script></body></html>'
        with contextlib.redirect_stderr(io.StringIO()):
            self.make({'deep.js': deep, 'objs.js': objs, 'p.html': page % deep, 'fine.js': 'function x(){}'})
        self.assertEqual(self.g['meta']['errors'], 3)
        self.assertIn('deep.js', self.ids())
        self.assertIn('fine.js#x', self.ids())
        self.assertIn(('p.html#ok', 'p.html#g', 'EXTRACTED'), self.edges('calls'))   # the other block is intact
        self.assertIn('deep.js#f0', self.ids())                  # only what lies beyond the limit is skipped, not the whole file

    def test_nesting_overflow_keeps_rest_of_file_and_reports_line(self):
        deep = ''.join('function f%d(){' % k for k in range(400)) + '}' * 400
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.make({'deep.js': 'function keep(){}\nfunction user(){ keep(); }\n' + deep + '\nfunction after(){ keep(); }',
                       'arr.js': 'function k2(){}\nvar a = ' + '()=>' * 600 + '1;\nfunction u2(){ k2(); }',
                       'st.js': 'function k3(){}\n' + 'setTimeout(function(){ ' * 300 + '}, 1)' * 300 + ';\nfunction u3(){ k3(); }',
                       'p.html': '<html><body><script>function h1(){}\n' + deep + '\nfunction h2(){ h1(); }</script></body></html>'})
        calls = self.edges('calls')
        for e in (('deep.js#user', 'deep.js#keep'), ('deep.js#after', 'deep.js#keep'), ('arr.js#u2', 'arr.js#k2'),
                  ('st.js#u3', 'st.js#k3'), ('p.html#h2', 'p.html#h1')):
            self.assertIn(e + ('EXTRACTED',), calls)
        self.assertEqual(self.g['meta']['errors'], 4)
        self.assertIn('deep.js:3 ', err.getvalue())               # the line of the nesting, not :1

    # -- script inside an HTML comment
    def test_html_comment_script_ignored(self):
        html = ('<html><body><!-- <script>function ghost(){}</script> -->\n'
                '<!--\n<script src="old.js"></script>\n<script>function ghost2(){}</script>\n-->\n'
                '<script>var s = "<!--"; function afterStr(){}</script>\n'
                '<script>/* <!-- */ function afterTrick(){}</script>\n'
                '<!-- unclosed <script>function ghost3(){}</script></body></html>')
        self.make({'p.html': html, 'old.js': 'function o(){}'})
        ids = self.ids()
        for x in ('ghost', 'ghost2', 'ghost3'):
            self.assertNotIn('p.html#' + x, ids)
        self.assertIn('p.html#afterStr', ids)
        self.assertIn('p.html#afterTrick', ids)
        self.assertEqual(self.edges('loads'), set())

    # -- cross_frame
    def test_frame_cross_frame_hosts_from_js(self):
        self.make({'index.html': PAGE % ('<iframe id="f"></iframe>',
                                         "function go(){}\nfunction show(){ $('f').setAttribute('src', 'projects.html?embed=1'); }"),
                   'host2.html': PAGE % ('', "function go(){}\nfunction s(){ document.body.innerHTML = '<iframe src=\"sub.html\"></iframe>'; }"),
                   'host3.html': PAGE % ('', "function go(){}\nfunction s(f){ f.src = 'x/emb.html#a'; }"),
                   'projects.html': PAGE % ('', 'function t(){ window.parent.go(); }'),
                   'sub.html': PAGE % ('', 'function t(){ parent.go(); }'),
                   'x/emb.html': PAGE % ('', 'function t(){ parent.go(); }'),
                   'pulse.html': PAGE % ('', 'function t(){ window.parent.go(); }')})
        cf = self.edges('cross_frame')
        self.assertEqual(cf, {('projects.html#t', 'index.html#go', 'INFERRED'),
                              ('sub.html#t', 'host2.html#go', 'INFERRED'),
                              ('x/emb.html#t', 'host3.html#go', 'INFERRED')})
        self.assertEqual(self.g['meta']['unresolved_cross_frame'], 1)       # pulse has no host: no edge

    def test_frame_top_resolves_to_root_host(self):
        self.make({'root.html': PAGE % ('<iframe src="mid.html"></iframe>', 'function go(){}'),
                   'mid.html': PAGE % ('<iframe src="leaf.html"></iframe>', 'function go(){}'),
                   'leaf.html': PAGE % ('', 'function t(){ window.top.go(); parent.go(); }')})
        cf = self.edges('cross_frame')
        self.assertEqual(cf, {('leaf.html#t', 'root.html#go', 'INFERRED'), ('leaf.html#t', 'mid.html#go', 'INFERRED')})

    # -- kind prefix
    def test_kind_prefix_word_does_not_match_all(self):
        self.make({'a.html': PAGE % ('', "function s(){ post({action:'state_set'}); post({action:'x'}); }\n"
                                         "function post(b){}\nvar A = {run: function(){}}; var B = {run: function(){}};")})
        self.build()
        self.assertEqual(self.run_cli('explain', 'endpoint', '--repo', self.repo)[0], 4)
        self.assertEqual(self.run_cli('explain', 'endpoint:state_set', '--repo', self.repo)[0], 0)
        self.assertEqual(self.run_cli('explain', 'page', '--repo', self.repo)[0], 4)

    def test_kind_prefix_line_suffixed_ids_still_resolve(self):
        self.make({'a.js': 'function o(){ function run(){} }\nfunction p(){ function run(){} }\n'
                           'function q(){ if(1){ var run = function(){}; } }\nfunction q2(){}'})
        ids = sorted(i for i in self.ids() if '#run' in i)
        self.assertEqual(len(ids), 3)
        g = cm.Graph.__new__(cm.Graph)
        g.nodes = {n['id']: n for n in self.g['nodes']}
        g.modules = {}
        self.assertEqual(len(g.find('a.js#run')), 3)

    # -- atomic write
    def test_atomic_write_keeps_old_file_on_failure(self):
        self.make({'app.js': 'function a(){}'})
        self.build()
        old = self.read('graph.json', 'rb')
        self.write('app.js', 'function a(){}\nfunction b(){}')
        orig = cm.os.replace

        def boom(a, b):
            raise OSError('disk full')
        cm.os.replace = boom
        try:
            with self.assertRaises(OSError):
                self.run_cli('build', self.repo)
        finally:
            cm.os.replace = orig
        self.assertEqual(old, self.read('graph.json', 'rb'))
        self.assertEqual([x for x in os.listdir(os.path.join(self.repo, '.rawabit')) if x.endswith('.tmp')], [])
        self.assertIn('parsed=1', self.build())                  # the fingerprint was not written, so the build is redone

    # -- calls_param
    def test_param_calls_param_key_position_optional_and_member(self):
        self.make({'app.js': 'function open({title, onRender}){ onRender(1); }\n'
                             'function run(cb, x){ cb?.(); }\n'
                             'function sheet(opts){ opts.onClose(); }\n'
                             'function fillX(){}\nfunction fillY(){}\nfunction fillZ(){}\n'
                             'function a(){ open({title: 1, onRender: fillX}); run(fillY, 2); sheet({onClose: fillZ}); }\n'
                             'function b(){ open({onRender: function(){ }});\n open({onRender(){ }}); }'})
        cp = self.edges('calls_param')
        self.assertIn(('app.js#open', 'app.js#fillX', 'INFERRED'), cp)
        self.assertIn(('app.js#run', 'app.js#fillY', 'INFERRED'), cp)
        self.assertIn(('app.js#sheet', 'app.js#fillZ', 'INFERRED'), cp)
        self.assertEqual(len([e for e in cp if e[0] == 'app.js#open' and e[1].startswith('app.js#onRender@b')]), 2)
        self.assertNotIn(('app.js#run', 'app.js#fillX', 'INFERRED'), cp)
        self.make({'app.js': 'function run(cb){ cb(); }\nfunction k(){}\nfunction z(){ run(k); }'})
        self.assertIn(('app.js#run', 'app.js#k', 'INFERRED'), self.edges('calls_param'))
        self.make({'app.js': 'function use(){ go(); }\nfunction go(){}'})
        self.assertIn(('app.js#use', 'app.js#go', 'EXTRACTED'), self.edges('calls'))

    def test_param_ambiguous_receiver_makes_no_edge(self):
        self.make({'p.html': PAGE % ('<script src="a.js"></script><script src="b.js"></script>',
                                     'function fillX(){}\nfunction z(){ run(fillX); }'),
                   'a.js': 'function run(cb){ cb(); }', 'b.js': 'function run(cb){ cb(); }'})
        self.assertEqual(self.edges('calls_param'), set())

    def test_param_optional_call_is_a_call(self):
        self.make({'app.js': 'function f(){}\nfunction g(){ f?.(); }'})
        self.assertIn(('app.js#g', 'app.js#f', 'EXTRACTED'), self.edges('calls'))

    # -- frames, comments, keywords, dead code, corrupt graph
    def test_frame_local_parent_or_top_is_not_a_frame(self):
        self.make({'h.html': PAGE % ('<iframe src="c.html"></iframe>', 'function render(){}\nfunction go(){}'),
                   'c.html': PAGE % ('', 'function draw(rows){ const top = pick(rows); top.render(); }\n'
                                         'function mk(parent){ parent.go(); }\nfunction pick(r){ return r; }\n'
                                         'function real(){ window.top.go(); parent.render(); }')})
        self.assertEqual(self.edges('cross_frame'), {('c.html#real', 'h.html#go', 'INFERRED'),
                                                     ('c.html#real', 'h.html#render', 'INFERRED')})

    def test_comment_marker_inside_attribute_and_unclosed_comment(self):
        html = ('<html><body><input placeholder="<!-- tip">\n<script>function a1(){}\nfunction a3(){ a1(); }</script>\n'
                '<!-- unclosed <iframe src="b.html"></iframe><div id="hid"></div></body></html>')
        self.make({'a.html': html, 'b.html': PAGE % ('', 'function pb(){ parent.a1(); }')})
        self.assertIn(('a.html#a3', 'a.html#a1', 'EXTRACTED'), self.edges('calls'))
        self.assertEqual(self.edges('cross_frame'), set())          # an iframe inside an unclosed comment embeds nothing
        self.assertNotIn('a.html#hid', ' '.join(self.ids()))

    def test_contextual_keywords_called_as_functions(self):
        self.make({'app.js': 'function u(){ const set = (k, v) => {}; set(1, 2); }\n'
                             'var A = (function(){ function get(k){ return k; } return { load(){ return get(1); },\n'
                             ' get(k){ return k; }, get size(){ return 1; } }; })();\n'
                             'var f = async (x) => x;\nfunction w(){ for (const a of (arr)) {} }'})
        calls = self.edges('calls')
        self.assertIn(('app.js#u', 'app.js#set', 'EXTRACTED'), calls)
        self.assertIn(('app.js#A.load', 'app.js#get', 'EXTRACTED'), calls)
        self.assertIn('app.js#A.get', self.ids())                  # get(k){} is still a method
        self.assertFalse([e for e in calls if e[1].endswith(('#async', '#of'))])

    def test_dead_section_and_question_agree(self):
        self.make({'app.js': 'function used(){}\nfunction a(){ used(); }\nvar T = {go: function(){}};\n'
                             'function orphan(){}\n(function boot(){})();'})
        self.build()
        md = self.read('CODE_MAP.md')
        n = int(md.split('## Dead-code candidates (approximate): ')[1].split('\n')[0])
        q = [l for l in md.splitlines() if 'dead-code candidates above' in l]
        self.assertEqual(len(q), 1)
        self.assertIn(' %d dead-code candidates above' % n, q[0])
        self.assertNotIn('T.go', q[0])
        self.assertTrue(q[0].endswith('): dead, or called dynamically?'))

    def test_improve_gods_in_out_coupling_and_grouped_ambiguity(self):
        lib = 'function h(){}\n' + ''.join('function c%d(){ h(); }\n' % k for k in range(6))
        page = 'function run(k){ M[k](); }\nvar M = {x: function(){}, y: function(){}, z: function(){}};\nfunction q(){ c0(); c1(); }'
        self.make({'p.html': PAGE % ('<script src="lib.js"></script><script src="lib2.js"></script>', page),
                   'lib.js': lib, 'lib2.js': 'function w(){ h(); }'})
        md = cm.code_map_md(self.g, set(), '0' * 64)
        self.assertIn('`lib.js#h`: 7 neighbours (in 7, out 0)', md)
        self.assertIn('| p.html | lib.js | 2 |  |', md)
        self.assertIn('| lib2.js | lib.js | 1 | library -> library: fixes the load order |', md)
        amb = md.split('## Ambiguous edges: ')[1].split('##')[0]
        self.assertTrue(amb.startswith('3 at 1 site\n'))          # one site = one line, however many candidates it has
        self.assertEqual(amb.count('\n- '), 1)
        self.assertIn('`p.html#run` -> 3 candidates [calls]: `p.html#M.x`, `p.html#M.y`, `p.html#M.z`', amb)

    def test_corrupt_or_missing_graph(self):
        self.make({'app.js': 'function a(){}'})
        self.build()
        gp = os.path.join(self.repo, '.rawabit', 'graph.json')
        with open(gp, 'w') as fh:
            fh.write('not json {')
        rc, out, err = self.run_cli('explain', 'a', '--repo', self.repo)
        self.assertEqual(rc, 2)
        self.assertIn('corrupt map', err)
        self.assertNotIn('Traceback', err)
        self.assertIn('parsed=1', self.build())                  # the fingerprint does not accept a corrupt graph.json
        self.assertEqual(self.run_cli('explain', 'a', '--repo', self.repo)[0], 0)
        os.remove(gp)
        self.assertIn('parsed=1', self.build())                  # nor a missing one
        self.assertEqual(self.build().strip(), 'up to date, parsed=0')



TWO_CLIQUES = ('function a1(){ a2(); a3(); }\nfunction a2(){ a3(); a1(); }\nfunction a3(){ a1(); }\n'
               'function b1(){ b2(); b3(); }\nfunction b2(){ b3(); }\nfunction b3(){ b1(); a1(); }\n'
               'function lone(){}\nvar K = 1;')


class TestAnalysis(Base):
    """Communities, betweenness, the CODE_MAP.md sections built on them, and graph.html."""
    build, read = TestBuild.build, TestBuild.read

    def comm(self, nid):
        return next(n for n in self.g['nodes'] if n['id'] == nid).get('community', 'absent')

    # -- communities
    def test_louvain_two_cliques_numbered_and_deterministic(self):
        self.make({'app.js': TWO_CLIQUES})
        info = cm.analyze(self.g)
        self.assertEqual([self.comm('app.js#' + x) for x in ('a1', 'a2', 'a3', 'b1', 'b2', 'b3')], [1, 1, 1, 2, 2, 2])
        self.assertEqual(sorted(info['comms']), [1, 2])
        # determinism: reversed edge order and a second run give the same partition
        nodes = sorted(n['id'] for n in self.g['nodes'] if n['kind'] == 'function')
        _, w, _ = cm.flow_pairs({n['id']: n for n in self.g['nodes']}, self.g['edges'])
        _, w2, _ = cm.flow_pairs({n['id']: n for n in self.g['nodes']}, self.g['edges'][::-1])
        linked = sorted(set(x for p in w for x in p))
        self.assertEqual(cm.louvain(linked, w), cm.louvain(linked, w2))
        g2 = json.loads(json.dumps({k: v for k, v in self.g.items() if k != '_analysis'}))
        g2['edges'].reverse()
        cm.analyze(g2)
        self.assertEqual([n.get('community') for n in g2['nodes']], [n.get('community') for n in self.g['nodes']])
        self.assertIn('app.js#lone', nodes)

    def test_isolated_is_null_and_non_functions_have_no_field(self):
        self.make({'app.js': TWO_CLIQUES})
        self.build()
        g = json.loads(self.read('graph.json'))
        byid = {n['id']: n for n in g['nodes']}
        self.assertIn('community', byid['app.js#lone'])
        self.assertIsNone(byid['app.js#lone']['community'])
        self.assertTrue(all('community' not in n for n in g['nodes'] if n['kind'] not in ('function', 'method')))

    def test_cohesion_label_and_thin(self):
        nodes = {i: {'id': i, 'name': i, 'kind': 'function', 'file': 'f.js', 'community': 1} for i in 'abcde'}
        nodes['x'] = {'id': 'x', 'name': 'x', 'kind': 'function', 'file': 'g.js', 'community': 2}
        w = {('a', 'b'): 1, ('a', 'c'): 1, ('a', 'd'): 2, ('d', 'e'): 1, ('a', 'x'): 1, ('b', 'x'): 1, ('c', 'x'): 1}
        out = {'a': {'b', 'c', 'd'}, 'd': {'a', 'e'}, 'x': {'a', 'b', 'c'}}
        t = cm.comm_table(nodes, w, out)
        self.assertAlmostEqual(t[1]['cohesion'], 4 / 7)              # 4 internal pairs, 3 crossing
        self.assertEqual(t[1]['label'], 'a, d')                       # out-degree inside the community: a=3, d=2
        self.assertEqual((t[1]['file'], t[1]['share']), ('f.js', 1.0))
        self.assertEqual(t[2]['cohesion'], 0.0)
        self.assertEqual(t[2]['label'], 'x')                          # a community with no coordinator: fall back to all members

    def test_label_skips_helpers_and_is_unique(self):
        def fn(i, c, f='f.js'):
            return {'id': i, 'name': i.split('#')[-1], 'kind': 'function', 'file': f, 'community': c}
        nodes = {i: fn(i, 1) for i in ('run', 'step', 'p', 'esc', 'k')}
        nodes.update(go=fn('go', 2, 'g.js'), z=fn('z', 3, 'h.js'))
        out = {'run': {'step', 'esc', 'p'}, 'step': {'esc'}, 'p': {'esc'}, 'k': {'step', 'p', 'run'},
               'go': {'esc', 'k'}, 'z': {'esc', 'k'}}
        w = {}
        for a, bs in out.items():
            for b in bs:
                w[tuple(sorted((a, b)))] = 1
        t = cm.comm_table(nodes, w, out)
        self.assertEqual(t[1]['members'][0], 'run')
        self.assertEqual(t[1]['label'], 'run, p')   # esc has no internal callee, and k is called from two other communities: both are helpers
        dup = {'f1.js#a': fn('f1.js#a', 1, 'f1.js'), 'f1.js#b': fn('f1.js#b', 1, 'f1.js'),
               'f2.js#a': fn('f2.js#a', 2, 'f2.js'), 'f2.js#b': fn('f2.js#b', 2, 'f2.js')}
        out = {'f1.js#a': {'f1.js#b'}, 'f2.js#a': {'f2.js#b'}}
        t = cm.comm_table(dup, {('f1.js#a', 'f1.js#b'): 1, ('f2.js#a', 'f2.js#b'): 1}, out)
        self.assertEqual([t[1]['label'], t[2]['label']], ['a, b', 'a, b (f2.js)'])

    # -- directed betweenness
    def test_directed_betweenness_chain_and_star(self):
        out = {'a': {'b'}, 'b': {'c'}}
        self.assertEqual(cm.betweenness({'a', 'b', 'c'}, out), {'a': 0.0, 'b': 1.0, 'c': 0.0})
        star = {'x': {'h'}, 'y': {'h'}, 'h': {'p', 'q'}}
        bc = cm.betweenness({'x', 'y', 'h', 'p', 'q'}, star)
        self.assertEqual(bc['h'], 4.0)
        self.assertEqual(bc['p'], 0.0)
        self.assertEqual(cm.betweenness({'a', 'b', 'c'}, {'b': {'a', 'c'}})['b'], 0.0)   # a source, not a bridge

    # -- CODE_MAP.md and commands
    def test_code_map_md_communities_bridges_copyright(self):
        self.make({'app.js': TWO_CLIQUES})
        self.build()
        md = self.read('CODE_MAP.md')
        self.assertEqual(md.splitlines()[0], '<!-- Copyright (c) 2026 msellouh -->')
        self.assertEqual(md.splitlines()[1], '# CODE_MAP')
        self.assertIn('## Communities: 2 (0 with >=5 nodes) + 1 isolated function', md)
        self.assertIn('| 1 | a1, a2 | 3 |', md)
        self.assertIn('`rawabit community N`', md)
        q = md.split('## Suggested questions')[1]
        self.assertIn('Bridges', q)
        self.assertIn('`app.js#a1` (', q)                            # b3 -> a1 makes a1 a bridge
        self.assertRegex(q, r'`app\.js#a1` \(\d+\) app\.js:1')         # file:line next to the bridge
        self.assertLessEqual(cm.est_tokens(md), cm.MD_BUDGET)

    def test_thin_community_question(self):
        g = {'meta': {'files': 1, 'nodes': 0, 'edges': 0, 'by_conf': {}}, 'edges': [], 'nodes': []}
        info = {'isolated': 0, 'bc': {}, 'comms': {1: {'n': 1, 'size': 6, 'label': 'p, q', 'cohesion': 0.3,
                                                       'file': 'f.js', 'share': 1.0}}}
        g['_analysis'] = info
        md = cm.code_map_md(g, set(), '0' * 64)
        self.assertIn('Thin communities (cohesion <0.5): 1 "p, q" 0.30', md)
        info['comms'][1]['size'] = 4
        self.assertNotIn('Thin communities', cm.code_map_md(g, set(), '0' * 64))

    def test_explain_and_community_command(self):
        self.make({'app.js': TWO_CLIQUES})
        self.build()
        rc, out, _ = self.run_cli('explain', 'b2', '--repo', self.repo)
        self.assertIn('community: 2 "', out)
        rc, out, _ = self.run_cli('explain', 'lone', '--repo', self.repo)
        self.assertIn('community: - (isolated', out)
        rc, out, _ = self.run_cli('community', '1', '--repo', self.repo)
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith('community 1 "a1, a2": 3 nodes'))
        self.assertIn('app.js:1 function app.js#a1', out)
        self.assertNotIn('b1', out)
        self.assertEqual(self.run_cli('community', '9', '--repo', self.repo)[0], 4)

    # -- graph.html
    def test_html_escapes_script_end_and_comment(self):
        evil = 'x</script><!--<script>alert(1)</script>.js'
        g = {'meta': {}, 'modules': {}, 'edges': [
                 {'src': evil + '#f', 'dst': 'a.js#g', 'kind': 'calls', 'conf': 'EXTRACTED', 'file': evil, 'line': 1}],
             'nodes': [{'id': evil + '#f', 'name': 'f', 'kind': 'function', 'file': evil, 'line': 1, 'end': 1},
                       {'id': 'a.js#g', 'name': 'g', 'kind': 'function', 'file': 'a.js', 'line': 1, 'end': 1}]}
        h = cm.html_text(g)
        self.assertEqual(h.lower().count('</script'), 2)              # only the closers of the data block and the code block
        self.assertEqual(h.count('<!--'), 1)                          # the copyright line alone
        self.assertIn('x\\u003c/script>\\u003c!--', h)
        data = h.split('<script type="application/json" id="data">')[1].split('</script>')[0]
        self.assertEqual(json.loads(data)['n'][1][0], evil + '#f')
        self.assertIn("default-src 'none'", h)
        self.assertNotIn('unsafe-inline', h)
        for tag in ('script', 'style'):                              # the CSP hash matches the text of the static block exactly
            body = re.search(r'<%s>(.*?)</%s>' % (tag, tag), h, re.S).group(1)
            dig = base64.b64encode(hashlib.sha256(body.encode('utf-8')).digest()).decode()
            self.assertIn("%s-src 'sha256-%s'" % (tag, dig), h)
        self.assertNotIn('innerHTML', h)
        self.assertNotIn('Math.random', h)

    def test_html_written_deterministic_with_copyright(self):
        self.make({'app.js': TWO_CLIQUES})
        self.build()
        h = self.read('graph.html', 'rb')
        self.assertTrue(h.startswith(b'<!-- Copyright (c) 2026 msellouh -->\n<!DOCTYPE html>'))
        self.run_cli('build', self.repo, '--full')
        self.assertEqual(h, self.read('graph.html', 'rb'))
        self.assertNotIn(b'Copyright', self.read('graph.json', 'rb'))
        data = json.loads(h.decode().split('id="data">')[1].split('</script>')[0])
        self.assertEqual(len(data['n']), 7)                           # functions only, no file nodes
        self.assertEqual(data['c'], [[1, 'a1, a2', 3], [2, 'b1, b2', 3]])

    def test_fingerprint_html_mode_and_no_html(self):
        self.make({'app.js': TWO_CLIQUES})
        self.build()
        hp = os.path.join(self.repo, '.rawabit', 'graph.html')
        self.assertEqual(self.build().strip(), 'up to date, parsed=0')
        with open(hp, 'a') as fh:                                    # an edited graph.html means a rebuild
            fh.write('x')
        self.assertIn('parsed=1', self.build())
        self.assertIn('parsed=1', self.run_cli('build', self.repo, '--no-html')[1])
        self.assertFalse(os.path.exists(hp))                         # --no-html removes the old one
        self.assertEqual(self.run_cli('build', self.repo, '--no-html')[1].strip(), 'up to date, parsed=0')
        self.assertIn('parsed=1', self.build())                      # switching back to html mode means a rebuild
        self.assertTrue(os.path.exists(hp))
        os.remove(hp)
        self.assertIn('parsed=1', self.build())                      # missing means a rebuild

    def test_no_html_removes_stale_html_even_when_up_to_date(self):
        self.make({'app.js': TWO_CLIQUES})
        hp = os.path.join(self.repo, '.rawabit', 'graph.html')
        self.run_cli('build', self.repo, '--no-html')
        self.assertFalse(os.path.exists(hp))
        with open(hp, 'w') as fh:                                    # stale, e.g. from a checkout or a copy
            fh.write('<p>stale')
        self.assertIn('parsed=1', self.run_cli('build', self.repo, '--no-html')[1])
        self.assertFalse(os.path.exists(hp))
        self.assertEqual(self.run_cli('build', self.repo, '--no-html')[1].strip(), 'up to date, parsed=0')


class TestPackage(Base):
    """Packaging, entry points and repository hygiene."""

    def test_version_flag(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            cm.main(['--version'])
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), 'rawabit ' + cm.__version__)

    def test_version_matches_pyproject(self):
        with open(os.path.join(ROOT, 'pyproject.toml'), encoding='utf-8') as fh:
            m = re.search(r'^version = "([^"]+)"', fh.read(), re.M)
        self.assertEqual(m.group(1), cm.__version__)

    def test_output_dir_is_dot_rawabit_and_not_scanned(self):
        self.make({'app.js': 'function a(){}'})
        self.assertEqual(self.run_cli('build', self.repo)[0], 0)
        self.assertTrue(os.path.isfile(os.path.join(self.repo, '.rawabit', 'graph.json')))
        self.assertFalse(os.path.exists(os.path.join(self.repo, 'code-map')))
        self.assertIn('.rawabit', cm.SKIP_DIRS)
        self.assertNotIn('code-map', cm.SKIP_DIRS)

    def test_ws_re_matches_bom_and_nbsp(self):
        self.assertEqual(cm.WS_RE.pattern, '[ \\t\\r\\n\\ufeff\\xa0]+')
        self.assertIsNone(re.fullmatch(cm.WS_RE, 'x'))
        self.assertIsNotNone(re.fullmatch(cm.WS_RE, ' \t\r\n\ufeff\xa0'))

    def test_source_has_no_literal_invisible_characters(self):
        with open(cm.__file__, encoding='utf-8') as fh:
            text = fh.read()
        self.assertNotIn('\ufeff', text)
        self.assertNotIn('\xa0', text)

    def test_bom_prefixed_files_parse(self):
        self.make({'a.js': '\ufefffunction f(){ g(); }\nfunction g(){}',
                   'b.py': '\ufeffdef f():\n    g()\n\n\ndef g():\n    pass\n'})
        self.assertIn(('a.js#f', 'a.js#g', 'EXTRACTED'), self.edges('calls'))
        self.assertIn(('b.py#f', 'b.py#g', 'EXTRACTED'), self.edges('calls'))

    def test_match_statement_fixture(self):
        self.make({'m.py': 'def handler(cmd):\n    match cmd:\n        case [x, y]:\n            return act(x, y)\n'
                           '        case {"k": v}:\n            return act(v, v)\n        case _:\n            return None\n\n\n'
                           'def act(a, b):\n    return a\n'})
        self.assertIn(('m.py#handler', 'm.py#act', 'EXTRACTED'), self.edges('calls'))
        self.assertEqual(self.g['meta']['parse_errors'], 0)

    def test_broken_pipe_is_quiet_through_run(self):
        calls = []

        def boom(argv=None):
            calls.append(argv)
            raise BrokenPipeError()

        saved_main, saved_err = cm.main, sys.stderr
        cm.main = boom
        sys.stderr = io.StringIO()
        try:
            rc = cm.run(['explain', 'x'])
        finally:
            cm.main, sys.stderr = saved_main, saved_err
        self.assertEqual(rc, cm.EXIT_OK)
        self.assertEqual(calls, [['explain', 'x']])

    def test_html_csp_hash_matches_blocks(self):
        self.make({'app.js': 'function a(){ b(); }\nfunction b(){}'})
        self.assertEqual(self.run_cli('build', self.repo)[0], 0)
        with open(os.path.join(self.repo, '.rawabit', 'graph.html'), encoding='utf-8') as fh:
            h = fh.read()
        meta = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]*)"', h).group(1)
        for tag, directive in (('script', 'script-src'), ('style', 'style-src')):
            blocks = re.findall(r'<%s(?: [^>]*)?>(.*?)</%s>' % (tag, tag), h, re.S)
            self.assertTrue(blocks)
            hashes = re.search(directive + r"[^;]*", meta).group(0)
            static = [b for b in blocks if not b.lstrip().startswith('{')]
            digest = base64.b64encode(hashlib.sha256(static[-1].encode('utf-8')).digest()).decode('ascii')
            self.assertIn("'sha256-%s'" % digest, hashes)

    def test_html_is_ltr_english(self):
        self.make({'app.js': 'function a(){}'})
        self.run_cli('build', self.repo)
        with open(os.path.join(self.repo, '.rawabit', 'graph.html'), encoding='utf-8') as fh:
            h = fh.read()
        self.assertIn('<html lang="en" dir="ltr">', h)
        self.assertEqual(re.findall(r'[^\x00-\x7f]', h), [])

    def test_html_stat_follows_filters(self):
        """#stat counts what the filters show, not only the totals once after layout."""
        self.make({'app.js': 'function a(){ b(); }\nfunction b(){}\n'})
        self.run_cli('build', self.repo)
        with open(os.path.join(self.repo, '.rawabit', 'graph.html'), encoding='utf-8') as fh:
            h = fh.read()
        draw = re.search(r'function draw\(\)\{.*?\nfunction frame', h, re.S).group(0)
        self.assertIn('updStat()', draw)                              # every redraw (each filter calls draw) refreshes it
        upd = re.search(r'function updStat\(\)\{.*?\}\n', h, re.S)
        self.assertIsNotNone(upd)
        self.assertIn('nodeOn(i)', upd.group(0))
        self.assertIn('edgeOn(e)', upd.group(0))

    @unittest.skipUnless(os.environ.get('RAWABIT_BROWSER_TESTS'), 'set RAWABIT_BROWSER_TESTS=1 (needs Playwright + Chromium)')
    def test_html_stat_in_browser(self):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.skipTest('playwright is not installed')
        self.make({'app.js': 'function a(){ b(); }\nfunction b(){}\nfunction c(){ d(); }\nfunction d(){}\n'})
        self.run_cli('build', self.repo)
        url = 'file://' + os.path.join(self.repo, '.rawabit', 'graph.html')
        with sync_playwright() as p:
            b = p.chromium.launch()
            pg = b.new_context(bypass_csp=True).new_page()
            pg.goto(url)
            pg.wait_for_function("document.getElementById('stat').textContent!==''")
            self.assertEqual(pg.text_content('#stat'), '4 functions | 2 edges')
            opts = pg.eval_on_selector_all('#comm option', 'os=>os.map(o=>o.value)')
            pg.select_option('#comm', opts[1])
            self.assertEqual(pg.text_content('#stat'), '2 / 4 functions | 1 / 2 edges')
            pg.uncheck('#kinds input')
            self.assertEqual(pg.text_content('#stat'), '2 / 4 functions | 0 / 2 edges')
            pg.select_option('#comm', '0')
            pg.check('#kinds input')
            self.assertEqual(pg.text_content('#stat'), '4 functions | 2 edges')
            b.close()

    def test_generated_output_is_ascii(self):
        demo = os.path.join(ROOT, 'examples', 'demo')
        files = {}
        for n in os.listdir(demo):
            with open(os.path.join(demo, n), encoding='utf-8') as fh:
                files[n] = fh.read()
        self.make(files)
        self.assertEqual(self.run_cli('build', self.repo)[0], 0)
        for name in ('CODE_MAP.md', 'graph.json', 'graph.html'):
            with open(os.path.join(self.repo, '.rawabit', name), encoding='utf-8') as fh:
                self.assertEqual(re.findall(r'[^\x00-\x7f]', fh.read()), [], name)

    def test_golden_demo_graph(self):
        demo = os.path.join(ROOT, 'examples', 'demo')
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.join(tmp, 'demo')
            shutil.copytree(demo, repo)
            self.assertEqual(self.run_cli('build', repo)[0], 0)
            with open(os.path.join(repo, '.rawabit', 'graph.json'), encoding='utf-8') as fh:
                got = fh.read()
        with open(os.path.join(HERE, 'golden', 'demo-graph.json'), encoding='utf-8') as fh:
            self.assertEqual(got, fh.read())

    def test_every_text_file_starts_with_copyright(self):
        want = {'.py': '# Copyright (c) 2026 msellouh', '.toml': '# Copyright (c) 2026 msellouh',
                '.yml': '# Copyright (c) 2026 msellouh', '.md': '<!-- Copyright (c) 2026 msellouh -->'}
        seen = 0
        # only the project's own trees and top-level files; the LICENSE text has no comment syntax and is not checked
        roots = [ROOT] + [os.path.join(ROOT, d) for d in ('src', 'tests', 'examples', 'docs', '.github')]
        for top in roots:
            for base, dirs, files in os.walk(top):
                if top == ROOT:
                    dirs[:] = []
                else:
                    dirs[:] = [d for d in dirs if d != '__pycache__' and not d.endswith('.egg-info')]
                for name in files:
                    ext = os.path.splitext(name)[1]
                    if ext in want and name != 'LICENSE':
                        seen += 1
                        with open(os.path.join(base, name), encoding='utf-8') as fh:
                            self.assertEqual(fh.readline().rstrip('\n'), want[ext], os.path.join(base, name))
        self.assertGreaterEqual(seen, 10)

    def test_plural_helper(self):
        self.assertEqual([cm.plural(n, 'step') for n in (0, 1, 2)], ['steps', 'step', 'steps'])

    def test_package_is_a_single_module(self):
        names = sorted(os.listdir(os.path.join(ROOT, 'src', 'rawabit')))
        self.assertEqual([n for n in names if n.endswith('.py')], ['__init__.py', '__main__.py', 'cli.py'])


if __name__ == '__main__':
    unittest.main()
