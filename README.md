<!-- Copyright (c) 2026 msellouh -->
# rawabit

A static code map for HTML, JavaScript and Python repositories. It reads your
sources, builds a graph of who calls what, and writes a compact report you can
read in a minute, plus a set of queries to answer "what breaks if I change
this?" before you change it.

The name is *rawabit* (Arabic: روابط, "links").

## Features

- **Zero dependencies, no network.** One standard-library Python module. It
  never opens a socket and sends no telemetry.
- **One graph for three languages.** HTML pages, JavaScript and Python are
  read into one graph: `<script src>` loading, inline `onclick` handlers,
  `iframe` hosts and request bodies of the form `{action: 'name'}`, which become
  endpoint nodes. Python files are linked to each other through imports only;
  they are not linked to JavaScript.
- **Honest edges.** Every edge is labelled `EXTRACTED` (a single target was
  found), `INFERRED` (a rule chose among several targets) or `AMBIGUOUS`
  (dynamic dispatch or an unresolved target). rawabit does not silently guess.
- **Deterministic.** The same sources produce byte-identical output.
- **Incremental.** A fingerprint of the sources and of the tool itself lets an
  unchanged repository answer `up to date, parsed=0` without parsing anything.
- **A short report.** `CODE_MAP.md` stays within a budget of about 2000 tokens:
  hub functions, surprising cross-file links, ambiguous edges, dead-code
  candidates, suggested questions, communities and bridges.
- **Queries with stable exit codes.** `explain`, `callers`, `impact`, `query`,
  `path` and `community`.
- **An offline graph viewer.** `graph.html` is a single self-contained page
  protected by a strict Content Security Policy.

## Why rawabit

- **No dependencies.** rawabit uses only the Python standard library, so there
  is nothing else to install.
- **Everything stays on your machine.** It makes no network calls and never
  sends your code to any service or language model. The generated `graph.html`
  loads nothing from the network either.
- **Deterministic.** The same input gives the same output, byte for byte, every
  time.
- **Safe to run on any repository.** It reads source files as text and never
  imports, executes or evaluates the code it analyses.

## Install

rawabit needs Python 3.11 or newer.

```
pip install .
rawabit --version
```

Without installing, run it from a checkout: `PYTHONPATH=src python3 -m rawabit --help`.

## Quick start

```
$ rawabit build examples/demo
built 4 files, 14 nodes, 18 edges in 0.00s, parsed=4
conf={"EXTRACTED": 18} kinds={"calls": 5, "calls_server": 1, "defines": 8, "handles": 1, "loads": 2, "references": 1}

$ rawabit build examples/demo
up to date, parsed=0

$ rawabit impact formatItem --repo examples/demo
impact of util.js#formatItem: 2 (depth<=3; EXTRACTED 2, other 0)
by depth: d1=1 d2=1 d3=0
by file: app.js=1 index.html=1
EXTRACTED (2):
app.js:2 function app.js#addItem d=1
index.html:1 page index.html d=2
INFERRED/AMBIGUOUS (0):

$ rawabit path addItem formatItem --repo examples/demo
path (1 step):
app.js:4 app.js#addItem -calls/EXTRACTED->
util.js:2 util.js#formatItem

$ rawabit path addItem endpoint:saveItem --repo examples/demo
path (2 steps):
app.js:6 app.js#addItem -calls/EXTRACTED->
app.js:14 app.js#save -calls_server/EXTRACTED->
app.js:14 endpoint:saveItem
```

The elapsed time on the first line of a build varies from run to run.
The endpoint node comes from the request body `{action: 'saveItem', ...}` in
`examples/demo/app.js`.

## Commands

| Command | What it does |
|---|---|
| `rawabit build REPO [--full] [--no-html]` | Writes `REPO/.rawabit/`. `--full` ignores the fingerprint; `--no-html` skips `graph.html` and removes a stale one. |
| `rawabit explain NAME` | The definition, its callers and what it calls. |
| `rawabit callers NAME` | Who calls it. |
| `rawabit impact NAME [--depth 3]` | Everything that transitively depends on it, grouped by depth and file. |
| `rawabit query WORD` | Nodes whose id (`path#name`) contains `WORD`, ignoring case; `query app` matches everything in `app.js`. |
| `rawabit path A B` | The shortest chain of calls from A to B, or from B to A. |
| `rawabit community N` | The members of community N, with their internal degree. |

Query commands accept `--repo R` (default `.`) and `--max-tokens N` (default
2000; longer output is cut with a note).

`NAME` is a function name (`save`), a full id (`app.js#save`) or a method
name with its owner (`store.get`). A bare method name such as `get` also
works: when only one method has that name it is used, and when several do,
they are listed with their full ids (exit code 3).

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Answer found |
| 2 | Usage error, or no map has been built yet |
| 3 | Ambiguous: several nodes share the name |
| 4 | No match, or no path |

### Confidence levels

| Level | Meaning |
|---|---|
| `EXTRACTED` | Exactly one target was found in scope or in the loaded scripts, for example a call to a name defined once in a loaded script |
| `INFERRED` | A rule chose the target: a bare name defined in several loaded scripts (every candidate is kept), a member call resolved within the same file, cross-frame calls and parameter callbacks |
| `AMBIGUOUS` | Dynamic dispatch such as `table[key]()`, event handlers and member calls whose target cannot be resolved; every candidate is kept |

## Output

`rawabit build` writes four files into `REPO/.rawabit/`:

- `graph.json`: nodes, edges and metadata.
- `CODE_MAP.md`: the short report.
- `graph.html`: an interactive viewer that works offline.
- `fingerprint`: the hash that makes repeat builds instant.

Add `.rawabit/` to your `.gitignore`.

## How it works

1. **Scan.** Collect `.html`, `.htm`, `.js`, `.mjs` and `.py` files. Dot
   directories and dot files, `vendor`, `node_modules`, `__pycache__` and
   `*.min.*` files are skipped, as are Python files under `venv`, `env` and
   `site-packages`.
2. **Extract, per language.** Python is parsed with the standard `ast` module.
   HTML and JavaScript go through a small lexer that understands strings,
   template literals, regular expressions and comments; it records functions,
   calls, references, event handlers, `{action: 'name'}` endpoints and `iframe` hosts.
3. **Resolve across files.** Names are matched through script loading order,
   Python imports and frame relationships. Anything not provable becomes
   `INFERRED` or `AMBIGUOUS`, or no edge at all.
4. **Write `graph.json`.**
5. **Analyse.** Node degree, Louvain communities with cohesion, directed
   Brandes betweenness for bridges, dead-code candidates.
6. **Report.** `CODE_MAP.md`, `graph.html` and the query commands read the
   result.

See [docs/how-it-works.md](docs/how-it-works.md) for more detail.

## Typical workflow

```
rawabit build .                  # once, then again after changes
rawabit impact saveItem          # before changing a function: who is affected?
rawabit callers saveItem         # the direct callers only
rawabit path onClick saveItem    # how does a click end up here?
```

## Limitations

- JavaScript and Python are analysed statically. Dynamic dispatch, `eval` and
  calls through computed names cannot be resolved; they are reported as
  `AMBIGUOUS` or left out.
- On Python 3.11, a file whose single statement is nested extremely deeply
  (thousands of operators) cannot be parsed by `ast`; only its module node is
  kept and the build reports a parse error. Python 3.12 and newer keep the rest
  of the file.
- `obj.method()` is resolved only when the receiver can be determined.
- rawabit writes into the repository (`.rawabit/`). A read-only checkout needs
  a copy.
- `.rawabit/` is a dot directory, so tools such as ripgrep skip it by default.
- Determinism holds for a given version of rawabit and Python minor version.
- Linux and macOS are tested. Windows is not claimed.

## Development

```
python3 -m unittest discover -s tests
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues as described in
[SECURITY.md](SECURITY.md).

## Acknowledgements

rawabit was inspired by graphify.

## License

Apache License 2.0. See `LICENSE` and `NOTICE`.
