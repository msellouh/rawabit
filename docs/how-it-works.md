<!-- Copyright (c) 2026 msellouh -->
# How rawabit works

## Pipeline

scan -> extraction -> cross-file resolution -> `graph.json` -> analysis -> reports

1. **Scan.** Files with the extensions `.html`, `.htm`, `.js`, `.mjs` and `.py`
   are collected in sorted order. Directories starting with a dot, `vendor`,
   `node_modules` and `__pycache__` are skipped.
2. **Extraction.** Python files go through `ast`. HTML is split into inline
   scripts, handlers, `<script src>` and `<iframe>` tags (scripts inside HTML
   comments are ignored). JavaScript goes through a lexer that tracks strings,
   template literals, regular expressions and comments, and a scope-aware
   parser that records function definitions, calls and references. Nesting
   deeper than 150 functions skips only that body and reports its line.
3. **Resolution.** A call is matched against definitions in the same scope,
   then in scripts loaded by the same page, then (for Python) through imports.
   `window.parent` and `window.top` resolve only to a page that embeds the
   caller in an iframe. A function passed as an argument and called inside the
   callee gets a `calls_param` edge.
4. **`graph.json`.** Nodes (pages, modules, functions, methods, elements and
   endpoints) and edges with a kind and a confidence.
5. **Analysis.** FLOW edges (`calls`, `references`, `handles`, `cross_frame`,
   `calls_server`, `calls_param`) between functions are used for degree,
   Louvain communities (with cohesion), directed betweenness (Brandes) and the
   dead-code candidates, which are functions with no incoming FLOW edge that
   are not IIFEs, methods or exported.
6. **Reports.** `CODE_MAP.md` is cut to a token budget. `graph.html` embeds the
   graph and a small viewer. The query commands read `graph.json`.

## Confidence

- `EXTRACTED`: exactly one candidate was found in scope or in the loaded
  scripts, for example a call to a name defined once in a loaded script.
- `INFERRED`: a rule chose the target. This covers a bare name defined in
  several loaded scripts (all candidates are kept), member calls resolved
  within the same file, cross-frame calls and parameter callbacks.
- `AMBIGUOUS`: dynamic dispatch such as `table[key]()`, event handlers and
  member calls whose target cannot be resolved; all candidates are kept so you
  can see the choice.

## Edge kinds

| Kind | Meaning |
|---|---|
| `defines` | A file defines a function, method, class or element. |
| `loads` | A page loads a script through `<script src>`. |
| `calls` | A function calls another function or method. |
| `references` | A function mentions another function or an element without calling it. |
| `handles` | An event handler (an `onclick` attribute or `addEventListener`) points to a function. |
| `cross_frame` | A call through `window.parent` or `window.top` reaches a page that embeds the caller in an iframe. |
| `calls_server` | A function builds a request whose body object has an `action: 'name'` key; the target is the node `endpoint:name`. |
| `calls_param` | A function passed as an argument is called inside the callee. |

Every kind except `defines` and `loads` is a FLOW edge and takes part in the
analysis. Python files are linked to each other through imports only; there is
no edge between Python and JavaScript.

## Communities and bridges

Communities are found with the Louvain method on the FLOW edges between
functions. They are numbered from 1 by size, and a function with no FLOW edge
to another function belongs to no community. Cohesion is the number of internal
pairs divided by the internal pairs plus the pairs that leave the community.
`rawabit community N` lists the members with their internal degree.

Bridges are the functions with the highest directed betweenness (Brandes),
excluding the hub functions already listed. They sit on many shortest call
chains, so a change to them reaches several parts of the program.

## graph.html security

`graph.html` is a single self-contained page. It loads nothing from the network
and declares `Content-Security-Policy: default-src 'none'` in a meta tag, plus
sha256 hashes for its one script and one style block. The hashes are computed
at build time from the final text of those blocks. The graph data sits in a
non-executable `application/json` block, and `<` is written as `\u003c` so
source text cannot close the block. No `unsafe-inline` is used.

## Incremental builds

The fingerprint is a hash of the path and content of every analysed file and of
the rawabit module itself; the HTML mode is checked separately. If it matches, `build` prints
`up to date, parsed=0`. A missing or corrupt output file forces a rebuild.
Files are written to a temporary name and renamed, so an interrupted build
leaves the previous output in place.

## Determinism

All sets are sorted before use, and community detection and betweenness iterate
in sorted order, so output does not depend on hash ordering.
