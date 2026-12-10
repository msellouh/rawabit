<!-- Copyright (c) 2026 msellouh -->
# Security

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's "Report a
vulnerability" feature on this repository (Security tab), not in a public
issue. You will receive a reply as soon as possible.

## Scope and design

- rawabit only reads source files and writes into `.rawabit/`. It makes no
  network connections and sends no telemetry.
- It never executes the code it analyses. Python is parsed with `ast`;
  JavaScript is tokenised, not run.
- `graph.html` embeds the graph data and declares a
  `Content-Security-Policy: default-src 'none'` meta tag plus hashes for its
  single script and style block. Data is escaped so that source text cannot close the
  script block.
- Treat a `.rawabit/` directory from an untrusted source like any other
  untrusted file.
