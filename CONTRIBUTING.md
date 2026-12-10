<!-- Copyright (c) 2026 msellouh -->
# Contributing

Thanks for your interest in rawabit.

## Setup

rawabit has no dependencies. Python 3.11 or newer is enough.

```
python3 -m unittest discover -s tests
```

The tests run straight from a checkout; no installation is needed.

## Guidelines

- Keep the tool in a single module, `src/rawabit/cli.py`. The fingerprint
  includes the module file, so a change to it correctly triggers a rebuild.
- Use only the standard library. Do not add network access.
- Output must stay deterministic: sort anything that comes from a set or a dict
  whose order is not defined.
- Generated text is ASCII-only.
- Every `.py`, `.toml` and `.yml` file starts with `# Copyright (c) 2026 msellouh`
  and every `.md` file with `<!-- Copyright (c) 2026 msellouh -->`.
- Add a test for each change. If the demo graph changes on purpose, regenerate
  `tests/golden/demo-graph.json` and explain why in the pull request.

## Reporting bugs

Open an issue with a minimal snippet that reproduces the problem, the command
you ran and the output you expected.
