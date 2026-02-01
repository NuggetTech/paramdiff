# ParamDiff (`paramdiff`)

High-signal parameter discovery and reflection triage for web pentesting.

This is **not** an exploit scanner. It’s a triage helper:
- add/replace a parameter with a harmless marker
- compare baseline vs mutated response
- report the endpoints where the parameter **matters** (diff) or **reflects** (possible sinks)

## Install (Kali)

```bash
python3 -m pip install -U pip
python3 -m pip install -e .
```

## Quickstart

Create files:

`urls.txt`
```txt
https://example.com/search?q=test
https://example.com/profile
```

`params.txt`
```txt
q
redirect
next
lang
```

Run:

```bash
paramdiff --urls urls.txt --params params.txt --json findings.json
```

You’ll see lines like:

- `REFLECT` => marker shows up in body/headers
- `DIFF` => response meaningfully changed (similarity below threshold)

## Output

- stdout: human-readable findings
- `--json`: structured output for piping into other tools / Burp workflows

## Safety / legal

Only test systems you are authorized to test. Use conservative rate limits and respect program rules.

## Roadmap

- URL normalization + dedupe
- Context detection for reflections (HTML attribute / JS string / JSON)
- Raw request export for Burp Repeater
- Smarter diffing (status/headers/body fingerprints)

## License

MIT
