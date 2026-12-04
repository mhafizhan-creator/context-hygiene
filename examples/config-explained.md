# Configuring the scanner

Everything works with no configuration. If a repository has a known false
positive you cannot fix, copy this file to the repository root as
`.context-hygiene.json` and add a pattern.

```json
{
  "allow": ["^tests/fixtures/"],
  "skip_files": ["^vendor/"]
}
```

Both keys are lists of Python regular expressions matched against the **path of
the changed file**.

## `allow`

Findings in a matching path are not reported and do not fail the check. Use this
for fixture data that deliberately contains fake credentials.

```json
{ "allow": ["^tests/fixtures/", "^examples/demo\\.py$"] }
```

A pattern matches with `re.search`, so `fixtures` alone would match anywhere in
the path. Anchor with `^` when you mean "at the start of the path".

## `skip_files`

Matching files are not scanned at all. Use this for generated or vendored code
that you cannot edit.

```json
{ "skip_files": ["^vendor/", "^node_modules/", "\\.snap$"] }
```

Skipped files are **not** counted as blind spots, because you chose to skip them.
Files that could not be diffed at all (binary, or too large for GitHub to return
a patch) are reported separately and loudly — that is not something you opted
into, so the scanner will not hide it.

## Invalid patterns

A pattern that is not valid regex is ignored with a `::warning::` annotation and
the scan continues. A broken config should not silence the scanner.

## Precedence

1. Files matching `skip_files` are not scanned.
2. Findings in files matching `allow` are dropped.
3. Everything else is reported.

## What this does not do

There is no way to allowlist a *value* — only a path. If one specific string in
a file is a false positive, either fix the file or allowlist the path. A
value-level allowlist is on the roadmap; it needs care, because a pattern that
suppresses values is exactly what an attacker would want to plant.
