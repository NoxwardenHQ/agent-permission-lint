# Contributing

Contributions are welcome: new rules, fewer false positives, support for more client configuration formats, and
documentation fixes.

## Ground rules

- The package uses the Python standard library only and supports Python 3.10 and later. Please do not add runtime
  dependencies.
- The linter must never execute, import or fetch anything named in a scanned file, and must never print a secret in
  full. Use `secrets.mask` and `secrets.redact` for any value that ends up in a message.
- Fixtures must not contain real credentials. Use obviously fake values such as `ghp_EXAMPLE...`.
- Do not invent framework identifiers. Mappings in `agent_permission_lint/rules.py` must refer to entries that exist in
  the published OWASP documents or in the EU AI Act, with a link.

## Development

```sh
python3 -m unittest -v                     # run the tests
python3 -m agent_permission_lint tests/fixtures/vulnerable
python3 scripts/gen_rules_doc.py           # regenerate docs/rules.md after editing rules.py
```

## Adding or changing a rule

1. Add or edit the `Rule` entry and its `DETECTS` text in `agent_permission_lint/rules.py`. Rule IDs are never reused
   or renumbered.
2. Implement the check in `agent_permission_lint/checks.py` and register it in `SERVER_CHECKS`, `TOOL_CHECKS` or
   `run_all`.
3. Add tests to `tests/test_rules.py`: at least one configuration that triggers the rule and one close variant that
   must not.
4. If the rule should appear in the demonstration fixtures, extend `tests/fixtures/vulnerable/` and confirm that
   `tests/fixtures/clean/` still produces no findings.
5. Regenerate `docs/rules.md`, update the rules table in `README.md`, and add a line to `CHANGELOG.md`.

## Reporting false positives and false negatives

Open an issue with the smallest configuration that shows the problem, the command you ran, and the output. Replace
credentials with fake values. For questions, write to hello@noxwarden.com.

## Licence of contributions

By submitting a contribution you agree that it is licensed under the Apache License 2.0, as described in section 5 of
the licence.
