# Agent configuration study, December 2026

Scripts and aggregate results behind https://noxwarden.com/research-agent-configurations.html.

```sh
python3 collect.py OUTDIR        # needs an authenticated GitHub CLI; about 15 minutes because of search rate limits
python3 analyse.py OUTDIR        # writes results.json
python3 check_secrets.py OUTDIR  # writes secrets_check.json
```

- `results.json`: number and share of files per rule, overall and by client. `sampling.json` data is included under `sampling`.
- `secrets_check.json`: APL001 findings sorted by pattern into likely live, development default and placeholder. No value was tested against any service.

The sample is what GitHub code search returned on 23 December 2026, up to 600 results per client. It is not random, so the shares
describe these files and should not be read as estimates for all agent configurations.

`OUTDIR` contains other people's files and may contain live credentials. Keep it out of version control and delete it after use.
No repository is named in the published results.
