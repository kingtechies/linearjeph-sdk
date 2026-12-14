# LINEARJEPH Shield gate (GitHub Action)

Runs a LINEARJEPH Vibe Scan on your project and fails the job if any finding is at or above the severity you choose. It installs the `linearjeph` Python package and runs `lj shield gate`, so the result matches what you get from the command line.

## Use

1. Dashboard > API keys: create a key with the `shield` scope. Add it as the repository secret `LJ_API_KEY`.
2. Dashboard > Shield: note your Vibe Scan project id. Add it as the repository variable `LJ_SHIELD_PROJECT`.
3. Add the workflow:

```yaml
name: Shield gate
on:
  pull_request:
permissions:
  contents: read
jobs:
  shield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: kingtechies/linearjeph-sdk/github-action@github-action/v0.1.0
        with:
          api-key: ${{ secrets.LJ_API_KEY }}
          project: ${{ vars.LJ_SHIELD_PROJECT }}
          fail-on: high
```

A copy is in `examples/shield-gate.yml`.

## Inputs

| Input | Required | Default | Meaning |
|---|---|---|---|
| `api-key` | yes | | API key (`ljk_...`) with the `shield` scope. Pass a secret. |
| `project` | yes | | Vibe Scan project id. |
| `fail-on` | no | `high` | `low`, `medium`, `high` or `critical`. |
| `base-url` | no | `https://linearjeph.cc` | API base URL. |
| `timeout` | no | `900` | Seconds to wait for the scan. |
| `sdk-version` | no | latest | Pin the `linearjeph` package version for reproducible builds. |

Output `result`: the gate JSON (`passed`, `fail_on`, `scan`, `findings`).

## Exit behaviour

`lj shield gate` exits 0 when the scan finishes with nothing at or above `fail-on`, 1 when findings meet the threshold or the scan fails, and 2 for a usage, key or API error. The action passes that code through.

## Notes

- Needs `python3` (3.8+) on the runner; GitHub-hosted runners have it. The package is installed into a throwaway virtual environment.
- The key is passed through the environment, masked in logs, and never put on a command line.
- A scan reads the project connected in the LINEARJEPH dashboard, not the checked-out workspace, so connect the repository there first.
