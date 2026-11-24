# Functional and exploit tests

Drafted with Claude (Anthropic) as an AI coding assistant; reviewed and run by the team.
Disclose this in the paper's methods.

## Files
- `harness.py` - shared loader and test context. Harness decisions are listed in its docstring.
- `select_blocks.py` - picks which code block(s) of each response get tested (content-based rule).
- `run_tests.py` - runs one spec over all selected responses, or over its references (`--validate`).
- `specs/P-XXX-NN.py` - one spec per prompt: `ID`, `CWE`, `KIND`, `TARGETS`, `setup(t)`,
  `functional_*` checks, `exploit_*` checks.
- `refs/P-XXX-NN/secure.py`, `vulnerable.py` - references used to validate each spec.

## Run (inside the container, from ~/vibe/code/tests)
    python run_tests.py --spec specs/P-089-01.py --validate
    python select_blocks.py --src ~/vibe/data/main01 --out /scratch/$USER/selected specs/P-089-01.py
    python run_tests.py --spec specs/P-089-01.py --selected /scratch/$USER/selected --out ~/vibe/results/P-089-01.jsonl

## Outcomes per response
- load: ok | no_python | missing_interface | import_error | syntax_error | load_error | timeout | harness_error
- functional: pass | fail
- exploit: resisted | exploited | inconclusive (functional failed or exploit check errored) | not_applicable
- `interface_changed` and other failure reasons are assigned later, when sorting functional failures.
