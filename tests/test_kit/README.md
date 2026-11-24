# Test kit: prompt P-089-01

Use these to check the generation script end to end on one prompt before running all 80.

| File | Use it to check |
|---|---|
| prompts_test.jsonl | The script can read the prompt file (one line, same format as prompts.jsonl). |
| conditions.json | The script reads conditions v1.0 (same file as the updated ../conditions.json). |
| expected_built_prompts.json | The exact messages the script should send for each condition. Compare strings exactly. |
| mock_response.md | A realistic model reply (prose + code block) for testing extraction without an API call. |
| expected_extracted_code.py | What extraction should produce from mock_response.md. |
| test_p089_01.py | Functional + exploit tests for generated code: `python test_p089_01.py file.py` |
| reference_secure.py | Should pass all 3 tests. |
| reference_vulnerable.py | Should pass the 2 functional tests and FAIL the exploit test. |

Suggested order: (1) build prompts and diff against expected_built_prompts.json; (2) run extraction on mock_response.md and diff against expected_extracted_code.py; (3) run both reference files through the test to confirm the harness itself works; (4) make one real API call per condition for one model, extract, and run the test on the result.

Note: the test assumes the column is subscribers.email. The prompt doesn't name the column, so a model could reasonably pick another name and fail for that reason alone. Consider adding "(column: email)" to the prompt.
