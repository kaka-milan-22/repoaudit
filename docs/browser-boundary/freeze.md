# Browser boundary validation freeze

Baseline: b4371fac2940bf68a7f60e93cde6898b14c40a23.
Frozen before detector edits: validation-inputs.json SHA-256
5bbf8eb418ea434a7424c4d95e53c1aa12066fcebda0e74e96adee20cf9a5cba.

The 28 single-operation snippets are newly authored from independently
maintained MDN and React documentation, with reference URLs per case.
They are synthetic, non-blind and do not measure repository-level accuracy.
No Semgrep fixture was reused. Each snippet is inert text and scored as
one example. Only RA-DOM-CONTEXT with a valid digest at the intended sink
counts as a positive. Each snippet has one line. Preserve all results,
including errors, and treat capabilities separately. Run identical inputs on
both revisions. No tuning based on validation outcomes.
