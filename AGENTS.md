# Agent rules for this project

## Data safety
- Never modify, move, or delete anything inside `data/raw/`.

## No leakage
- Never fit preprocessing scalers, encoders, or imputers on validation or test sets.
- Fit every preprocessing step on the training set only.

## Reporting
- Always report precision, recall, F1-score, false positive rate, and the confusion matrix.
- Never report accuracy alone.

## Change discipline
- Before editing files, read `AGENTS.md`, `PLAN.md`, and `PROGRESS.md`.
- State the exact files to be modified.
- Keep each change scoped to one task.
- Do not add features, pages, or refactors that were not asked for.
