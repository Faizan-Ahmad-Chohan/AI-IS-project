# Review guide — live capture false-positive fix

Nothing here has been pushed to GitHub, and nothing has been applied to your
laptop yet. The attached `.patch` file is the exact change, so you can review
it and try it in `D:\ids_project` yourself first.

## What the patch changes (3 files only)

- `live_capture.py` — the fix
- `tests/test_live_capture.py` — new, 8 tests
- `PROGRESS.md` — a short note about the change

It does **not** touch `desktop_app.py`, so your uncommitted change to that
file on the laptop is safe.

## The three changes to look at in `live_capture.py`

1. **Line ~96: `LIVE_ALERT_THRESHOLD = 0.70`**
   A live flow now needs a model score of 0.70+ to count and save as an
   attack. Scores 0.50–0.70 show as **suspicious** instead. All 199 false
   positives in your screenshot scored 0.51–0.64, so they would now be
   0 attacks.
2. **Scan/flood escalation (lines ~591–600)**
   A marginal flow still becomes an attack if it hits 10+ different ports
   on one host, or 10+ sources hit one service, within 10 seconds. This
   keeps real port scans alerting even though they score ~0.59.
3. **Repeat suppression (`ALERT_SUPPRESS_WINDOW = 60.0`)**
   Identical alerts within 60 seconds save once; repeats are counted as
   suppressed instead of filling `live_alerts.db`.

## Try it on your laptop (one stage at a time)

1. Download `live-false-positives-fix.patch` and put it in `D:\ids_project`.
2. Open a terminal in `D:\ids_project` and check it applies cleanly
   (this changes nothing):
   ```
   git apply --check live-false-positives-fix.patch
   ```
   No output = good. If it prints an error, stop and send me the error.
3. Apply it:
   ```
   git apply live-false-positives-fix.patch
   git status
   ```
   You should see `live_capture.py` and `PROGRESS.md` modified, plus the
   new `tests/` folder. Your `desktop_app.py` modification will still be
   listed too — that's expected, leave it alone.
4. Run the tests:
   ```
   .venv\Scripts\python.exe -m pytest tests/test_live_capture.py -q
   ```
   Expected: `8 passed`. If pytest is missing, tell me before installing
   anything.

## Undo it any time

```
git checkout -- live_capture.py PROGRESS.md
```
Then delete the `tests` folder and the `.patch` file. (Do not run a plain
`git checkout -- .` — that would also wipe your `desktop_app.py` change.)

## Notes

- The old 199 false-positive rows are still in your `live_alerts.db`.
  This fix stops new ones; it does not clean history.
- `IDSApp.exe` will not change until the exe is rebuilt with the new code.
- The patch was verified to apply cleanly against commit `2309f97`
  (the current GitHub head your laptop is on).

When you're happy, say **"push it"** and I'll push it to AI-IS-project,
then we'll rebuild the exe together step by step.
