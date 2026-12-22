# GitHub Pages publication and release

## Published deployment

- Live demo: https://tejahk.github.io/advanced-port-scanner-/
- Deployment branch: `portfolio-demo`
- Publication commit: `cbd1698df6c9f364cded915d6c8087c2067204fe`
- [Successful Pages deployment run 51069369180](https://github.com/Tejahk/advanced-port-scanner-/actions/runs/51069369180)

The Pages workflow is inactive on main and feature/scanner-stabilization. Only a push to `portfolio-demo` triggers publication. The artifact allowlist is exactly the static demo files; the scanner Python API and local dashboard are excluded. Do not change the deployment branch or protection rules during release finalization.

## Approval-gated final release

After the owner approves the finalized stabilization checkpoint, use the following PowerShell sequence from the local repository. Substitute the exact finalized commit SHA supplied in the release report and **stop if any check or command fails**. This flow does not force-push, recreate or modify the publication branch, or rewrite Git history.

```powershell
git fetch origin --prune
if ($LASTEXITCODE -ne 0) { throw "Fetch failed" }
if (git status --porcelain) { throw "Working tree is not clean" }

$expectedMain = "1da819dbf2abe9683fc466b4e5ed77ae63cdd858"
$expectedPublication = "cbd1698df6c9f364cded915d6c8087c2067204fe"
$approvedCommit = "<exact finalized commit SHA>"

if ((git rev-parse origin/main).Trim() -ne $expectedMain) { throw "Remote main changed; review again" }
if ((git rev-parse origin/portfolio-demo).Trim() -ne $expectedPublication) { throw "Publication branch changed; review again" }
if ((git rev-parse origin/feature/scanner-stabilization).Trim() -ne $approvedCommit) { throw "Feature checkpoint changed; review again" }

git merge-base --is-ancestor origin/main $approvedCommit
if ($LASTEXITCODE -ne 0) { throw "Main cannot be fast-forwarded" }

git switch main
if ($LASTEXITCODE -ne 0) { throw "Cannot switch to main" }
if ((git rev-parse HEAD).Trim() -ne $expectedMain) { throw "Local main differs; review again" }

git merge --ff-only $approvedCommit
if ($LASTEXITCODE -ne 0) { throw "Fast-forward failed" }
git push origin main
if ($LASTEXITCODE -ne 0) { throw "Push rejected; do not force-push" }
git fetch origin main
if ($LASTEXITCODE -ne 0) { throw "Cannot verify remote main" }
if ((git rev-parse origin/main).Trim() -ne $approvedCommit) { throw "Remote main does not match approved commit" }
```

The final bundle includes an annotated `v1.0.0` stable tag. Check that no remote tag of that name exists before creating or pushing the tag. If the local tag already exists, verify its peeled commit matches the approved commit; otherwise create it on that exact commit. Only after the main update is verified and the owner approves the tag push:

```powershell
git ls-remote --tags origin refs/tags/v1.0.0
# Stop if the preceding command fails or prints an existing tag.
git tag -a v1.0.0 $approvedCommit -m "Advanced Port Scanner portfolio v1.0.0"
# If restoring the final bundle, skip creation when the tag already exists.
git rev-list -n 1 v1.0.0
# Verify the printed commit equals $approvedCommit before pushing.
git push origin refs/tags/v1.0.0
```

Do not push stable tags automatically, change Pages settings, or modify the working `portfolio-demo` branch. If release preparation fails, preserve existing branches and revert only via a new reviewed commit, never a history rewrite. The original `phase1-original` rollback tag remains in the final bundle.
