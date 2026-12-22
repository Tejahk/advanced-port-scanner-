# GitHub Pages publication (requires owner approval)

The deployment workflow is intentionally inactive on main and feature/scanner-stabilization. Only a push creating/updating the dedicated `portfolio-demo` branch triggers the Pages workflow. The artifact allowlist is exactly the static demo files; the scanner Python API and local dashboard are excluded.

**Do not perform these steps before explicit approval.**

1. Ensure the verification workflow on `feature/scanner-stabilization` has passed and review the exact checkpoint. No merge into main is necessary.
2. Open [the repository settings](https://github.com/Tejahk/advanced-port-scanner-/settings/pages). Under Build and deployment, set Source to **GitHub Actions**. Confirm the repository supports Pages without a paid plan; do not activate billing.
3. In a fresh local clone:

```sh
git clone -b feature/scanner-stabilization https://github.com/Tejahk/advanced-port-scanner-.git
cd advanced-port-scanner-
git log -1 --oneline
git switch -c portfolio-demo
git push -u origin portfolio-demo
```

Use the final reviewed checkpoint, not a different commit. Creating the publication branch triggers deployment. If the branch already exists, stop and inspect the branch and deployment state rather than force-pushing.

4. Open the [Actions page](https://github.com/Tejahk/advanced-port-scanner-/actions). Confirm **Publish synthetic demo only** passes and the GitHub Pages deployment job reports a URL.
5. Open the exact deployment URL from the job, expected to be `https://tejahk.github.io/advanced-port-scanner-/` but not verified until deployed. Verify three scenarios, progress, cancellation, filtering, report exports, desktop/mobile layout, and no scan API availability. Then update the README Live Demo link with the verified URL. Do not claim a live demo before verification.

Rollback: preserve main and original tag. If a demo release needs to be taken offline, use repository Settings → Pages to unpublish the site. Keep the reviewed bundle for recovery. Never publish the genuine local API.
