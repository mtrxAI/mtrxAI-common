# Shared UI kit

Canonical styles, Tailwind theme, formatters and logo for the **mtrxAI-peer** (`peer/ui/v2/index.html`) and **mtrxAI-server** (`server/ui/v1/index.html`) dashboards, so both look and behave the same.

| File | Purpose |
|------|---------|
| `tailwind.config.js` | Tailwind Play CDN theme (dark `slate` palette, `xs` breakpoint) |
| `tokens.css` | CSS variables (`--color-bg`, `--color-accent`, `--color-danger`, …) |
| `components.css` | Shared base + components: focus ring, table headers, scrollbars, `.btn-icon*`, `.page-stack` |
| `formatters.js` | `fmtGpu` / `locationLine` helpers |
| `logo.svg` | Brand mark |
| `sync_ui.py` | Copies the files above into the peer and server repos |

## How peer / server consume these

The dashboards are single HTML files embedded with `include_str!`, and Docker builds copy one repo at a time, so they cannot import from this repo at build time. Instead each `index.html` carries generated blocks between markers:

```text
/* >>> mtrxai-shared-tailwind (...) */  ... /* <<< mtrxai-shared-tailwind */   <- tailwind.config.js
/* >>> mtrxai-shared-css (...) */       ... /* <<< mtrxai-shared-css */        <- tokens.css + components.css
```

`logo.svg` is copied to `peer/ui/assets/logo.svg` and `server/ui/assets/logo.svg`.

## Changing the shared look

1. Edit the files here (never the generated blocks in the HTML).
2. From the org root (the folder holding the sibling repos), run:

   ```bash
   python3 mtrxAI-common/ui/sync_ui.py          # rewrite the blocks + logos
   python3 mtrxAI-common/ui/sync_ui.py --check  # CI: exit 1 if anything drifted
   ```

3. Commit the result in each repo. The peer and server `Test` workflows run the `--check` step.

`formatters.js` is still synced by hand: keep the Alpine `fmtGpu` / `locationLine` methods aligned with it.

## Conventions both dashboards follow

- Layout: fixed left sidebar (`w-56`, collapsible to `w-14`), `h-14` top bar, content in `main.page-stack` with `p-6`.
- Nav item: `border-l-2` accent bar, `bg-slate-800` when active, 20px outline icon + label (icon only when collapsed).
- Card: `rounded-lg border border-slate-800 bg-slate-900/80 p-4` (`p-6` for forms).
- Primary button: `rounded-lg bg-blue-500 px-4 py-2 text-sm font-medium text-white hover:bg-blue-600`; icon actions use `.btn-icon-*`.
- Input: `rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm` (focus ring comes from `components.css`).
- Table header: `bg-slate-800/50 text-xs uppercase tracking-wide text-slate-500`.
- Sign-in / onboarding: centered logo tile, `mtrx`+`AI` wordmark, form inside a card.
