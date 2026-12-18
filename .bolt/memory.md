# Project memory

## Product intent & audience

- PatchProof: security audit dashboard for AI-assisted vulnerability detection, exploitation, and patching of Python/Flask code.
- Target audience: hackathon judges / security evaluators watching a live scan → exploit → patch pipeline.
- Feature set: one-click report export (JSON/HTML/print-ready PDF), drag-and-drop `.py` upload scanning, side-by-side diff viewer with exploit attempt logs, Bandit comparison stat card, Ollama model switcher dropdown.
- Recently extended toward real local backend integration (Ollama + Bandit) while keeping a safe demo fallback.

## Brand personality & voice

- Developer-tool, security-professional tone: precise, evidence-driven, trustworthy.
- Voice favors concrete proof ("verified exploitable", "false positives eliminated") over marketing claims.

## Visual design & UX direction

- Prior redesign replaced a weak UI with a polished, hierarchy-driven security workspace; user cares strongly about visual quality (called original UI "shit").
- Security-focused styling: red/green diff coloring (− red / + green), stat cards, evidence-focused layouts.
- Top bar wraps onto multiple lines on small screens; model dropdown must remain visible on mobile.
- Findings table rows are clickable, opening side-by-side before/after code diffs alongside attempt logs (e.g. "Attempt 1/3, 2/3…") to demonstrate model learning.
- Sidebar navigation (Overview, Live runs, Patch history, Benchmarks, Targets, Reports) uses scroll-to-section behavior with active-state highlighting; notification, Add target, copy payload, and close-evidence buttons are wired to real interactions.
- Tech: JSX + Tailwind classes, lucide-react icons; modules imported via `@/` alias (per `.bolt/prompt`).

## Decisions, constraints & rationale

- All five requested features were kept; none dropped.
- Frontend demo originally used local pattern detection; a local backend bridge (`server/index.mjs`, run via `npm run backend`, port 8787) now proxies scans to real Ollama and Bandit.
- Scan flow: frontend POSTs uploaded Python source to `POST http://127.0.0.1:8787/api/scan`; backend runs Bandit (JSON output) plus Ollama analysis, updates Bandit comparison count, and reports which model ran.
- Security constraint: backend never executes uploaded Python files; returns safe fallback messages when Bandit/Ollama is unavailable. Localhost access limited to common Vite dev origins.
- Users must install Bandit (`python -m pip install bandit`) and Ollama locally; a model like `qwen2.5-coder:3b` must be pulled before real results appear.
- Report export implemented as print-ready PDF via browser print plus JSON/HTML downloads.
- VS Code handoff documented: Bolt project Download → unzip → open folder → `npm install`; no manual file copying needed.
- Could not create the `siri` branch: project is not a Git repository (user may need to init/push after moving to VS Code).
- Codebase started as a blank Vite + React starter; dashboard was built from scratch, not patched.

## Open questions & assumptions

- Ollama/Bandit bridge is untested against a real local install — user hasn't confirmed end-to-end results yet.
- Target Ollama models (e.g. qwen2.5-coder:3b/7b, deepseek-coder) assumed available locally; hardware-dependent.
- Sandboxed exploit execution still not implemented.
- User offered to paste legacy `App.jsx`/CSS code — may share for merge or comparison.
- Git repo setup and pushing to `siri` branch still unresolved; may happen now that VS Code workflow is documented.