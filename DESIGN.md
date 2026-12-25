# Watchpost Design Direction

## Three Dials

- **ENERGY:** 1 (Calm, high-trust security console)
- **RHYTHM:** 2 (Action-oriented summary header followed by structured diagnostic tables and expandable rows)
- **MOTION:** 1 (Crisp hover/focus/expand transitions only; disabled under `prefers-reduced-motion: reduce`)

## Color Tokens (WCAG AA Verified)

- Canvas: `#0B0E14`
- Elevated Surface: `#121722`
- Subtle Hover Surface: `#192030`
- Border: `#1E2636`
- Primary Text: `#F1F5F9` (17.63:1 on `#0B0E14`)
- Secondary Text: `#94A3B8` (6.99:1 on `#121722`)
- Primary Accent: `#2563EB` with `#FFFFFF` text (5.17:1)
- Semantic Status (always paired with text label and icon):
  - Pass: `#10B981`
  - Warning: `#F59E0B`
  - Critical: `#EF4444`

## Typography

- UI Sans: `system-ui, -apple-system, "Segoe UI", Roboto, sans-serif`
- Monospace: `"JetBrains Mono", "Fira Code", ui-monospace, monospace` — used strictly for file paths, SHA-256 digests, ports, and reviewable shell commands.

## Interaction & Accessibility

- Native `<button type="button">` for actions; `cursor: pointer` on enabled interactive controls, `cursor: not-allowed` on disabled controls.
- Visible `:focus-visible` outline (`2px solid #60A5FA`, `outline-offset: 2px`) on every interactive element.
- Every data view implements explicit Loading, Empty, and Error states with a clear next action.
- Zero em dashes, zero fabricated metrics, zero decorative pulsing dots.
