# 0011. A fluid, accessible interface

- Status: Accepted
- Date: 2026-12-09

## Context

The interface was designed at 1440 pixels: on a 2560-pixel screen its text stayed at 11
to 14 pixels while fields stretched across the screen, and SVG charts scaled their labels
up with the drawing. Several accessibility gaps were also known: secondary text below the
WCAG AA contrast ratio (3.2:1), focus outlines removed on inputs, clickable rows without
keyboard support for Space, a dialog without focus management, filter chips without
state for assistive technologies, selects labelled with internal names.

## Decision

- **Sizes in rem, root size fluid**: every length of the stylesheet is in rem (borders
  excepted). The root font size is `clamp(100%, 58.33% + 0.4167vw, 125%)`: 16 pixels up
  to 1600 pixels wide, growing to 20 pixels at 2560, and relative to the browser's own
  setting. Content width is capped at 112 rem. Breakpoints stay in pixels.
- **Charts sized to their container**: their SVG coordinate space is the container's
  pixel width, so labels keep the text size.
- **Accessibility baseline** (WCAG 2.2 AA as the target):
  - contrast of secondary text raised to at least 5:1, smallest text 12 px;
  - visible `:focus-visible` outline on every control;
  - skip link, landmarks, `aria-current` in the navigation, a document title per page,
    focus moved to the page after navigation;
  - Enter and Space on elements acting as buttons, descriptive labels on finding rows
    and rule cards;
  - the finding panel is a modal dialog: focus moves in, Tab is trapped, Escape closes,
    focus returns to the row;
  - filter chips expose `aria-pressed`; error toasts are alerts; tables use captions
    and column headers; charts have text alternatives;
  - `prefers-reduced-motion`, `prefers-contrast: more` and `forced-colors` are honoured.

## Consequences

- One CSS change scales the whole interface; new styles must use rem.
- The baseline was checked by inspection and screenshots, not by an automated audit: an
  axe-core run in CI would need a headless browser, which the pipeline does not have yet.

## Alternatives considered

- **CSS `zoom` per breakpoint**: simpler, but it also scales viewport units and sticky
  elements unevenly.
- **A component library**: the interface has no build step and no third-party code by
  design (ADR 0005, CSP).
