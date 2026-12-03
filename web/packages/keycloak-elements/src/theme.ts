/**
 * The styled default (spec/22 phase 4). It styles the `data-kc-part` hooks that the elements and
 * the React components share, inside any element with `data-kc-theme`: every `kc-*` element sets
 * it on its root unless it has `unstyled`, and a React app can put it on a wrapper.
 *
 * Every selector is wrapped in `:where()` (no specificity) and the whole sheet sits in the
 * `keycloak-elements` cascade layer, so any rule of the page wins without `!important`. Theme it
 * with the `--kc-*` custom properties; `theme="light"` or `theme="dark"` pins a scheme, the default
 * follows `prefers-color-scheme`.
 */
export const themeCss = String.raw`
@layer keycloak-elements {
  :where([data-kc-theme]) {
    --kc-font: inherit;
    --kc-font-size: 15px;
    --kc-radius: 8px;
    --kc-gap: 14px;
    --kc-control-height: 40px;
    --kc-color-text: #16181d;
    --kc-color-muted: #5d6470;
    --kc-color-surface: #ffffff;
    --kc-color-subtle: #f3f4f6;
    --kc-color-border: #d4d8de;
    --kc-color-accent: #2f5bea;
    --kc-color-accent-text: #ffffff;
    --kc-color-danger: #b42318;
    --kc-color-danger-text: #ffffff;
    --kc-color-focus: color-mix(in srgb, var(--kc-color-accent) 35%, transparent);

    display: flex;
    flex-direction: column;
    gap: var(--kc-gap);
    font-family: var(--kc-font);
    font-size: var(--kc-font-size);
    line-height: 1.45;
    color: var(--kc-color-text);
    color-scheme: light;
  }

  :where([data-kc-theme="dark"]) {
    --kc-color-text: #e9ebef;
    --kc-color-muted: #9aa1ad;
    --kc-color-surface: #16191e;
    --kc-color-subtle: #20242b;
    --kc-color-border: #353a44;
    --kc-color-accent: #7b9cff;
    --kc-color-accent-text: #0b0d12;
    --kc-color-danger: #ff8a7a;
    --kc-color-danger-text: #1a0603;
    color-scheme: dark;
  }

  @media (prefers-color-scheme: dark) {
    :where([data-kc-theme="auto"]) {
      --kc-color-text: #e9ebef;
      --kc-color-muted: #9aa1ad;
      --kc-color-surface: #16191e;
      --kc-color-subtle: #20242b;
      --kc-color-border: #353a44;
      --kc-color-accent: #7b9cff;
      --kc-color-accent-text: #0b0d12;
      --kc-color-danger: #ff8a7a;
      --kc-color-danger-text: #1a0603;
      color-scheme: dark;
    }
  }

  /* An element nested in a themed one (a step-up inside <kc-credentials>) keeps the layout. */
  :where([data-kc-theme]) :where([data-kc-root]) {
    display: flex;
    flex-direction: column;
    gap: var(--kc-gap);
  }

  :where([data-kc-theme]) :where(p, h2, h3, ul) {
    margin: 0;
  }

  :where([data-kc-theme]) :where([data-kc-part="header"]) {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  :where([data-kc-theme]) :where([data-kc-part="title"]) {
    font-size: 1.35em;
    font-weight: 600;
    letter-spacing: -0.01em;
  }

  :where([data-kc-theme]) :where([data-kc-part="subtitle"]) {
    font-size: 1em;
    font-weight: 600;
  }

  :where([data-kc-theme]) :where([data-kc-part="header"] [data-kc-part="subtitle"], [data-kc-part="description"], [data-kc-part="status"], [data-kc-part="item-detail"], [data-kc-part="alternatives-title"]) {
    color: var(--kc-color-muted);
    font-weight: 400;
  }

  :where([data-kc-theme]) :where([data-kc-part="form"], [data-kc-part="failure"]) {
    display: flex;
    flex-direction: column;
    gap: var(--kc-gap);
    margin: 0;
  }

  :where([data-kc-theme]) :where([data-kc-part="field"]) {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  :where([data-kc-theme]) :where([data-kc-part="label"]) {
    font-size: 0.9em;
    font-weight: 500;
  }

  :where([data-kc-theme]) :where([data-kc-part="input"], [data-kc-part="select"]) {
    box-sizing: border-box;
    width: 100%;
    min-height: var(--kc-control-height);
    padding: 8px 12px;
    font: inherit;
    color: var(--kc-color-text);
    background: var(--kc-color-surface);
    border: 1px solid var(--kc-color-border);
    border-radius: var(--kc-radius);
    outline: none;
    transition: border-color 120ms, box-shadow 120ms;
  }

  :where([data-kc-theme]) :where(textarea[data-kc-part="input"]) {
    min-height: calc(var(--kc-control-height) * 2);
    resize: vertical;
  }

  :where([data-kc-theme]) :where([data-kc-part="input"], [data-kc-part="select"]):focus-visible {
    border-color: var(--kc-color-accent);
    box-shadow: 0 0 0 3px var(--kc-color-focus);
  }

  :where([data-kc-theme]) :where([data-kc-part="input"], [data-kc-part="select"]):disabled {
    background: var(--kc-color-subtle);
    color: var(--kc-color-muted);
  }

  :where([data-kc-theme]) :where([data-invalid]) :where([data-kc-part="input"]) {
    border-color: var(--kc-color-danger);
  }

  :where([data-kc-theme]) :where([data-kc-part="error"]) {
    color: var(--kc-color-danger);
    font-size: 0.9em;
  }

  :where([data-kc-theme]) :where([data-kc-part="message"]) {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 10px 12px;
    color: var(--kc-color-danger);
    background: color-mix(in srgb, var(--kc-color-danger) 9%, transparent);
    border-radius: var(--kc-radius);
  }

  :where([data-kc-theme]) :where([data-kc-part="submit"], [data-kc-part="secondary"], [data-kc-part="cancel"], [data-kc-part="danger"], [data-kc-part="alternative"]) {
    box-sizing: border-box;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    min-height: var(--kc-control-height);
    padding: 8px 16px;
    font: inherit;
    font-weight: 500;
    border: 1px solid transparent;
    border-radius: var(--kc-radius);
    cursor: pointer;
    transition: background-color 120ms, border-color 120ms, opacity 120ms;
  }

  :where([data-kc-theme]) :where([data-kc-part="submit"]) {
    width: 100%;
    color: var(--kc-color-accent-text);
    background: var(--kc-color-accent);
  }

  :where([data-kc-theme]) :where([data-kc-part="submit"]):hover:not(:disabled) {
    background: color-mix(in srgb, var(--kc-color-accent) 88%, var(--kc-color-text));
  }

  :where([data-kc-theme]) :where([data-kc-part="secondary"], [data-kc-part="alternative"]) {
    color: var(--kc-color-text);
    background: var(--kc-color-surface);
    border-color: var(--kc-color-border);
  }

  :where([data-kc-theme]) :where([data-kc-part="secondary"], [data-kc-part="alternative"], [data-kc-part="cancel"]):hover:not(:disabled) {
    background: var(--kc-color-subtle);
  }

  :where([data-kc-theme]) :where([data-kc-part="cancel"]) {
    color: var(--kc-color-muted);
    background: transparent;
  }

  :where([data-kc-theme]) :where([data-kc-part="danger"]) {
    color: var(--kc-color-danger-text);
    background: var(--kc-color-danger);
  }

  :where([data-kc-theme]) :where(button[data-kc-part]):disabled {
    opacity: 0.55;
    cursor: default;
  }

  :where([data-kc-theme]) :where(button[data-kc-part], a[data-kc-part]):focus-visible {
    outline: none;
    box-shadow: 0 0 0 3px var(--kc-color-focus);
  }

  :where([data-kc-theme]) :where([data-kc-part="form"]) > :where([data-kc-part="secondary"], [data-kc-part="cancel"]) {
    width: 100%;
  }

  :where([data-kc-theme]) :where([data-kc-part="links"]) {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 8px;
  }

  :where([data-kc-theme]) :where([data-kc-part="link"]) {
    padding: 0;
    font: inherit;
    font-size: 0.92em;
    color: var(--kc-color-accent);
    background: none;
    border: none;
    cursor: pointer;
    text-decoration: none;
  }

  :where([data-kc-theme]) :where([data-kc-part="link"]):hover {
    text-decoration: underline;
  }

  :where([data-kc-theme]) :where([data-kc-part="alternatives"]) {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding-top: var(--kc-gap);
    border-top: 1px solid var(--kc-color-border);
  }

  :where([data-kc-theme]) :where([data-kc-part="alternatives-title"]) {
    font-size: 0.9em;
  }

  :where([data-kc-theme]) :where([data-kc-part="hints"]) {
    padding-left: 1.2em;
    color: var(--kc-color-muted);
    font-size: 0.9em;
  }

  :where([data-kc-theme]) :where([data-kc-part="checkbox"]) {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  :where([data-kc-theme]) :where([data-kc-part="checkbox"] input) {
    accent-color: var(--kc-color-accent);
  }

  /* A choice among a few entries (organization_select): one bordered row per option. */
  :where([data-kc-theme]) :where([data-kc-part="options"]) {
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin: 0;
    padding: 0;
    border: 0;
    min-width: 0;
  }

  :where([data-kc-theme]) :where([data-kc-part="options"] > legend) {
    padding: 0;
    margin-bottom: 4px;
  }

  :where([data-kc-theme]) :where([data-kc-part="option"]) {
    display: flex;
    align-items: center;
    gap: 10px;
    min-height: var(--kc-control-height);
    padding: 0 12px;
    border: 1px solid var(--kc-color-border);
    border-radius: var(--kc-radius);
    background: var(--kc-color-surface);
    cursor: pointer;
  }

  :where([data-kc-theme]) :where([data-kc-part="option"]:has(input:checked)) {
    border-color: var(--kc-color-accent);
  }

  :where([data-kc-theme]) :where([data-kc-part="option"] input) {
    margin: 0;
    accent-color: var(--kc-color-accent);
  }

  :where([data-kc-theme]) :where([data-kc-part="number"]) {
    font-size: 2.4em;
    font-weight: 600;
    text-align: center;
    font-variant-numeric: tabular-nums;
  }

  :where([data-kc-theme]) :where([data-kc-part="terms-text"]) {
    max-height: 14em;
    overflow: auto;
    padding: 10px 12px;
    background: var(--kc-color-subtle);
    border-radius: var(--kc-radius);
    white-space: pre-wrap;
  }

  :where([data-kc-theme]) :where([data-kc-part="credential-type"]) {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 8px;
    padding-top: var(--kc-gap);
    border-top: 1px solid var(--kc-color-border);
  }

  :where([data-kc-theme]) :where([data-kc-part="list"]) {
    align-self: stretch;
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 0;
    list-style: none;
  }

  /* A list item: title and details on the left, the badge or the actions on the right. */
  :where([data-kc-theme]) :where([data-kc-part="item"]) {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    align-items: center;
    column-gap: 12px;
    row-gap: 2px;
    padding: 10px 12px;
    border: 1px solid var(--kc-color-border);
    border-radius: var(--kc-radius);
  }

  :where([data-kc-theme]) :where([data-kc-part="item"]) > * {
    grid-column: 1;
  }

  :where([data-kc-theme]) :where([data-kc-part="item"]) > :where([data-kc-part="badge"], [data-kc-part="actions"], button) {
    grid-column: 2;
    grid-row: 1 / span 4;
    justify-self: end;
  }

  :where([data-kc-theme]) :where([data-kc-part="item"]) > :where([data-kc-part="form"], [data-kc-part="confirm"]) {
    grid-column: 1 / -1;
  }

  :where([data-kc-theme]) :where([data-kc-part="item-title"]) {
    font-weight: 500;
    overflow-wrap: anywhere;
  }

  :where([data-kc-theme]) :where([data-kc-part="item-detail"]) {
    font-size: 0.9em;
  }

  :where([data-kc-theme]) :where([data-kc-part="actions"], [data-kc-part="confirm"]) {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }

  :where([data-kc-theme]) :where([data-kc-part="confirm"]) {
    padding-top: 8px;
  }

  :where([data-kc-theme]) :where([data-kc-part="confirm"] [data-kc-part="description"]) {
    flex-basis: 100%;
  }

  :where([data-kc-theme]) :where([data-kc-part="item"] button[data-kc-part]) {
    min-height: 32px;
    padding: 4px 12px;
    font-size: 0.9em;
  }

  :where([data-kc-theme]) :where([data-kc-part="badge"]) {
    align-self: start;
    padding: 2px 8px;
    font-size: 0.8em;
    font-weight: 500;
    color: var(--kc-color-accent);
    background: color-mix(in srgb, var(--kc-color-accent) 12%, transparent);
    border-radius: 999px;
  }

  :where(dialog[data-kc-part="step-up-dialog"]) {
    width: min(420px, calc(100vw - 32px));
    padding: 24px;
    /* Outside any themed root: the system colors follow the scheme like the "auto" theme inside. */
    color-scheme: light dark;
    border: 1px solid color-mix(in srgb, CanvasText 16%, transparent);
    border-radius: 12px;
    background: Canvas;
    color: CanvasText;
  }

  :where(dialog[data-kc-part="step-up-dialog"])::backdrop {
    background: rgb(10 12 16 / 45%);
  }

  :where(kc-sign-in, kc-sign-up, kc-reset-password, kc-step-up, kc-required-action, kc-profile, kc-credentials, kc-sessions, kc-organization-switcher) {
    display: block;
  }

  :where(kc-signed-in, kc-signed-out) {
    display: contents;
  }

  :where(kc-signed-in, kc-signed-out)[hidden] {
    display: none;
  }
}
`;

let injected: WeakSet<Document> | undefined;

/**
 * Adds the default theme to the document once (a constructed stylesheet where supported, which a
 * strict `style-src` CSP allows; a `<style>` otherwise). `configure({ injectStyles: false })` skips
 * it for pages that link `@p2-inc/keycloak-elements/theme.css` themselves.
 */
export function injectTheme(doc: Document = document): void {
  injected ??= new WeakSet();
  if (injected.has(doc)) return;
  injected.add(doc);
  try {
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(themeCss);
    doc.adoptedStyleSheets = [sheet, ...doc.adoptedStyleSheets];
    return;
  } catch {
    // No constructable stylesheets (older browsers, jsdom).
  }
  const style = doc.createElement('style');
  style.setAttribute('data-kc-elements', '');
  style.textContent = themeCss;
  doc.head.prepend(style);
}
