// Writes dist/theme.css from the compiled theme module, for pages that link the stylesheet
// themselves (`configure(kc, { injectStyles: false })`).
import { writeFileSync } from 'node:fs';
import { themeCss } from '../dist/theme.js';

writeFileSync(new URL('../dist/theme.css', import.meta.url), `${themeCss.trim()}\n`);
