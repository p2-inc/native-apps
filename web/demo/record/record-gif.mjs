// Records the README demo GIFs (docs/media/native-login-{light,dark}.gif): alice signs in with
// username, password and TOTP on the shadcn/ui demo page, in headless Chromium.
//
// Needs the demo realm (keycloak-native-auth/demo: docker compose up --wait), the demo dev server
// (pnpm --filter keycloak-web-demo dev) and ffmpeg. From web/:
//
//   pnpm --filter keycloak-web-demo record:gif            # both themes
//   pnpm --filter keycloak-web-demo record:gif -- dark    # one theme
//
// Frames come from Chrome's screencast at 2x and are assembled by ffmpeg with their real timing, so
// the pacing below is what the GIF shows. Not part of CI.
import { execFileSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const APP = process.env.DEMO_URL ?? 'http://localhost:5173/shadcn.html';
// alice in keycloak-native-auth/demo/realm-export/demo-realm.json: the raw secret's UTF-8 bytes are the HMAC key.
const TOTP_SECRET = process.env.TOTP_SECRET ?? 'alice-totp-secret-20261014';
const OUT_DIR = fileURLToPath(new URL('../../../docs/media/', import.meta.url));
// Just wider than the md breakpoint (768), so the signed-in page keeps its two columns.
const VIEWPORT = { width: 800, height: 500 };
const GIF_WIDTH = 800;
const GIF_FPS = 20;

const themes = process.argv.slice(2).filter((a) => a === 'light' || a === 'dark');
for (const theme of themes.length ? themes : ['light', 'dark']) await record(theme);

/** RFC 6238 TOTP: SHA-1, 6 digits, 30 s. */
function totp(now = Date.now()) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now / 30000)));
  const mac = createHmac('sha1', Buffer.from(TOTP_SECRET, 'utf8')).update(counter).digest();
  const offset = mac[mac.length - 1] & 0xf;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

async function record(theme) {
  // The whole take is ~12 s: start it early in a TOTP window so the code typed is still valid.
  while (Date.now() % 30000 > 12000) await new Promise((r) => setTimeout(r, 250));

  // The installed Chrome when there is one, so no browser download is needed; else Playwright's own.
  const browser = await chromium.launch({ channel: 'chrome' }).catch(() => chromium.launch());
  const context = await browser.newContext({ viewport: VIEWPORT, deviceScaleFactor: 2, colorScheme: theme });
  const page = await context.newPage();
  await page.addInitScript(cursorScript);
  await page.goto(APP);
  // The demo's hint about the test users and its step-up test button are for people trying the
  // demo, not for the README.
  await page.addStyleTag({ content: 'main > p.text-muted-foreground { display: none !important; }' });
  await page.evaluate(() => {
    const hide = () => {
      for (const b of document.querySelectorAll('header button')) if (b.textContent?.startsWith('Transfer')) b.style.display = 'none';
    };
    new MutationObserver(hide).observe(document.body, { childList: true, subtree: true });
  });
  await page.locator('input[name="username"]').waitFor();
  await page.mouse.move(VIEWPORT.width * 0.72, VIEWPORT.height * 0.86);

  const frames = [];
  const cdp = await context.newCDPSession(page);
  cdp.on('Page.screencastFrame', ({ data, metadata, sessionId }) => {
    frames.push({ data, t: metadata.timestamp });
    void cdp.send('Page.screencastFrameAck', { sessionId }).catch(() => {});
  });
  await cdp.send('Page.startScreencast', { format: 'png', everyNthFrame: 1 });
  const startedAt = Date.now() / 1000;

  await pause(900);
  await fill(page, 'input[name="username"]', 'alice');
  await submit(page);
  await fill(page, 'input[name="password"]', 'alice-password');
  await submit(page);
  await fill(page, 'input[name="totp"]', totp());
  await submit(page);
  await page.getByText('Alice', { exact: false }).first().waitFor();
  await page.mouse.move(VIEWPORT.width * 0.72, VIEWPORT.height * 0.86, { steps: 20 });
  await pause(2800);

  const endedAt = Date.now() / 1000;
  await cdp.send('Page.stopScreencast');
  await browser.close();
  toGif(frames, startedAt, endedAt, join(OUT_DIR, `native-login-${theme}.gif`));
}

async function fill(page, selector, text) {
  const field = page.locator(selector);
  await field.waitFor();
  await pause(350);
  await glideTo(page, field);
  await field.click();
  await pause(200);
  await field.pressSequentially(text, { delay: 85 });
  await pause(450);
}

async function submit(page) {
  const button = page.locator('button[type="submit"]');
  await glideTo(page, button);
  await button.click();
}

async function glideTo(page, locator) {
  const box = await locator.boundingBox();
  await page.mouse.move(box.x + box.width * 0.5, box.y + box.height * 0.55, { steps: 18 });
  await pause(120);
}

function pause(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

/** Writes the frames with their real durations, then a two-pass palette GIF. */
function toGif(frames, startedAt, endedAt, out) {
  const dir = mkdtempSync(join(tmpdir(), 'native-login-'));
  try {
    const shots = frames.filter((f) => f.t >= startedAt - 0.05);
    const lines = [];
    shots.forEach((f, i) => {
      const file = join(dir, `${String(i).padStart(5, '0')}.png`);
      writeFileSync(file, Buffer.from(f.data, 'base64'));
      const next = i + 1 < shots.length ? shots[i + 1].t : endedAt;
      lines.push(`file '${file}'`, `duration ${Math.max(next - f.t, 0.001).toFixed(4)}`);
    });
    lines.push(`file '${join(dir, `${String(shots.length - 1).padStart(5, '0')}.png`)}'`);
    writeFileSync(join(dir, 'frames.txt'), lines.join('\n'));
    mkdirSync(OUT_DIR, { recursive: true });
    const filters = `fps=${GIF_FPS},scale=${GIF_WIDTH}:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=256:stats_mode=full[p];[b][p]paletteuse=dither=sierra2_4a:diff_mode=rectangle`;
    execFileSync('ffmpeg', ['-y', '-loglevel', 'error', '-f', 'concat', '-safe', '0', '-i', join(dir, 'frames.txt'), '-vf', filters, '-loop', '0', out], {
      stdio: 'inherit',
    });
    console.log(`${out} (${shots.length} frames, ${(endedAt - startedAt).toFixed(1)} s)`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** A drawn pointer and click ripple: headless Chromium has no visible cursor. */
function cursorScript() {
  addEventListener('DOMContentLoaded', () => {
    const style = document.createElement('style');
    style.textContent = `
      #rec-cursor { position: fixed; left: 0; top: 0; z-index: 2147483647; pointer-events: none; width: 22px; height: 22px;
        transform: translate(-3px, -2px); filter: drop-shadow(0 1px 2px rgb(0 0 0 / .35)); }
      .rec-ripple { position: fixed; z-index: 2147483646; pointer-events: none; width: 34px; height: 34px; margin: -17px 0 0 -17px;
        border-radius: 50%; background: rgb(99 102 241 / .35); animation: rec-ripple .45s ease-out forwards; }
      @keyframes rec-ripple { from { transform: scale(.3); opacity: 1 } to { transform: scale(1.4); opacity: 0 } }`;
    document.head.append(style);
    const cursor = document.createElement('div');
    cursor.id = 'rec-cursor';
    cursor.innerHTML =
      '<svg viewBox="0 0 22 22" width="22" height="22"><path d="M3 2l14 9.5-6.2 1.2 3.6 6.8-2.6 1.3-3.6-6.8L3.6 18z" fill="#fff" stroke="#111" stroke-width="1.3" stroke-linejoin="round"/></svg>';
    document.body.append(cursor);
    addEventListener('mousemove', (e) => (cursor.style.left = `${e.clientX}px`, cursor.style.top = `${e.clientY}px`), true);
    addEventListener('mousedown', (e) => {
      const ripple = document.createElement('div');
      ripple.className = 'rec-ripple';
      ripple.style.left = `${e.clientX}px`;
      ripple.style.top = `${e.clientY}px`;
      document.body.append(ripple);
      setTimeout(() => ripple.remove(), 500);
    }, true);
  });
}
