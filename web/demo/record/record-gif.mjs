// Records the README demo GIFs: alice signs in with username, password and TOTP on the shadcn/ui
// demo page, in headless Chromium, inside two drawn devices, and the README's GIF
// (docs/media/native-login-{light,dark}.gif) shows the two side by side:
//   - browser (docs/media/native-login-browser-{light,dark}.gif): a browser window (frame.html) whose
//     address bar stays on one URL for the whole sign-in and pulses at each step; the GIF ends on
//     the caption "One page. No redirects."
//   - phone (docs/media/native-login-phone-{light,dark}.gif): a phone (frame-phone.html) with the
//     app filling the screen and a touch pointer; the GIF ends on "Your app's screens. No browser
//     pop-up." It's the web SDK at phone size, standing in until there is a recording of the iOS
//     demo app.
//
// Needs the demo realm (keycloak-native-auth/demo: docker compose up --wait), the demo dev server
// (pnpm --filter keycloak-web-demo dev) and ffmpeg. From web/:
//
//   pnpm --filter keycloak-web-demo record:gif                 # both devices, both themes
//   pnpm --filter keycloak-web-demo record:gif -- phone dark   # one device and/or one theme
//
// Frames come from Chrome's screencast at 2x and are assembled by ffmpeg with their real timing, so
// the pacing below is what the GIF shows. Not part of CI.
import { execFileSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const APP = process.env.DEMO_URL ?? 'http://localhost:5173/shadcn.html';
// What the browser's address bar shows.
const HOST = process.env.DEMO_HOST ?? 'app.acme.example';
// The window frame, served from the app's origin so the iframe is same-origin.
const FRAME_URL = new URL('/__record-frame.html', APP).href;
// alice in keycloak-native-auth/demo/realm-export/demo-realm.json: the raw secret's UTF-8 bytes are the HMAC key.
const TOTP_SECRET = process.env.TOTP_SECRET ?? 'alice-totp-secret-20261014';
const OUT_DIR = fileURLToPath(new URL('../../../docs/media/', import.meta.url));
const GIF_FPS = 20;
const DEVICES = {
  browser: {
    frame: 'frame.html',
    // The app gets 800x500 (just wider than the md breakpoint, 768, so the signed-in page keeps its
    // two columns), inside the window's 16 px margin, 1 px border and 45 px toolbar.
    viewport: { width: 834, height: 579 },
    caption: 'One page. No redirects.',
    pointer: 'mouse',
    rest: { x: 0.72, y: 0.86 },
    out: (theme) => `native-login-browser-${theme}.gif`,
  },
  phone: {
    frame: 'frame-phone.html',
    // A 390 px wide screen, as on most current phones, inside the margins and the 11 px bezel.
    viewport: { width: 460, height: 880 },
    caption: "Your app's screens. No browser pop-up.",
    pointer: 'touch',
    rest: { x: 0.5, y: 0.8 },
    out: (theme) => `native-login-phone-${theme}.gif`,
  },
};

const args = process.argv.slice(2);
const themes = args.filter((a) => a === 'light' || a === 'dark');
const devices = args.filter((a) => a in DEVICES);
// Each take is kept as a lossless video until the end, so the side-by-side GIF is built from the
// original frames rather than from the other GIFs.
const work = mkdtempSync(join(tmpdir(), 'native-login-'));
try {
  for (const theme of themes.length ? themes : ['light', 'dark']) {
    const takes = {};
    for (const name of devices.length ? devices : Object.keys(DEVICES)) takes[name] = await record(DEVICES[name], theme, work);
    // The README's GIF: the browser and the phone side by side, the phone scaled to the browser's height.
    if (takes.browser && takes.phone) sideBySide(takes.browser, takes.phone, join(OUT_DIR, `native-login-${theme}.gif`));
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}

/** RFC 6238 TOTP: SHA-1, 6 digits, 30 s. */
function totp(now = Date.now()) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now / 30000)));
  const mac = createHmac('sha1', Buffer.from(TOTP_SECRET, 'utf8')).update(counter).digest();
  const offset = mac[mac.length - 1] & 0xf;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

async function record(device, theme, work) {
  const VIEWPORT = device.viewport;
  // The whole take is ~15 s: start it early in a TOTP window so the code typed is still valid.
  while (Date.now() % 30000 > 10000) await pause(250);

  // The installed Chrome when there is one, so no browser download is needed; else Playwright's own.
  const browser = await chromium.launch({ channel: 'chrome' }).catch(() => chromium.launch());
  const context = await browser.newContext({ viewport: VIEWPORT, deviceScaleFactor: 2, colorScheme: theme });
  const page = await context.newPage();
  const frameHtml = readFileSync(new URL(device.frame, import.meta.url), 'utf8');
  await page.route(`${FRAME_URL}*`, (route) => route.fulfill({ contentType: 'text/html', body: frameHtml }));
  await page.addInitScript(cursorScript);
  await page.goto(`${FRAME_URL}?${new URLSearchParams({ app: APP, host: HOST, caption: device.caption, pointer: device.pointer })}`);
  const app = page.frameLocator('#app');
  await app.locator('input[name="username"]').waitFor();
  // The demo's hint about the test users and its step-up test button are for people trying the
  // demo, not for the README.
  await (await (await page.locator('#app').elementHandle()).contentFrame()).evaluate(() => {
    const style = document.createElement('style');
    style.textContent = 'main > p.text-muted-foreground { display: none !important; }';
    document.head.append(style);
    const hide = () => {
      for (const b of document.querySelectorAll('header button')) if (b.textContent?.startsWith('Transfer')) b.style.display = 'none';
    };
    new MutationObserver(hide).observe(document.body, { childList: true, subtree: true });
  });
  const rest = { x: VIEWPORT.width * device.rest.x, y: VIEWPORT.height * device.rest.y };
  await page.mouse.move(rest.x, rest.y);

  const frames = [];
  const cdp = await context.newCDPSession(page);
  cdp.on('Page.screencastFrame', ({ data, sessionId }) => {
    // Arrival time, on the same clock as startedAt and endedAt: Chrome's metadata.timestamp can run
    // seconds apart from it, which stretched the last frame.
    frames.push({ data, t: Date.now() / 1000 });
    void cdp.send('Page.screencastFrameAck', { sessionId }).catch(() => {});
  });
  await cdp.send('Page.startScreencast', { format: 'png', everyNthFrame: 1 });
  const startedAt = Date.now() / 1000;
  // The address bar pulses each time the app moves to the next step: same URL, new screen.
  const pulse = () => page.evaluate(() => window.pulseUrl());

  await pause(900);
  await fill(page, app.locator('input[name="username"]'), 'alice');
  await submit(page, app);
  await app.locator('input[name="password"]').waitFor();
  await pulse();
  await fill(page, app.locator('input[name="password"]'), 'alice-password');
  await submit(page, app);
  await app.locator('input[name="totp"]').waitFor();
  await pulse();
  await fill(page, app.locator('input[name="totp"]'), totp());
  await submit(page, app);
  await app.getByText('Personal info').waitFor();
  await pulse();
  await page.mouse.move(rest.x, rest.y, { steps: 20 });
  await pause(600);
  await page.evaluate(() => window.showCaption());
  await pause(3200);

  const endedAt = Date.now() / 1000;
  await cdp.send('Page.stopScreencast');
  await browser.close();
  const take = toVideo(frames, startedAt, endedAt, join(work, device.out(theme).replace('.gif', '.mkv')));
  toGif(['-i', take], `scale=${VIEWPORT.width}:-1:flags=lanczos`, join(OUT_DIR, device.out(theme)));
  return { file: take, viewport: VIEWPORT };
}

async function fill(page, field, text) {
  await field.waitFor();
  await pause(350);
  await glideTo(page, field);
  await field.click();
  await pause(200);
  await field.pressSequentially(text, { delay: 85 });
  await pause(450);
}

async function submit(page, app) {
  const button = app.locator('button[type="submit"]');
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

/** Writes the screencast frames, with their real durations, to a lossless video at GIF_FPS. */
function toVideo(frames, startedAt, endedAt, out) {
  const dir = mkdtempSync(join(tmpdir(), 'native-login-frames-'));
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
    // -t: the concat demuxer gives the repeated last entry the previous one's duration again, which
    // would hold the last frame twice as long.
    ffmpeg(['-f', 'concat', '-safe', '0', '-i', join(dir, 'frames.txt'), '-vf', `fps=${GIF_FPS}`, '-t', (endedAt - startedAt).toFixed(3), '-c:v', 'ffv1', out]);
    return out;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Puts the two takes next to each other at the browser's height; the shorter one holds its last frame. */
function sideBySide(browser, phone, out) {
  const height = browser.viewport.height;
  const phoneWidth = Math.round((phone.viewport.width * height) / phone.viewport.height);
  toGif(
    ['-i', browser.file, '-i', phone.file],
    `[0:v]scale=${browser.viewport.width}:${height}:flags=lanczos,tpad=stop_mode=clone:stop_duration=2[b];` +
      `[1:v]scale=${phoneWidth}:${height}:flags=lanczos,tpad=stop_mode=clone:stop_duration=2[p];` +
      `[b][p]hstack=shortest=1,trim=duration=${Math.max(duration(browser.file), duration(phone.file)).toFixed(2)}`,
    out
  );
}

function duration(file) {
  return Number(execFileSync('ffprobe', ['-v', 'error', '-show_entries', 'format=duration', '-of', 'csv=p=0', file]).toString().trim());
}

/**
 * A two-pass palette GIF. stats_mode=full: the palette comes from every pixel, so small static
 * colors (the red "Remove") aren't lost to the parts that move.
 */
function toGif(inputs, filter, out) {
  mkdirSync(OUT_DIR, { recursive: true });
  ffmpeg([
    ...inputs,
    '-filter_complex',
    `${filter},split[a][b];[a]palettegen=max_colors=256:stats_mode=full[p];[b][p]paletteuse=dither=sierra2_4a:diff_mode=rectangle`,
    '-loop',
    '0',
    out,
  ]);
  console.log(`${out} (${duration(out).toFixed(1)} s)`);
}

function ffmpeg(args) {
  execFileSync('ffmpeg', ['-y', '-loglevel', 'error', ...args], { stdio: 'inherit' });
}

/** A drawn pointer (an arrow, or a fingertip on the phone) and click ripple: headless Chromium has no visible cursor. */
function cursorScript() {
  // Only in the app's iframe: the pointer is only ever over it.
  if (window === window.top) return;
  const touch = new URLSearchParams(window.top.location.search).get('pointer') === 'touch';
  addEventListener('DOMContentLoaded', () => {
    const style = document.createElement('style');
    style.textContent = `
      #rec-cursor { position: fixed; left: 0; top: 0; z-index: 2147483647; pointer-events: none; width: 22px; height: 22px;
        transform: translate(-3px, -2px); filter: drop-shadow(0 1px 2px rgb(0 0 0 / .35)); }
      .rec-ripple { position: fixed; z-index: 2147483646; pointer-events: none; width: 34px; height: 34px; margin: -17px 0 0 -17px;
        border-radius: 50%; background: rgb(99 102 241 / .35); animation: rec-ripple .45s ease-out forwards; }
      @keyframes rec-ripple { from { transform: scale(.3); opacity: 1 } to { transform: scale(1.4); opacity: 0 } }
      #rec-cursor.touch { width: 30px; height: 30px; transform: translate(-50%, -50%); border-radius: 50%; filter: none;
        background: rgb(120 120 128 / .38); box-shadow: 0 0 0 1.5px rgb(255 255 255 / .7), 0 2px 6px rgb(0 0 0 / .25);
        opacity: 0; transition: opacity .25s ease; }
      #rec-cursor.touch.down { opacity: 1; transition: none; }`;
    document.head.append(style);
    const cursor = document.createElement('div');
    cursor.id = 'rec-cursor';
    if (touch) cursor.className = 'touch';
    else
      cursor.innerHTML =
        '<svg viewBox="0 0 22 22" width="22" height="22"><path d="M3 2l14 9.5-6.2 1.2 3.6 6.8-2.6 1.3-3.6-6.8L3.6 18z" fill="#fff" stroke="#111" stroke-width="1.3" stroke-linejoin="round"/></svg>';
    document.body.append(cursor);
    addEventListener('mousemove', (e) => ((cursor.style.left = `${e.clientX}px`), (cursor.style.top = `${e.clientY}px`)), true);
    addEventListener(
      'mousedown',
      (e) => {
        const ripple = document.createElement('div');
        ripple.className = 'rec-ripple';
        ripple.style.left = `${e.clientX}px`;
        ripple.style.top = `${e.clientY}px`;
        document.body.append(ripple);
        setTimeout(() => ripple.remove(), 500);
      },
      true
    );
    // A fingertip shows only while it touches the screen.
    if (touch) {
      addEventListener('mousedown', () => cursor.classList.add('down'), true);
      addEventListener('mouseup', () => setTimeout(() => cursor.classList.remove('down'), 180), true);
    }
  });
}
