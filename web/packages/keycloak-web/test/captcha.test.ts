/** The captcha (spec/03 §4.22): the ALTCHA solver, and CaptchaIT replayed. */
import { webcrypto } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  LoginController,
  NativeAuthErrorCode,
  accessTokenClaims,
  altchaPayload,
  answerFields,
  parseChallenge,
  parseMetadata,
  solveAltcha,
  type AltchaPuzzle,
  type LoginParameters,
  type LoginResult,
} from '../src';
import { authorized, exchange, expectError, form, loadTranscript, replay, requireChallenge } from './support';

const CLIENT = 'demo-native-captcha';
const METADATA = 'CaptchaIT.metadataAdvertisesCaptcha';
const PARAMETERS: LoginParameters = { scope: 'openid profile', deviceName: 'NativeAuthIT' };

function harness(name: string) {
  return replay([`CaptchaIT.${name}`], CLIENT, { metadataFrom: METADATA });
}

/** The `payload` the IT sent in exchange `seq`. */
function recordedPayload(name: string, seq: number): string {
  return form(loadTranscript(`CaptchaIT.${name}`), seq).payload!;
}

/** A puzzle as the server makes one, with a chosen secret number. */
async function makePuzzle(algorithm: string, maxNumber: number, number: number): Promise<AltchaPuzzle> {
  const salt = `0123456789abcdef01234567?alg=${algorithm}&expires=1&kid=k&action=native-login&max=${maxNumber}&`;
  const digest = await webcrypto.subtle.digest(algorithm, new TextEncoder().encode(salt + number));
  const challenge = Buffer.from(digest).toString('hex');
  return { algorithm, challenge, salt, maxNumber, signature: 'sig' };
}

describe('ALTCHA solver', () => {
  it('finds the number with SHA-512 and SHA-256, on the main thread without workers', async () => {
    for (const algorithm of ['SHA-512', 'SHA-256']) {
      const puzzle = await makePuzzle(algorithm, 5000, 4321);
      const solution = await solveAltcha(puzzle);
      expect(solution.number).toBe(4321);
      expect(solution.worker).toBe(false);
      expect(JSON.parse(atob(solution.payload))).toEqual({
        algorithm,
        challenge: puzzle.challenge,
        number: 4321,
        salt: puzzle.salt,
        signature: 'sig',
      });
    }
  });

  it('builds the payload byte for byte as the IT sent it', () => {
    const t = loadTranscript('CaptchaIT.coraSolvesThePuzzleAndSignsIn');
    const captcha = parseChallenge((exchange(t, 1).response.json as { challenges: unknown[] }).challenges[0] as never);
    if (captcha?.type !== 'captcha' || captcha.params.puzzle === undefined) throw new Error('no puzzle');
    const sent = form(t, 2).payload!;
    const number = (JSON.parse(atob(sent)) as { number: number }).number;
    expect(altchaPayload(captcha.params.puzzle, number)).toBe(sent);
  });

  it('fails with captcha_failed when no number matches', async () => {
    const puzzle = { ...(await makePuzzle('SHA-256', 1000, 10)), challenge: '00'.repeat(32) };
    expect((await expectError(() => solveAltcha(puzzle))).code).toBe(NativeAuthErrorCode.captchaFailed);
  });

  it('stops when aborted', async () => {
    const puzzle = await makePuzzle('SHA-512', 10_000_000, 9_999_999);
    const controller = new AbortController();
    const running = solveAltcha(puzzle, { signal: controller.signal });
    setTimeout(() => controller.abort(), 20);
    await expect(running).rejects.toMatchObject({ name: 'AbortError' });
  });

  it('solves the default difficulty (max 100000, SHA-512) in reasonable time', async () => {
    // Worst case: the number is the last one tried. A random number takes half as long on average.
    const puzzle = await makePuzzle('SHA-512', 100_000, 100_000);
    const solution = await solveAltcha(puzzle);
    expect(solution.number).toBe(100_000);
    console.info(`ALTCHA SHA-512, 100001 candidates (worst case, main thread, Node ${process.version}): ${solution.took} ms`);
    expect(solution.took).toBeLessThan(20_000);
  }, 30_000);
});

describe('captcha', () => {
  it('metadata advertises the type', () => {
    expect(parseMetadata(exchange(loadTranscript(METADATA), 1).response.json).challengeTypesSupported).toContain('captcha');
  });

  it('encodes the answer as payload', () => {
    expect(answerFields({ kind: 'captcha', payload: 'eyJ9' })).toEqual([['payload', 'eyJ9']]);
  });

  it('a captcha from another vendor decodes but is not supported', () => {
    const c = parseChallenge({ type: 'captcha', id: 'x', params: { vendor: 'turnstile', site_key: 'k' } });
    expect(c?.type).toBe('captcha');
    expect(c?.supported).toBe(false);
  });

  it('cora solves the puzzle, then signs in with username and password', async () => {
    const { kc, transport } = harness('coraSolvesThePuzzleAndSignsIn');
    const flow = await kc.authentication().startLogin(PARAMETERS);
    const captcha = requireChallenge(await flow.start(), 'captcha');
    expect(captcha.required).toBe(true);
    expect(captcha.label).toBe('Verify that you are not a bot');
    expect(captcha.params.vendor).toBe('altcha');
    expect(captcha.params.puzzle).toMatchObject({ algorithm: 'SHA-512', maxNumber: 1000 });
    expect(captcha.params.puzzle!.salt).toMatch(/action=native-login&max=1000&$/);
    const solution = await solveAltcha(captcha.params.puzzle!);
    let step = await flow.respond({ kind: 'captcha', payload: solution.payload }, captcha);
    step = await flow.respond({ kind: 'username', username: 'cora' }, requireChallenge(step, 'username'));
    step = await flow.respond({ kind: 'password', password: 'captcha-password' }, requireChallenge(step, 'password'));
    expect(accessTokenClaims(authorized(step).credentials)?.preferred_username).toBe('cora');
    expect(transport.remaining).toBe(0);
  });

  it('a wrong number is refused with a fresh puzzle, which then continues', async () => {
    const name = 'aWrongNumberIsRefusedWithAFreshPuzzle';
    const { kc, transport } = harness(name);
    const flow = await kc.authentication().startLogin(PARAMETERS);
    const first = requireChallenge(await flow.start(), 'captcha');
    const step = await flow.respond({ kind: 'captcha', payload: recordedPayload(name, 2) }, first);
    const refused = requireChallenge(step, 'captcha');
    expect(refused.error?.code).toBe('invalid_captcha');
    expect(refused.params.puzzle!.challenge).not.toBe(first.params.puzzle!.challenge);
    const solution = await solveAltcha(refused.params.puzzle!);
    requireChallenge(await flow.respond({ kind: 'captcha', payload: solution.payload }, refused), 'username');
    expect(transport.remaining).toBe(0);
  });

  for (const name of ['aTamperedSaltIsRefused', 'aSolutionFromAnotherLoginIsRefused']) {
    it(`${name}: invalid_captcha`, async () => {
      const t = loadTranscript(`CaptchaIT.${name}`);
      // The captcha answer that came back refused.
      const seq = t.exchanges.find((e) => e.request.form?.payload !== undefined && JSON.stringify(e.response.json).includes('invalid_captcha'))!.seq;
      const { kc } = replay([`CaptchaIT.${name}`], CLIENT, { metadataFrom: METADATA, seqs: [seq - 1, seq] });
      const flow = await kc.authentication().startLogin(PARAMETERS);
      const captcha = requireChallenge(await flow.start(), 'captcha');
      const step = await flow.respond({ kind: 'captcha', payload: recordedPayload(name, seq) }, captcha);
      expect(requireChallenge(step, 'captcha').error?.code).toBe('invalid_captcha');
    });
  }

  it('a used solution is refused', async () => {
    const name = 'aSolutionWorksOnlyOnce';
    const { kc, transport } = harness(name);
    const flow = await kc.authentication().startLogin(PARAMETERS);
    const captcha = requireChallenge(await flow.start(), 'captcha');
    const payload = recordedPayload(name, 2);
    const refused = requireChallenge(await flow.respond({ kind: 'captcha', payload }, captcha), 'captcha');
    const again = requireChallenge(await flow.respond({ kind: 'captcha', payload }, refused), 'captcha');
    expect(again.error?.code).toBe('invalid_captcha');
    expect(transport.remaining).toBe(0);
  });

  it('a login that keeps failing ends with access_denied after three puzzles', async () => {
    const name = 'oneLoginGetsThreePuzzles';
    const { kc } = harness(name);
    const flow = await kc.authentication().startLogin(PARAMETERS);
    let captcha = requireChallenge(await flow.start(), 'captcha');
    for (let i = 0; i < 2; i++) {
      captcha = requireChallenge(await flow.respond({ kind: 'captcha', payload: recordedPayload(name, 2) }, captcha), 'captcha');
      expect(captcha.error?.code).toBe('invalid_captcha');
    }
    const error = await expectError(() => flow.respond({ kind: 'captcha', payload: recordedPayload(name, 4) }, captcha));
    expect(error.code).toBe(NativeAuthErrorCode.accessDenied);
  });

  it('the controller solves the puzzle by itself, reporting verifying meanwhile', async () => {
    const { kc, transport } = harness('coraSolvesThePuzzleAndSignsIn');
    const results: LoginResult[] = [];
    const controller = new LoginController(kc, { mode: { kind: 'login', parameters: PARAMETERS }, onResult: (r) => results.push(r) });
    const seen: boolean[] = [];
    controller.subscribe(() => seen.push(controller.state.verifying === true));
    await controller.start();
    const deadline = Date.now() + 10_000;
    while (Date.now() < deadline) {
      const p = controller.state.phase;
      if (p.kind === 'challenges' && p.selected.type === 'username') break;
      await new Promise((r) => setTimeout(r, 10));
    }
    const phase = controller.state.phase;
    if (phase.kind !== 'challenges') throw new Error(`no challenges: ${phase.kind}`);
    expect(phase.selected.type).toBe('username');
    expect(seen).toContain(true);
    expect(controller.state.verifying).toBe(false);
    await controller.submit({ kind: 'username', username: 'cora' }, phase.selected);
    const password = controller.state.phase;
    if (password.kind !== 'challenges') throw new Error('no password');
    await controller.submit({ kind: 'password', password: 'captcha-password' }, password.selected);
    expect(results[0]?.kind).toBe('authorized');
    expect(transport.remaining).toBe(0);
  });
});
