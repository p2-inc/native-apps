import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { KeycloakNative, setNativeModuleForTesting } from '../KeycloakNative';
import {
  NativeAuthError,
  captchaAnswer,
  type Challenge,
  type FlowStep,
  type JsonObject,
} from '../model';
import { LoginController, type NativeLoginResult } from '../ui/LoginController';
import { NativeLoginScreen } from '../ui/NativeLoginScreen';
import { TranscriptNative, solveAltcha } from './support/TranscriptNative';
import { loadTranscript } from './support/transcripts';

/**
 * The captcha extension (spec/03 §4.22): `CaptchaIT`'s recordings on client `demo-native-captcha`.
 * `flow.solveCaptcha` runs the native SDKs' solver through `respondWithCaptcha`; the stand-in solves
 * the puzzle for real with Node's `crypto`, so the payload it sends must equal the recorded one byte
 * for byte. The recordings' deliberately wrong payloads (a tampered salt, a wrong number, a solution
 * from another login) are sent as `captchaAnswer` with the recorded value.
 */
const CLIENT = 'demo-native-captcha';
const loginParameters = { scope: 'openid profile', deviceName: 'NativeAuthIT' };

function replay(name: string) {
  const transcript = loadTranscript(`CaptchaIT.${name}`);
  const native = new TranscriptNative(transcript);
  setNativeModuleForTesting(native);
  const kc = KeycloakNative.configure({
    issuer: 'http://localhost:8080/realms/demo',
    clientId: CLIENT,
  });
  /** The payload the recording sent at exchange `seq`. */
  const recordedPayload = (seq: number) =>
    transcript.exchanges.find((e) => e.seq === seq)!.request.form!.payload!;
  return { native, kc, recordedPayload };
}

function challenges(step: FlowStep) {
  if (step.kind !== 'challenges')
    throw new Error(`expected challenges, got ${step.kind}`);
  return step.challenges;
}

function captcha(step: FlowStep) {
  const c = challenges(step)[0]!;
  if (c.type !== 'captcha') throw new Error(`expected captcha, got ${c.type}`);
  return c;
}

afterEach(() => setNativeModuleForTesting(undefined));

describe('captcha replay (flow API)', () => {
  it('cora solves the puzzle natively and signs in', async () => {
    const { native, kc } = replay('coraSolvesThePuzzleAndSignsIn');
    const flow = await kc.authentication.startLogin(loginParameters);
    const puzzle = captcha(await flow.start());
    expect(puzzle.supported).toBe(true);
    expect(puzzle.params.vendor).toBe('altcha');
    expect(puzzle.params.puzzle).toMatchObject({
      algorithm: 'SHA-512',
      maxNumber: expect.any(Number),
    });
    const username = challenges(await flow.solveCaptcha(puzzle))[0]!;
    expect(username.type).toBe('username');
    expect(native.ceremonies).toEqual([
      { kind: 'captcha', challengeId: puzzle.id },
    ]);
    const password = challenges(
      await flow.respond({ kind: 'username', username: 'cora' }, username)
    )[0]!;
    const done = await flow.respond(
      { kind: 'password', password: 'secret' },
      password
    );
    expect(done.kind).toBe('authorized');
    expect(native.remaining).toEqual([]);
  });

  it('a wrong number is refused with a fresh puzzle, which is solved', async () => {
    const { native, kc, recordedPayload } = replay(
      'aWrongNumberIsRefusedWithAFreshPuzzle'
    );
    const flow = await kc.authentication.startLogin(loginParameters);
    const first = captcha(await flow.start());
    const fresh = captcha(
      await flow.respond(captchaAnswer(recordedPayload(2)), first)
    );
    expect(fresh.error?.code).toBe('invalid_captcha');
    expect(fresh.params.puzzle?.challenge).not.toBe(
      first.params.puzzle?.challenge
    );
    expect(flow.state).toBe('awaitingAnswer');
    const next = challenges(await flow.solveCaptcha(fresh))[0]!;
    expect(next.type).toBe('username');
    expect(native.remaining).toEqual([]);
  });

  it('a tampered salt is refused', async () => {
    const { kc, recordedPayload } = replay('aTamperedSaltIsRefused');
    const flow = await kc.authentication.startLogin(loginParameters);
    const first = captcha(await flow.start());
    // The tampered payload is the honest solution with another salt.
    const decoded = JSON.parse(
      Buffer.from(recordedPayload(2), 'base64').toString('utf8')
    ) as JsonObject;
    expect(decoded.salt).not.toBe(first.params.puzzle?.salt);
    const refused = captcha(
      await flow.respond(captchaAnswer(recordedPayload(2)), first)
    );
    expect(refused.error?.code).toBe('invalid_captcha');
  });

  it('a solution from another login is refused there and still works in its own', async () => {
    const { native, kc } = replay('aSolutionFromAnotherLoginIsRefused');
    const first = await kc.authentication.startLogin(loginParameters);
    const firstPuzzle = captcha(await first.start());
    const other = await kc.authentication.startLogin(loginParameters);
    const otherPuzzle = captcha(await other.start());
    const solution = solveAltcha(firstPuzzle.rawParams);
    const refused = captcha(
      await other.respond(captchaAnswer(solution), otherPuzzle)
    );
    expect(refused.error?.code).toBe('invalid_captcha');
    expect(challenges(await first.solveCaptcha(firstPuzzle))[0]!.type).toBe(
      'username'
    );
    expect(native.remaining).toEqual([]);
  });

  it('a solution works only once', async () => {
    const { kc, recordedPayload } = replay('aSolutionWorksOnlyOnce');
    const flow = await kc.authentication.startLogin(loginParameters);
    const puzzle = captcha(await flow.start());
    // The recording used it up against another action first: it comes back refused.
    const refused = captcha(await flow.solveCaptcha(puzzle));
    expect(refused.error?.code).toBe('invalid_captcha');
    const again = captcha(
      await flow.respond(captchaAnswer(recordedPayload(3)), refused)
    );
    expect(again.error?.code).toBe('invalid_captcha');
  });

  it('an empty answer is missing_credential, with a fresh puzzle', async () => {
    const { kc } = replay('anEmptyAnswerIsMissing');
    const flow = await kc.authentication.startLogin(loginParameters);
    const puzzle = captcha(await flow.start());
    const missing = captcha(await flow.respond(captchaAnswer(''), puzzle));
    expect(missing.error?.code).toBe('missing_credential');
    expect(missing.params.puzzle).toBeDefined();
  });

  it('one login gets three puzzles; the third refusal ends the flow with access_denied', async () => {
    const { kc, recordedPayload } = replay('oneLoginGetsThreePuzzles');
    const flow = await kc.authentication.startLogin(loginParameters);
    let puzzle = captcha(await flow.start());
    puzzle = captcha(
      await flow.respond(captchaAnswer(recordedPayload(2)), puzzle)
    );
    puzzle = captcha(
      await flow.respond(captchaAnswer(recordedPayload(3)), puzzle)
    );
    await expect(
      flow.respond(captchaAnswer(recordedPayload(4)), puzzle)
    ).rejects.toMatchObject({ code: 'access_denied' });
    expect(flow.state).toBe('finished');
  });

  it('monitor mode lets a failed puzzle through', async () => {
    const { kc, recordedPayload } = replay(
      'monitorModeLetsAFailedPuzzleThroughWithAFlag'
    );
    const flow = await kc.authentication.startLogin(loginParameters);
    const puzzle = captcha(await flow.start());
    const next = challenges(
      await flow.respond(captchaAnswer(recordedPayload(2)), puzzle)
    )[0]!;
    expect(next.type).toBe('username');
  });

  it('refuses other types and vendors it cannot solve without sending anything', async () => {
    const { native, kc } = replay('coraSolvesThePuzzleAndSignsIn');
    const flow = await kc.authentication.startLogin(loginParameters);
    const puzzle = captcha(await flow.start());
    const otherVendor = {
      ...puzzle,
      params: { vendor: 'hcaptcha' },
    } as Challenge;
    await expect(flow.solveCaptcha(otherVendor)).rejects.toMatchObject({
      code: 'captcha_failed',
    });
    const notCaptcha = { ...puzzle, wireType: 'username' } as Challenge;
    await expect(flow.solveCaptcha(notCaptcha)).rejects.toMatchObject({
      code: 'flow_state',
    });
    expect(native.ceremonies).toEqual([]);
    expect(native.remaining).toHaveLength(4);
  });

  it('aborting the signal stops the native search; nothing is sent and the set stays', async () => {
    const { native, kc } = replay('coraSolvesThePuzzleAndSignsIn');
    const flow = await kc.authentication.startLogin(loginParameters);
    const puzzle = captcha(await flow.start());
    let open!: () => void;
    native.captchaGate = new Promise((resolve) => (open = resolve));
    const abort = new AbortController();
    const solving = flow.solveCaptcha(puzzle, { signal: abort.signal });
    abort.abort();
    open();
    await expect(solving).rejects.toMatchObject({ code: 'flow_state' });
    expect(native.cancelledCaptchas).toEqual([flow.id]);
    expect(flow.state).toBe('awaitingAnswer');
    expect(native.remaining).toHaveLength(4);

    // An aborted signal before the call sends nothing at all.
    await expect(
      flow.solveCaptcha(puzzle, { signal: abort.signal })
    ).rejects.toBeInstanceOf(NativeAuthError);
    native.captchaGate = undefined;
    // Aborting after the solve settled stops nothing.
    const later = new AbortController();
    expect(
      challenges(await flow.solveCaptcha(puzzle, { signal: later.signal }))[0]!
        .type
    ).toBe('username');
    later.abort();
    expect(native.cancelledCaptchas).toEqual([flow.id]);
  });
});

describe('captcha (LoginController)', () => {
  async function controllerFor(name: string) {
    const { native, kc, recordedPayload } = replay(name);
    const flow = await kc.authentication.startLogin(loginParameters);
    const results: NativeLoginResult[] = [];
    const c = new LoginController(kc, flow, (r) => results.push(r), {
      offerToSavePassword: false,
    });
    await c.startIfNeeded();
    return { c, native, results, recordedPayload };
  }

  function shown(c: LoginController): Challenge {
    const phase = c.state.phase;
    if (phase.kind !== 'challenges') throw new Error(phase.kind);
    return phase.selected;
  }

  it('solves with isVerifying on meanwhile, then shows the username step', async () => {
    const { c, results } = await controllerFor('coraSolvesThePuzzleAndSignsIn');
    expect(shown(c).type).toBe('captcha');
    const seen: boolean[] = [];
    c.subscribe(() => seen.push(c.state.isVerifying));
    await c.solveCaptcha(shown(c));
    expect(seen).toContain(true);
    expect(c.state.isVerifying).toBe(false);
    expect(shown(c).type).toBe('username');
    await c.submit({ kind: 'username', username: 'cora' }, shown(c));
    await c.submit({ kind: 'password', password: 'secret' }, shown(c));
    expect(results.map((r) => r.kind)).toEqual(['authorized']);
  });

  it('a refused answer leaves the fresh puzzle on screen for the next solve', async () => {
    const { c, recordedPayload, results } = await controllerFor(
      'aWrongNumberIsRefusedWithAFreshPuzzle'
    );
    await c.submit(captchaAnswer(recordedPayload(2)), shown(c));
    expect(shown(c).error?.code).toBe('invalid_captcha');
    await c.solveCaptcha(shown(c));
    expect(shown(c).type).toBe('username');
    expect(results).toEqual([]);
  });

  it('access_denied (the per-login cap) ends the screen', async () => {
    const { c, recordedPayload, results } = await controllerFor(
      'oneLoginGetsThreePuzzles'
    );
    for (const seq of [2, 3, 4])
      await c.submit(captchaAnswer(recordedPayload(seq)), shown(c));
    expect(c.state.phase.kind).toBe('finished');
    expect(results).toEqual([
      {
        kind: 'failed',
        error: expect.objectContaining({ code: 'access_denied' }),
      },
    ]);
  });

  it.each([
    ['slow_down', 429],
    ['server_error', 500],
  ])('%s ends the screen', async (code, statusCode) => {
    const { c, native, results } = await controllerFor(
      'coraSolvesThePuzzleAndSignsIn'
    );
    native.respondWithCaptcha = async () => {
      const e = new Error(code) as Error & {
        code: string;
        userInfo: object;
      };
      e.code = code;
      e.userInfo = { statusCode, retryAfter: 30 };
      throw e;
    };
    await c.solveCaptcha(shown(c));
    expect(c.state.isVerifying).toBe(false);
    expect(results).toEqual([
      { kind: 'failed', error: expect.objectContaining({ code, statusCode }) },
    ]);
  });

  it('captcha_failed stays on the screen with a message', async () => {
    const { c, native, results } = await controllerFor(
      'coraSolvesThePuzzleAndSignsIn'
    );
    native.respondWithCaptcha = async () => {
      const e = new Error('No solution') as Error & { code: string };
      e.code = 'captcha_failed';
      throw e;
    };
    await c.solveCaptcha(shown(c));
    expect(shown(c).type).toBe('captcha');
    expect(c.state.message).toBe('No solution');
    expect(results).toEqual([]);
  });

  it('an aborted solve is not an error, and the next one waits for it to settle', async () => {
    const { c, native, results } = await controllerFor(
      'coraSolvesThePuzzleAndSignsIn'
    );
    let open!: () => void;
    native.captchaGate = new Promise((resolve) => (open = resolve));
    const first = new AbortController();
    const aborted = c.solveCaptcha(shown(c), first.signal);
    first.abort();
    // A remount (React's strict mode) starts again at once.
    const again = c.solveCaptcha(shown(c), new AbortController().signal);
    open();
    await aborted;
    native.captchaGate = undefined;
    await again;
    expect(c.state.message).toBeUndefined();
    expect(native.cancelledCaptchas).toHaveLength(1);
    expect(shown(c).type).toBe('username');
    expect(results).toEqual([]);
  });
});

describe('captcha (NativeLoginScreen)', () => {
  async function settle() {
    for (let i = 0; i < 8; i += 1) await act(async () => {});
  }

  it('solves on mount and continues to the username step by itself', async () => {
    const { native, kc } = replay('coraSolvesThePuzzleAndSignsIn');
    const flow = await kc.authentication.startLogin(loginParameters);
    const results: NativeLoginResult[] = [];
    let tree: ReactTestRenderer | undefined;
    await act(async () => {
      tree = create(
        <NativeLoginScreen
          kc={kc}
          flow={flow}
          onResult={(r) => results.push(r)}
          offerToSavePassword={false}
        />
      );
    });
    await settle();
    expect(native.ceremonies.map((c) => c.kind)).toEqual(['captcha']);
    expect(
      tree!.root.findAll((n) => n.props.testID === 'kc-username').length
    ).toBeGreaterThan(0);
    act(() => tree!.unmount());
  });

  it('unmounting while it solves stops the native search', async () => {
    const { native, kc } = replay('coraSolvesThePuzzleAndSignsIn');
    let open!: () => void;
    native.captchaGate = new Promise((resolve) => (open = resolve));
    const flow = await kc.authentication.startLogin(loginParameters);
    let tree: ReactTestRenderer | undefined;
    await act(async () => {
      tree = create(
        <NativeLoginScreen kc={kc} flow={flow} onResult={() => {}} />
      );
    });
    await settle();
    expect(
      tree!.root.findAll((n) => n.props.testID === 'kc-captcha-verifying')
        .length
    ).toBeGreaterThan(0);
    act(() => tree!.unmount());
    expect(native.cancelledCaptchas).toEqual([flow.id]);
    open();
    await settle();
    expect(native.remaining).toHaveLength(4);
  });
});
