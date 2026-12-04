/**
 * The ALTCHA proof of work of the `captcha` challenge (spec/03 §4.22): find the secret number `n` in
 * `[0, maxNumber]` with `hex(hash(salt + n)) == challenge`, then answer with ALTCHA's payload, the
 * base64 of `{"algorithm","challenge","number","salt","signature"}`. The hash is Web Crypto's
 * SHA-512 or SHA-256. The search runs in a Web Worker so the page stays responsive, and on the main
 * thread (yielding between batches) when workers are unavailable, e.g. under a CSP without
 * `worker-src blob:`.
 */

import { NativeAuthError, NativeAuthErrorCode } from './errors';
import type { AltchaPuzzle } from './model';

export interface AltchaSolution {
  /** The secret number. */
  number: number;
  /** The answer's `payload` field: ALTCHA's base64 JSON. */
  payload: string;
  /** Wall-clock milliseconds the search took. */
  took: number;
  /** Whether the search ran in a Web Worker. */
  worker: boolean;
}

export interface SolveAltchaOptions {
  /** Aborts the search; the promise rejects with an `AbortError` `DOMException`. */
  signal?: AbortSignal;
  /** Search in a Web Worker when the browser can start one. Default `true`. */
  worker?: boolean;
}

/** ALTCHA's payload for a found number: the field the `captcha` answer sends (spec/03 §4.22). */
export function altchaPayload(puzzle: AltchaPuzzle, number: number): string {
  // Key order and spacing are fixed (JSON.stringify of this literal), as every SDK sends it.
  return btoa(
    JSON.stringify({
      algorithm: puzzle.algorithm,
      challenge: puzzle.challenge,
      number,
      salt: puzzle.salt,
      signature: puzzle.signature,
    })
  );
}

/**
 * Solves a puzzle. Rejects with `NativeAuthError` `captcha_failed` when no number matches (a puzzle
 * that was not issued for this salt) or Web Crypto is missing (an insecure context), and with an
 * `AbortError` when `signal` aborts.
 */
export async function solveAltcha(puzzle: AltchaPuzzle, options: SolveAltchaOptions = {}): Promise<AltchaSolution> {
  const signal = options.signal;
  throwIfAborted(signal);
  const started = Date.now();
  let number: number;
  let worker = false;
  const viaWorker = options.worker === false ? undefined : await searchInWorker(puzzle, signal);
  if (viaWorker !== undefined) {
    number = viaWorker;
    worker = true;
  } else {
    if (globalThis.crypto?.subtle === undefined) {
      throw new NativeAuthError(
        NativeAuthErrorCode.captchaFailed,
        'Web Crypto is not available (the page needs a secure context: HTTPS or localhost)'
      );
    }
    number = await searchAltcha(
      puzzle.algorithm,
      puzzle.challenge,
      puzzle.salt,
      puzzle.maxNumber,
      globalThis.crypto.subtle,
      () => signal?.aborted === true,
      () => new Promise<void>((resolve) => setTimeout(resolve, 0))
    );
    throwIfAborted(signal);
  }
  if (number < 0) {
    throw new NativeAuthError(NativeAuthErrorCode.captchaFailed, 'The puzzle has no solution');
  }
  return { number, payload: altchaPayload(puzzle, number), took: Date.now() - started, worker };
}

/**
 * The search. Self-contained (no outer references) because the worker runs its source: digests are
 * requested in batches so Web Crypto's per-call latency overlaps. Returns the number, or -1 when
 * none matches or `stopped()` turned true.
 */
async function searchAltcha(
  algorithm: string,
  challenge: string,
  salt: string,
  maxNumber: number,
  subtle: SubtleCrypto,
  stopped: () => boolean,
  pause: (() => Promise<void>) | undefined
): Promise<number> {
  const encoder = new TextEncoder();
  const target = challenge.toLowerCase();
  const batch = 256;
  const hex = (buffer: ArrayBuffer): string => {
    const bytes = new Uint8Array(buffer);
    let out = '';
    for (let i = 0; i < bytes.length; i++) out += (bytes[i]! < 16 ? '0' : '') + bytes[i]!.toString(16);
    return out;
  };
  for (let start = 0; start <= maxNumber; start += batch) {
    if (stopped()) return -1;
    const end = Math.min(maxNumber, start + batch - 1);
    const digests: Promise<ArrayBuffer>[] = [];
    for (let n = start; n <= end; n++) digests.push(subtle.digest(algorithm, encoder.encode(salt + n)));
    const results = await Promise.all(digests);
    for (let i = 0; i < results.length; i++) {
      if (hex(results[i]!) === target) return start + i;
    }
    // On the main thread: let the page paint and handle input between batches.
    if (pause !== undefined && (start / batch) % 16 === 15) await pause();
  }
  return -1;
}

/** The worker's source: the search above, answering one `{algorithm, challenge, salt, maxNumber}` message. */
function workerSource(): string {
  return (
    `const searchAltcha = ${searchAltcha.toString()};\n` +
    'self.onmessage = async (e) => {\n' +
    '  const p = e.data;\n' +
    '  try {\n' +
    '    const n = await searchAltcha(p.algorithm, p.challenge, p.salt, p.maxNumber, self.crypto.subtle, () => false, undefined);\n' +
    '    self.postMessage({ number: n });\n' +
    '  } catch (err) {\n' +
    '    self.postMessage({ error: String(err) });\n' +
    '  }\n' +
    '};\n'
  );
}

/**
 * Runs the search in a dedicated worker built from a Blob URL. Resolves `undefined` when no worker
 * can be started (no `Worker`, a CSP refusal, an error inside it), so the caller falls back.
 */
function searchInWorker(puzzle: AltchaPuzzle, signal: AbortSignal | undefined): Promise<number | undefined> {
  if (typeof Worker === 'undefined' || typeof Blob === 'undefined' || typeof URL?.createObjectURL !== 'function') {
    return Promise.resolve(undefined);
  }
  let url: string;
  let worker: Worker;
  try {
    url = URL.createObjectURL(new Blob([workerSource()], { type: 'text/javascript' }));
    worker = new Worker(url);
  } catch {
    return Promise.resolve(undefined);
  }
  return new Promise<number | undefined>((resolve, reject) => {
    const done = (): void => {
      worker.terminate();
      URL.revokeObjectURL(url);
      signal?.removeEventListener('abort', onAbort);
    };
    const onAbort = (): void => {
      done();
      reject(abortError());
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    worker.onmessage = (e: MessageEvent<{ number?: number; error?: string }>) => {
      done();
      resolve(typeof e.data?.number === 'number' ? e.data.number : undefined);
    };
    worker.onerror = (e) => {
      e.preventDefault?.();
      done();
      resolve(undefined);
    };
    worker.postMessage({
      algorithm: puzzle.algorithm,
      challenge: puzzle.challenge,
      salt: puzzle.salt,
      maxNumber: puzzle.maxNumber,
    });
  });
}

function abortError(): DOMException {
  return new DOMException('The captcha was cancelled', 'AbortError');
}

function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw abortError();
}
