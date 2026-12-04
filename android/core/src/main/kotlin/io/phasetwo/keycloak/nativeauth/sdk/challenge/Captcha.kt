package io.phasetwo.keycloak.nativeauth.sdk.challenge

import io.phasetwo.keycloak.nativeauth.sdk.errors.NativeAuthError
import io.phasetwo.keycloak.nativeauth.sdk.json.get
import io.phasetwo.keycloak.nativeauth.sdk.json.longValue
import io.phasetwo.keycloak.nativeauth.sdk.json.stringValue
import java.security.MessageDigest
import java.util.Base64
import kotlin.coroutines.CoroutineContext
import kotlin.time.Duration
import kotlin.time.TimeSource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonElement

/**
 * spec/03 §4.22: a proof of work before the username step (captcha extension). The only vendor served
 * is ALTCHA: [puzzle] is set for it and `null` for a vendor (or a puzzle) this SDK version cannot solve.
 * Solve it with [Altcha.solve] and answer [ChallengeAnswer.Captcha], or let `LoginFlow.solveCaptcha`
 * (or `NativeLoginScreen`, automatically) do both.
 */
public class CaptchaParams(json: JsonElement) {
  /** The captcha vendor; `altcha` is the only one served (and the default when absent). */
  public val vendor: String = json["vendor"].stringValue ?: "altcha"

  /** The ALTCHA puzzle, when [vendor] is `altcha` and the params are complete. */
  public val puzzle: AltchaPuzzle? = parsePuzzle(json)

  private fun parsePuzzle(json: JsonElement): AltchaPuzzle? {
    if (vendor != "altcha") return null
    val algorithm = json["algorithm"].stringValue?.let(AltchaPuzzle.Algorithm::fromWire) ?: return null
    val challenge = json["challenge"].stringValue ?: return null
    val salt = json["salt"].stringValue ?: return null
    val maxNumber = json["maxnumber"].longValue?.takeIf { it >= 0 } ?: return null
    val signature = json["signature"].stringValue ?: return null
    return AltchaPuzzle(algorithm, challenge, salt, maxNumber, signature)
  }
}

/**
 * An ALTCHA challenge as the server issued it (spec/03 §4.22): find `number` in `0..maxNumber` with
 * `hex(hash(salt + number.toString())) == challenge`.
 */
public data class AltchaPuzzle(
  /** [Algorithm.SHA_512] (the server's default) or [Algorithm.SHA_256]. */
  public val algorithm: Algorithm,
  /** Hex digest of [salt] followed by the secret number. */
  public val challenge: String,
  /** The signed parameters, ending in `&`; echoed back unchanged. */
  public val salt: String,
  /** Upper bound (inclusive) of the secret number: the difficulty. */
  public val maxNumber: Long,
  /** The server's signature; echoed back unchanged. */
  public val signature: String,
) {
  public enum class Algorithm(public val wire: String, internal val digestLength: Int) {
    SHA_256("SHA-256", 32),
    SHA_512("SHA-512", 64),
    ;

    public companion object {
      /** `null` for an algorithm this SDK does not know. */
      public fun fromWire(wire: String): Algorithm? = entries.firstOrNull { it.wire == wire }
    }
  }
}

/** The ALTCHA proof of work of the `captcha` challenge (spec/03 §4.22), with `java.security.MessageDigest`. */
public object Altcha {
  public data class Solution(
    /** The secret number. */
    public val number: Long,
    /** The answer's `payload` field: ALTCHA's base64 JSON ([ChallengeAnswer.Captcha]). */
    public val payload: String,
    /** How long the search took. */
    public val duration: Duration,
  )

  /** Iterations between two cancellation checks. */
  public const val CANCELLATION_INTERVAL: Int = 1024

  /**
   * Finds the number on [context] (by default [Dispatchers.Default], off the caller's thread) and
   * builds the payload.
   *
   * Throws [NativeAuthError] `captcha_failed` when the puzzle is malformed (the challenge is not a hex
   * digest of the algorithm's length) or no number in `0..maxNumber` matches (a puzzle that was not
   * issued for this salt), and a `CancellationException` when the calling coroutine is cancelled
   * (checked every [CANCELLATION_INTERVAL] numbers).
   */
  public suspend fun solve(puzzle: AltchaPuzzle, context: CoroutineContext = Dispatchers.Default): Solution {
    val (number, duration) = withContext(context) {
      val started = TimeSource.Monotonic.markNow()
      val number = search(puzzle)
      number to started.elapsedNow()
    }
    return Solution(number, payload(puzzle, number), duration)
  }

  /**
   * The search itself, on the caller's dispatcher; checks for cancellation every
   * [CANCELLATION_INTERVAL] numbers. Throws like [solve].
   */
  public suspend fun search(puzzle: AltchaPuzzle): Long {
    val target = hexBytes(puzzle.challenge)
    if (puzzle.maxNumber < 0 || target == null) throw failed("The captcha puzzle is malformed")
    if (target.size != puzzle.algorithm.digestLength) throw failed("The captcha challenge is not a ${puzzle.algorithm.wire} digest")
    val salt = puzzle.salt.toByteArray(Charsets.UTF_8)
    val algorithm = puzzle.algorithm.wire
    // The digest is fed the salt once and cloned for every number, so each try hashes only the digits.
    val prefix = MessageDigest.getInstance(algorithm).apply { update(salt) }
    val cloneable = runCatching { prefix.clone() }.isSuccess
    val digits = ByteArray(20)
    val context = currentCoroutineContext()
    var n = 0L
    while (n <= puzzle.maxNumber) {
      if (n % CANCELLATION_INTERVAL == 0L) context.ensureActive()
      val digest = if (cloneable) prefix.clone() as MessageDigest else MessageDigest.getInstance(algorithm).apply { update(salt) }
      val start = writeDecimal(n, digits)
      digest.update(digits, start, digits.size - start)
      if (digest.digest().contentEquals(target)) return n
      n += 1
    }
    throw failed("The captcha puzzle has no solution")
  }

  /**
   * ALTCHA's payload for a found number: the base64 of `{"algorithm","challenge","number","salt","signature"}`
   * in that key order without spaces, with strings escaped as JavaScript's `JSON.stringify` does (`/`
   * is not escaped), so every SDK sends the same bytes.
   */
  public fun payload(puzzle: AltchaPuzzle, number: Long): String {
    val json = "{\"algorithm\":${jsonString(puzzle.algorithm.wire)},\"challenge\":${jsonString(puzzle.challenge)}," +
      "\"number\":$number,\"salt\":${jsonString(puzzle.salt)},\"signature\":${jsonString(puzzle.signature)}}"
    return Base64.getEncoder().encodeToString(json.toByteArray(Charsets.UTF_8))
  }

  // ---

  private fun failed(description: String) = NativeAuthError(NativeAuthError.Code.CAPTCHA_FAILED, errorDescription = description)

  /** Writes [n] (non-negative) right-aligned into [buffer]; returns the index of its first digit. */
  private fun writeDecimal(n: Long, buffer: ByteArray): Int {
    var value = n
    var index = buffer.size
    do {
      index -= 1
      buffer[index] = ('0'.code + (value % 10).toInt()).toByte()
      value /= 10
    } while (value > 0)
    return index
  }

  internal fun hexBytes(hex: String): ByteArray? {
    if (hex.isEmpty() || hex.length % 2 != 0) return null
    val bytes = ByteArray(hex.length / 2)
    for (i in bytes.indices) {
      val high = Character.digit(hex[2 * i], 16)
      val low = Character.digit(hex[2 * i + 1], 16)
      if (high < 0 || low < 0 || hex[2 * i].code > 0x7f || hex[2 * i + 1].code > 0x7f) return null
      bytes[i] = (high shl 4 or low).toByte()
    }
    return bytes
  }

  /** A JSON string literal as `JSON.stringify` writes it (lone surrogates as `\uXXXX`). */
  internal fun jsonString(value: String): String = buildString(value.length + 2) {
    append('"')
    var i = 0
    while (i < value.length) {
      val c = value[i]
      when {
        c == '"' -> append("\\\"")
        c == '\\' -> append("\\\\")
        c == '\b' -> append("\\b")
        c == '\u000C' -> append("\\f")
        c == '\n' -> append("\\n")
        c == '\r' -> append("\\r")
        c == '\t' -> append("\\t")
        c < ' ' -> append("\\u%04x".format(c.code))
        c.isHighSurrogate() && i + 1 < value.length && value[i + 1].isLowSurrogate() -> {
          append(c).append(value[i + 1])
          i += 1
        }
        c.isSurrogate() -> append("\\u%04x".format(c.code))
        else -> append(c)
      }
      i += 1
    }
    append('"')
  }
}

/**
 * Solves a `captcha` challenge's puzzle on [context] (by default [Dispatchers.Default]) and answers it
 * (spec/03 §4.22). Returns the next step: normally the username step; after a refused answer
 * (`invalid_captcha`, `expired`, `missing_credential`) the set again with a fresh puzzle, which can be
 * solved the same way. The server caps the puzzles of one login (`403 access_denied`) and the puzzles
 * per address (`429 slow_down` with `retryAfter`); both end the flow and are thrown.
 *
 * Throws `unsupported_challenge` for another type, `captcha_failed` when the vendor or the puzzle cannot
 * be solved by this SDK, and a `CancellationException` when the coroutine is cancelled while solving
 * (nothing is sent; the flow keeps its set).
 */
public suspend fun LoginFlow.solveCaptcha(challenge: Challenge, context: CoroutineContext = Dispatchers.Default): FlowStep {
  if (challenge.type != ChallengeType.Captcha) {
    throw NativeAuthError(NativeAuthError.Code.UNSUPPORTED_CHALLENGE, errorDescription = "solveCaptcha needs a captcha challenge, not ${challenge.type.wire}")
  }
  val params = challenge.captchaParams
  val puzzle = params?.puzzle ?: throw NativeAuthError(
    NativeAuthError.Code.CAPTCHA_FAILED,
    errorDescription = "The captcha vendor '${params?.vendor ?: "?"}' is not supported by this SDK version",
  )
  val solution = Altcha.solve(puzzle, context)
  currentCoroutineContext().ensureActive()
  return respond(ChallengeAnswer.Captcha(solution.payload), challenge)
}
