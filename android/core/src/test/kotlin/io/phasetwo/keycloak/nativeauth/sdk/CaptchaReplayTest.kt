package io.phasetwo.keycloak.nativeauth.sdk

import io.phasetwo.keycloak.nativeauth.sdk.challenge.Altcha
import io.phasetwo.keycloak.nativeauth.sdk.challenge.AltchaPuzzle
import io.phasetwo.keycloak.nativeauth.sdk.challenge.CaptchaParams
import io.phasetwo.keycloak.nativeauth.sdk.challenge.Challenge
import io.phasetwo.keycloak.nativeauth.sdk.challenge.ChallengeAnswer
import io.phasetwo.keycloak.nativeauth.sdk.challenge.ChallengeError
import io.phasetwo.keycloak.nativeauth.sdk.challenge.ChallengeType
import io.phasetwo.keycloak.nativeauth.sdk.challenge.FlowStep
import io.phasetwo.keycloak.nativeauth.sdk.challenge.solveCaptcha
import io.phasetwo.keycloak.nativeauth.sdk.errors.NativeAuthError
import io.phasetwo.keycloak.nativeauth.sdk.json.arrayValue
import io.phasetwo.keycloak.nativeauth.sdk.json.get
import io.phasetwo.keycloak.nativeauth.sdk.json.longValue
import io.phasetwo.keycloak.nativeauth.sdk.json.stringValue
import io.phasetwo.keycloak.nativeauth.sdk.support.Harness
import io.phasetwo.keycloak.nativeauth.sdk.support.ScriptedTransport
import io.phasetwo.keycloak.nativeauth.sdk.support.Transcript
import io.phasetwo.keycloak.nativeauth.sdk.support.expectError
import io.phasetwo.keycloak.nativeauth.sdk.support.first
import io.phasetwo.keycloak.nativeauth.sdk.support.req
import io.phasetwo.keycloak.nativeauth.sdk.support.types
import java.security.MessageDigest
import java.util.Base64
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Captcha extension contract tests (spec/03 §4.22), replaying `CaptchaIT`'s recorded transcripts (client
 * `demo-native-captcha`: an ALTCHA puzzle with maxnumber 1000, then username and password; the execution
 * allows 3 puzzles per login). The answers the SDK builds must match the recorded `payload` fields byte
 * for byte (`MockTransport` compares every form value). Twin of `CaptchaReplayTests.swift`.
 */
class CaptchaReplayTest {
  private val client = "demo-native-captcha"
  private val metadataTranscript = "CaptchaIT.metadataAdvertisesCaptcha"
  private val itParameters = TranscriptReplayTest.IT_PARAMETERS
  private val notASolution = "bm90IGEgc29sdXRpb24="

  private fun replay(name: String) = Harness.replay(listOf(name), client, metadataFrom = metadataTranscript)

  private fun puzzle(step: FlowStep?): Pair<Challenge, AltchaPuzzle> {
    val challenge = step?.challenges.req("expected a challenge set, got $step").first(ChallengeType.Captcha).req("no captcha challenge")
    return challenge to challenge.captchaParams?.puzzle.req("no puzzle")
  }

  /** The puzzle fields a recorded payload carries (the tampered test forges its own). */
  private fun decode(payload: String): Pair<AltchaPuzzle, Long> {
    val json = j(String(Base64.getDecoder().decode(payload), Charsets.UTF_8))
    val puzzle = AltchaPuzzle(
      AltchaPuzzle.Algorithm.fromWire(json["algorithm"].stringValue.req()).req(),
      json["challenge"].stringValue.req(),
      json["salt"].stringValue.req(),
      1000,
      json["signature"].stringValue.req(),
    )
    return puzzle to json["number"].longValue.req()
  }

  @Test
  fun metadataAdvertisesCaptcha() = runTest {
    val (h, _, _) = Harness.replay(emptyList(), client, metadataFrom = metadataTranscript)
    assertTrue("captcha" in h.sdk.metadata().challengeTypesSupported)
  }

  @Test
  fun wireValuesAndClassification() {
    assertEquals(ChallengeType.Captcha, ChallengeType.fromWire("captcha"))
    assertEquals("captcha", ChallengeType.Captcha.wire)
    assertTrue(ChallengeType.Captcha.isSupported)
    assertFalse(ChallengeType.Captcha.isRequiredAction)
    val answer = ChallengeAnswer.Captcha("eyJ9")
    assertEquals(ChallengeType.Captcha, answer.challengeType)
    assertEquals(listOf("payload" to "eyJ9"), answer.formFields)
  }

  @Test
  fun recordedParamsDecode() {
    val t = Transcript.load("CaptchaIT.coraSolvesThePuzzleAndSignsIn")
    val challenge = Challenge.parse(t.exchange(1).response.json["challenges"].arrayValue.req().first()).req()
    assertEquals(ChallengeType.Captcha, challenge.type)
    assertTrue(challenge.required)
    assertEquals("Verify that you are not a bot", challenge.label)
    val params = challenge.captchaParams.req()
    assertEquals("altcha", params.vendor)
    val puzzle = params.puzzle.req()
    assertEquals(AltchaPuzzle.Algorithm.SHA_512, puzzle.algorithm)
    assertEquals(1000L, puzzle.maxNumber)
    assertEquals(128, puzzle.challenge.length)
    assertTrue(puzzle.salt.endsWith("&") && puzzle.salt.contains("action=native-login&"))
    assertNull(challenge.magicLinkParams)
    assertNull(Challenge("u", ChallengeType.Username).captchaParams)
  }

  @Test
  fun paramsThisSdkCannotSolveHaveNoPuzzle() {
    val complete: Map<String, JsonElement> = mapOf(
      "vendor" to JsonPrimitive("altcha"), "algorithm" to JsonPrimitive("SHA-256"), "challenge" to JsonPrimitive("ab"),
      "salt" to JsonPrimitive("s&"), "maxnumber" to JsonPrimitive(10), "signature" to JsonPrimitive("sig"),
    )
    fun params(edit: MutableMap<String, JsonElement>.() -> Unit = {}) = CaptchaParams(JsonObject(complete.toMutableMap().apply(edit)))
    assertEquals(AltchaPuzzle.Algorithm.SHA_256, params().puzzle?.algorithm)
    assertNotNull(params { remove("vendor") }.puzzle, "the vendor defaults to altcha")
    val other = params { put("vendor", JsonPrimitive("hcaptcha")) }
    assertEquals("hcaptcha", other.vendor)
    assertNull(other.puzzle)
    for ((key, value) in listOf("algorithm" to JsonPrimitive("SHA-1"), "maxnumber" to JsonPrimitive(-1), "maxnumber" to JsonPrimitive(1.5), "challenge" to JsonNull, "salt" to JsonNull, "signature" to JsonNull)) {
      assertNull(params { put(key, value) }.puzzle, "$key: $value")
    }
  }

  /** Every payload the IT sent, rebuilt from its fields: the serialization is byte for byte the same. */
  @Test
  fun payloadSerializationMatchesEveryRecordedAnswer() {
    var checked = 0
    for (name in listOf("coraSolvesThePuzzleAndSignsIn", "aWrongNumberIsRefusedWithAFreshPuzzle", "aTamperedSaltIsRefused", "aSolutionFromAnotherLoginIsRefused", "aSolutionWorksOnlyOnce")) {
      val t = Transcript.load("CaptchaIT.$name")
      for (exchange in t.exchanges) {
        val recorded = exchange.request.form?.get("payload") ?: continue
        val (puzzle, number) = decode(recorded)
        assertEquals(recorded, Altcha.payload(puzzle, number), "$name #${exchange.seq}")
        checked += 1
      }
    }
    assertEquals(8, checked)
  }

  @Test
  fun coraSolvesThePuzzleAndSignsIn() = runTest {
    val (h, transport, t) = replay("CaptchaIT.coraSolvesThePuzzleAndSignsIn")
    val flow = h.sdk.authentication().startLogin(itParameters)
    var step = flow.start()
    val (captcha, puzzle) = puzzle(step)
    assertEquals(1, step.challenges?.size)
    assertNull(captcha.error)
    assertEquals(510L, Altcha.search(puzzle))

    step = flow.solveCaptcha(captcha)
    step = flow.respond(ChallengeAnswer.Username("cora"), step.challenges.req().first(ChallengeType.Username).req())
    step = flow.respond(ChallengeAnswer.Password("cora-password"), step.challenges.req().first(ChallengeType.Password).req())
    val credentials = step.credentials.req("expected tokens, got $step")
    assertEquals(t[0].exchange(5).response.json["access_token"].stringValue, credentials.accessToken)
    assertEquals(0, transport.remaining)
  }

  @Test
  fun aWrongNumberIsRefusedThenTheFreshPuzzleIsSolved() = runTest {
    val (h, transport, _) = replay("CaptchaIT.aWrongNumberIsRefusedWithAFreshPuzzle")
    val flow = h.sdk.authentication().startLogin(itParameters)
    var step = flow.start()
    val (first, puzzle) = puzzle(step)
    val right = Altcha.search(puzzle)
    assertEquals(272L, right, "the IT sent the solution + 1")

    step = flow.respond(ChallengeAnswer.Captcha(Altcha.payload(puzzle, right + 1)), first)
    val (refused, fresh) = puzzle(step)
    assertEquals(ChallengeError.Code.INVALID_CAPTCHA, refused.error?.code)
    assertNotEquals(puzzle.challenge, fresh.challenge, "a fresh puzzle comes with the error")

    step = flow.solveCaptcha(refused)
    assertEquals(listOf("username"), step.challenges.req().types())
    assertEquals(0, transport.remaining)
  }

  @Test
  fun aTamperedSaltIsRefused() = runTest {
    val (h, transport, t) = replay("CaptchaIT.aTamperedSaltIsRefused")
    val flow = h.sdk.authentication().startLogin(itParameters)
    val (captcha, issued) = puzzle(flow.start())
    // The IT moved the salt's expiry and rehashed: the forged puzzle is solvable but not signed.
    val (forged, _) = decode(t[0].form(2).getValue("payload"))
    assertNotEquals(issued.salt, forged.salt)
    assertEquals(issued.signature, forged.signature)
    val number = Altcha.search(forged)
    assertEquals(Altcha.search(issued), number)

    val step = flow.respond(ChallengeAnswer.Captcha(Altcha.payload(forged, number)), captcha)
    assertEquals(ChallengeError.Code.INVALID_CAPTCHA, puzzle(step).first.error?.code)
    assertEquals(0, transport.remaining)
  }

  @Test
  fun aSolutionFromAnotherLoginIsRefused() = runTest {
    val (h, transport, _) = replay("CaptchaIT.aSolutionFromAnotherLoginIsRefused")
    val first = h.sdk.authentication().startLogin(itParameters)
    val (firstCaptcha, firstPuzzle) = puzzle(first.start())
    val solution = Altcha.solve(firstPuzzle)
    val other = h.sdk.authentication().startLogin(itParameters)
    val (otherCaptcha, _) = puzzle(other.start())

    val refused = other.respond(ChallengeAnswer.Captcha(solution.payload), otherCaptcha)
    assertEquals(ChallengeError.Code.INVALID_CAPTCHA, puzzle(refused).first.error?.code)
    // Bound to the first login, where it still works.
    val next = first.respond(ChallengeAnswer.Captcha(solution.payload), firstCaptcha)
    assertEquals(listOf("username"), next.challenges.req().types())
    assertEquals(0, transport.remaining)
  }

  @Test
  fun aUsedSolutionIsRefusedAgain() = runTest {
    val (h, transport, _) = replay("CaptchaIT.aSolutionWorksOnlyOnce")
    val flow = h.sdk.authentication().startLogin(itParameters)
    val (captcha, puzzle) = puzzle(flow.start())
    val solution = Altcha.solve(puzzle)
    assertEquals(993L, solution.number)
    var step = flow.respond(ChallengeAnswer.Captcha(solution.payload), captcha)
    val (refused, _) = puzzle(step)
    assertEquals(ChallengeError.Code.INVALID_CAPTCHA, refused.error?.code)
    step = flow.respond(ChallengeAnswer.Captcha(solution.payload), refused)
    assertEquals(ChallengeError.Code.INVALID_CAPTCHA, puzzle(step).first.error?.code)
    assertEquals(0, transport.remaining)
  }

  @Test
  fun anEmptyAnswerIsMissing() = runTest {
    val (h, transport, _) = replay("CaptchaIT.anEmptyAnswerIsMissing")
    val flow = h.sdk.authentication().startLogin(itParameters)
    val (captcha, puzzle) = puzzle(flow.start())
    val (missing, fresh) = puzzle(flow.respond(ChallengeAnswer.Captcha(""), captcha))
    assertEquals(ChallengeError.Code.MISSING_CREDENTIAL, missing.error?.code)
    assertNotEquals(puzzle.challenge, fresh.challenge)
    assertEquals(0, transport.remaining)
  }

  @Test
  fun theThirdRefusedPuzzleEndsTheLogin() = runTest {
    val (h, transport, _) = replay("CaptchaIT.oneLoginGetsThreePuzzles")
    val flow = h.sdk.authentication().startLogin(itParameters)
    var captcha = puzzle(flow.start()).first
    repeat(2) {
      captcha = puzzle(flow.respond(ChallengeAnswer.Captcha(notASolution), captcha)).first
      assertEquals(ChallengeError.Code.INVALID_CAPTCHA, captcha.error?.code)
    }
    val error = expectError { flow.respond(ChallengeAnswer.Captcha(notASolution), captcha) }
    assertEquals(NativeAuthError.Code.ACCESS_DENIED, error.code)
    assertEquals(403, error.statusCode)
    assertEquals(0, transport.remaining)
  }

  @Test
  fun monitorModeLetsAFailedPuzzleThrough() = runTest {
    val (h, transport, _) = replay("CaptchaIT.monitorModeLetsAFailedPuzzleThroughWithAFlag")
    val flow = h.sdk.authentication().startLogin(itParameters)
    val (captcha, _) = puzzle(flow.start())
    val step = flow.respond(ChallengeAnswer.Captcha(notASolution), captcha)
    assertEquals(listOf("username"), step.challenges.req().types())
    assertEquals(0, transport.remaining)
  }

  /**
   * Not recorded (the per-address limit is 60 a minute): `429 slow_down` with `Retry-After` and `500
   * server_error` end the flow and are thrown with their codes.
   */
  @Test
  fun slowDownAndServerErrorAreThrown() = runTest {
    val t = Transcript.load("CaptchaIT.coraSolvesThePuzzleAndSignsIn")
    val metadata = Transcript.load(metadataTranscript)
    for ((status, code, retryAfter) in listOf(Triple(429, NativeAuthError.Code.SLOW_DOWN, 30.0), Triple(500, NativeAuthError.Code.SERVER_ERROR, null))) {
      val transport = ScriptedTransport(
        { metadata.exchange(1).response.httpResponse },
        { t.exchange(1).response.httpResponse },
        { ScriptedTransport.json(status, """{"error":"$code","error_description":"limit"}""", retryAfter?.let { mapOf("Retry-After" to it.toInt().toString()) }.orEmpty()) },
      )
      val h = Harness(t.issuer, client, transport)
      val flow = h.sdk.authentication().startLogin(itParameters)
      val (captcha, _) = puzzle(flow.start())
      val error = expectError { flow.solveCaptcha(captcha) }
      assertEquals(code, error.code)
      assertEquals(status, error.statusCode)
      assertEquals(retryAfter, error.retryAfter)
    }
  }

  @Test
  fun solveCaptchaRefusesOtherTypesAndUnknownVendors() = runTest {
    val (h, transport, _) = Harness.replay(emptyList(), client, metadataFrom = metadataTranscript)
    val flow = h.sdk.authentication().startLogin(itParameters)
    assertEquals(NativeAuthError.Code.UNSUPPORTED_CHALLENGE, expectError { flow.solveCaptcha(Challenge("u", ChallengeType.Username)) }.code)
    val vendor = Challenge("c", ChallengeType.Captcha, params = JsonObject(mapOf("vendor" to JsonPrimitive("hcaptcha"))))
    assertEquals(NativeAuthError.Code.CAPTCHA_FAILED, expectError { flow.solveCaptcha(vendor) }.code)
    assertEquals(1, transport.remaining, "nothing was sent")
  }
}

/** The ALTCHA solver itself ([Altcha]), independent of the server. Twin of `AltchaSolverTests` in `CaptchaReplayTests.swift`. */
class AltchaSolverTest {
  // Vectors computed with Python's hashlib, not with the code under test.
  private val sha256Puzzle = AltchaPuzzle(
    AltchaPuzzle.Algorithm.SHA_256, "d2ff118bc4cceadbe82576a6b9d88446913b1b3531dc23628328f248f7f6bc4f",
    "b9821a7820ee86e2?alg=SHA-256&expires=1796422732&max=10000&", 10_000, "sig",
  )

  /** The default difficulty (maxnumber 100000, SHA-512) with the worst case: the last number. */
  private val worstCaseSha512 = AltchaPuzzle(
    AltchaPuzzle.Algorithm.SHA_512,
    "2529b78f7880e3b3ef25fbe9ca44bd2b093f2266a9103db610dde4011fb519f0fea8789e5a5b7c740b2a0c2d3d805744a6fa81472c85869a570525d8b3a5e729",
    "0f1e2d3c4b5a6978?alg=SHA-512&expires=1796422732&max=100000&", 100_000, "sig",
  )

  @Test
  fun solvesSha256() = runTest {
    val solution = Altcha.solve(sha256Puzzle)
    assertEquals(4321L, solution.number)
    assertEquals(
      """{"algorithm":"SHA-256","challenge":"d2ff118bc4cceadbe82576a6b9d88446913b1b3531dc23628328f248f7f6bc4f","number":4321,"salt":"b9821a7820ee86e2?alg=SHA-256&expires=1796422732&max=10000&","signature":"sig"}""",
      String(Base64.getDecoder().decode(solution.payload), Charsets.UTF_8),
    )
  }

  @Test
  fun solvesSha512AtTheDefaultDifficulty() = runTest {
    val durations = mutableListOf<Duration>()
    repeat(5) {
      val solution = Altcha.solve(worstCaseSha512)
      assertEquals(100_000L, solution.number)
      durations += solution.duration
    }
    println("Altcha SHA-512, maxnumber 100000, worst case (n = 100000), JVM: ${durations.map { it.inWholeMicroseconds / 1000.0 }} ms")
    assertTrue(durations.min() < 5.seconds)
  }

  @Test
  fun anUppercaseChallengeMatchesToo() = runTest {
    assertEquals(4321L, Altcha.search(sha256Puzzle.copy(challenge = sha256Puzzle.challenge.uppercase())))
  }

  @Test
  fun malformedOrUnsolvablePuzzlesFail() = runTest {
    val p = sha256Puzzle
    val cases = listOf(
      p.copy(challenge = "not hex", maxNumber = 10),
      p.copy(challenge = "abc", maxNumber = 10),
      p.copy(challenge = "٠١".repeat(32), maxNumber = 10), // Arabic-Indic digits are not hex
      p.copy(algorithm = AltchaPuzzle.Algorithm.SHA_512, maxNumber = 10), // a SHA-256 length
      p.copy(challenge = "", maxNumber = 10),
      p.copy(maxNumber = -1),
      p.copy(maxNumber = 4320), // below the number
      p.copy(salt = p.salt + "x"), // another salt
    )
    for (puzzle in cases) {
      assertEquals(NativeAuthError.Code.CAPTCHA_FAILED, expectError { Altcha.solve(puzzle) }.code, "$puzzle")
    }
  }

  @Test
  fun cancellingStopsTheSearch() = runBlocking {
    // A puzzle without a solution and a huge bound: only cancellation ends it early.
    val endless = AltchaPuzzle(AltchaPuzzle.Algorithm.SHA_512, "0".repeat(128), "x&", Int.MAX_VALUE.toLong(), "s")
    val started = TimeSource.Monotonic.markNow()
    val search = async(Dispatchers.Default) { Altcha.solve(endless) }
    delay(50)
    search.cancel()
    assertThrows(CancellationException::class.java) { runBlocking { search.await() } }
    assertTrue(started.elapsedNow() < 5.seconds, "the search noticed the cancellation")
  }

  @Test
  fun zeroIsAValidNumber() = runTest {
    val salt = "s&"
    assertEquals(0L, Altcha.search(AltchaPuzzle(AltchaPuzzle.Algorithm.SHA_256, sha256Hex(salt + "0"), salt, 0, "s")))
    assertEquals(0L, Altcha.search(AltchaPuzzle(AltchaPuzzle.Algorithm.SHA_256, sha256Hex(salt + "0"), salt, 5, "s")))
  }

  @Test
  fun jsonStringsAreEscapedLikeJsonStringify() {
    assertEquals(""""a\"b\\c/d"""", Altcha.jsonString("a\"b\\c/d"))
    assertEquals(""""tab\tnl\ncr\r\u0001é"""", Altcha.jsonString("tab\tnl\ncr\r\u0001é"))
    assertEquals(""""\b\f😀\ud800x"""", Altcha.jsonString("\b\u000C😀\uD800x"))
  }

  private fun sha256Hex(s: String): String =
    MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }
}
