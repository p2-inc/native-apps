import CryptoKit
import Foundation
import Testing
@testable import KeycloakNativeCore

/// Captcha extension contract tests (spec/03 §4.22), replaying `CaptchaIT`'s recorded transcripts
/// (client `demo-native-captcha`: an ALTCHA puzzle with maxnumber 1000, then username and password;
/// the execution allows 3 puzzles per login). The answers the SDK builds must match the recorded
/// `payload` fields byte for byte.
@Suite(.serialized) struct CaptchaReplayTests {
  static let client = "demo-native-captcha"
  static let metadataTranscript = "CaptchaIT.metadataAdvertisesCaptcha"
  static let itParameters = TranscriptReplayTests.itParameters
  static let notASolution = "bm90IGEgc29sdXRpb24="

  static func puzzle(_ step: FlowStep?) throws -> (Challenge, AltchaPuzzle) {
    let challenge = try #require(step?.challenges?.first(.captcha))
    return (challenge, try #require(challenge.captchaParams?.puzzle))
  }

  /// The puzzle fields a recorded payload carries (the tampered test forges its own).
  static func decode(payload: String) throws -> (AltchaPuzzle, Int) {
    let data = try #require(Data(base64Encoded: payload))
    let json = try #require(JSONValue(jsonData: data))
    let puzzle = AltchaPuzzle(
      algorithm: try #require(json["algorithm"]?.stringValue.flatMap(AltchaPuzzle.Algorithm.init(rawValue:))),
      challenge: try #require(json["challenge"]?.stringValue),
      salt: try #require(json["salt"]?.stringValue),
      maxNumber: 1000,
      signature: try #require(json["signature"]?.stringValue))
    return (puzzle, try #require(json["number"]?.intValue))
  }

  @Test func metadataAdvertisesCaptcha() async throws {
    let (h, _, _) = try Harness.replay([], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let metadata = try await h.sdk.metadata()
    #expect(metadata.challengeTypesSupported.contains("captcha"))
  }

  @Test func wireValuesAndClassification() {
    #expect(ChallengeType(wire: "captcha") == .captcha && ChallengeType.captcha.wire == "captcha")
    #expect(ChallengeType.captcha.isSupported && !ChallengeType.captcha.isRequiredAction)
    let answer = ChallengeAnswer.captcha(payload: "eyJ9")
    #expect(answer.challengeType == .captcha)
    #expect(answer.formFields.map { "\($0.name)=\($0.value)" } == ["payload=eyJ9"])
  }

  @Test func recordedParamsDecode() throws {
    let t = try Transcript.load("CaptchaIT.coraSolvesThePuzzleAndSignsIn")
    let json = try #require(t.exchange(1).response.json?["challenges"]?.arrayValue?.first)
    let challenge = try #require(Challenge(json: json))
    #expect(challenge.type == .captcha && challenge.required && challenge.label == "Verify that you are not a bot")
    let params = try #require(challenge.captchaParams)
    #expect(params.vendor == "altcha")
    let puzzle = try #require(params.puzzle)
    #expect(puzzle.algorithm == .sha512 && puzzle.maxNumber == 1000 && puzzle.challenge.count == 128)
    #expect(puzzle.salt.hasSuffix("&") && puzzle.salt.contains("action=native-login&"))
    #expect(challenge.magicLinkParams == nil && Challenge(id: "u", type: .username).captchaParams == nil)
  }

  @Test func paramsThisSDKCannotSolveHaveNoPuzzle() {
    let complete: [String: JSONValue] = ["vendor": "altcha", "algorithm": "SHA-256", "challenge": "ab", "salt": "s&", "maxnumber": 10, "signature": "sig"]
    #expect(CaptchaParams(json: .object(complete)).puzzle?.algorithm == .sha256)
    var noVendor = complete
    noVendor["vendor"] = nil
    #expect(CaptchaParams(json: .object(noVendor)).puzzle != nil, "the vendor defaults to altcha")
    var other = complete
    other["vendor"] = "hcaptcha"
    #expect(CaptchaParams(json: .object(other)).vendor == "hcaptcha" && CaptchaParams(json: .object(other)).puzzle == nil)
    for (key, value) in [("algorithm", JSONValue.string("SHA-1")), ("maxnumber", .number(-1)), ("challenge", .null), ("salt", .null), ("signature", .null)] {
      var broken = complete
      broken[key] = value
      #expect(CaptchaParams(json: .object(broken)).puzzle == nil, "\(key)")
    }
  }

  /// Every payload the IT sent, rebuilt from its fields: the serialization is byte for byte the same.
  @Test func payloadSerializationMatchesEveryRecordedAnswer() throws {
    var checked = 0
    for name in ["coraSolvesThePuzzleAndSignsIn", "aWrongNumberIsRefusedWithAFreshPuzzle", "aTamperedSaltIsRefused", "aSolutionFromAnotherLoginIsRefused", "aSolutionWorksOnlyOnce"] {
      let t = try Transcript.load("CaptchaIT." + name)
      for exchange in t.exchanges {
        guard let recorded = exchange.request.form?["payload"] else { continue }
        let (puzzle, number) = try Self.decode(payload: recorded)
        #expect(Altcha.payload(puzzle, number: number) == recorded, "\(name) #\(exchange.seq)")
        checked += 1
      }
    }
    #expect(checked == 8)
  }

  @Test func coraSolvesThePuzzleAndSignsIn() async throws {
    let (h, transport, t) = try Harness.replay(["CaptchaIT.coraSolvesThePuzzleAndSignsIn"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let flow = h.sdk.authentication().startLogin(Self.itParameters)
    var step = try await flow.start()
    let (captcha, puzzle) = try Self.puzzle(step)
    #expect(step.challenges?.count == 1 && captcha.error == nil)
    #expect(try Altcha.search(puzzle) == 510)

    step = try await flow.solveCaptcha(captcha)
    step = try await flow.respond(.username("cora"), to: try #require(step.challenges?.first(.username)))
    step = try await flow.respond(.password("cora-password"), to: try #require(step.challenges?.first(.password)))
    let credentials = try #require(step.credentials)
    #expect(credentials.accessToken == t[0].exchange(5).response.json?["access_token"]?.stringValue)
    #expect(transport.remaining == 0)
  }

  @Test func aWrongNumberIsRefusedThenTheFreshPuzzleIsSolved() async throws {
    let (h, transport, _) = try Harness.replay(["CaptchaIT.aWrongNumberIsRefusedWithAFreshPuzzle"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let flow = h.sdk.authentication().startLogin(Self.itParameters)
    var step = try await flow.start()
    let (first, puzzle) = try Self.puzzle(step)
    let right = try Altcha.search(puzzle)
    #expect(right == 272, "the IT sent the solution + 1")

    step = try await flow.respond(.captcha(payload: Altcha.payload(puzzle, number: right + 1)), to: first)
    let (refused, fresh) = try Self.puzzle(step)
    #expect(refused.error?.code == ChallengeError.Code.invalidCaptcha)
    #expect(fresh.challenge != puzzle.challenge, "a fresh puzzle comes with the error")

    step = try await flow.solveCaptcha(refused)
    #expect(step.challenges?.types == ["username"])
    #expect(transport.remaining == 0)
  }

  @Test func aTamperedSaltIsRefused() async throws {
    let (h, transport, t) = try Harness.replay(["CaptchaIT.aTamperedSaltIsRefused"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let flow = h.sdk.authentication().startLogin(Self.itParameters)
    var step = try await flow.start()
    let (captcha, issued) = try Self.puzzle(step)
    // The IT moved the salt's expiry and rehashed: the forged puzzle is solvable but not signed.
    let (forged, _) = try Self.decode(payload: try #require(t[0].form(2)["payload"]))
    #expect(forged.salt != issued.salt && forged.signature == issued.signature)
    let number = try Altcha.search(forged)
    #expect(number == (try Altcha.search(issued)))

    step = try await flow.respond(.captcha(payload: Altcha.payload(forged, number: number)), to: captcha)
    let (refused, _) = try Self.puzzle(step)
    #expect(refused.error?.code == ChallengeError.Code.invalidCaptcha)
    #expect(transport.remaining == 0)
  }

  @Test func aSolutionFromAnotherLoginIsRefused() async throws {
    let (h, transport, _) = try Harness.replay(["CaptchaIT.aSolutionFromAnotherLoginIsRefused"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let first = h.sdk.authentication().startLogin(Self.itParameters)
    let (firstCaptcha, firstPuzzle) = try Self.puzzle(try await first.start())
    let solution = try await Altcha.solve(firstPuzzle)
    let other = h.sdk.authentication().startLogin(Self.itParameters)
    let (otherCaptcha, _) = try Self.puzzle(try await other.start())

    let refused = try await other.respond(.captcha(payload: solution.payload), to: otherCaptcha)
    #expect(try Self.puzzle(refused).0.error?.code == ChallengeError.Code.invalidCaptcha)
    // Bound to the first login, where it still works.
    let next = try await first.respond(.captcha(payload: solution.payload), to: firstCaptcha)
    #expect(next.challenges?.types == ["username"])
    #expect(transport.remaining == 0)
  }

  @Test func aUsedSolutionIsRefusedAgain() async throws {
    let (h, transport, _) = try Harness.replay(["CaptchaIT.aSolutionWorksOnlyOnce"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let flow = h.sdk.authentication().startLogin(Self.itParameters)
    let (captcha, puzzle) = try Self.puzzle(try await flow.start())
    let solution = try await Altcha.solve(puzzle)
    #expect(solution.number == 993)
    var step = try await flow.respond(.captcha(payload: solution.payload), to: captcha)
    let (refused, _) = try Self.puzzle(step)
    #expect(refused.error?.code == ChallengeError.Code.invalidCaptcha)
    step = try await flow.respond(.captcha(payload: solution.payload), to: refused)
    #expect(try Self.puzzle(step).0.error?.code == ChallengeError.Code.invalidCaptcha)
    #expect(transport.remaining == 0)
  }

  @Test func anEmptyAnswerIsMissing() async throws {
    let (h, transport, _) = try Harness.replay(["CaptchaIT.anEmptyAnswerIsMissing"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let flow = h.sdk.authentication().startLogin(Self.itParameters)
    let (captcha, puzzle) = try Self.puzzle(try await flow.start())
    let step = try await flow.respond(.captcha(payload: ""), to: captcha)
    let (missing, fresh) = try Self.puzzle(step)
    #expect(missing.error?.code == ChallengeError.Code.missingCredential && fresh.challenge != puzzle.challenge)
    #expect(transport.remaining == 0)
  }

  @Test func theThirdRefusedPuzzleEndsTheLogin() async throws {
    let (h, transport, _) = try Harness.replay(["CaptchaIT.oneLoginGetsThreePuzzles"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let flow = h.sdk.authentication().startLogin(Self.itParameters)
    var (captcha, _) = try Self.puzzle(try await flow.start())
    for _ in 0..<2 {
      (captcha, _) = try Self.puzzle(try await flow.respond(.captcha(payload: Self.notASolution), to: captcha))
      #expect(captcha.error?.code == ChallengeError.Code.invalidCaptcha)
    }
    let error = await #expect(throws: NativeAuthError.self) { try await flow.respond(.captcha(payload: Self.notASolution), to: captcha) }
    #expect(error?.code == NativeAuthError.Code.accessDenied && error?.statusCode == 403)
    #expect(transport.remaining == 0)
  }

  @Test func monitorModeLetsAFailedPuzzleThrough() async throws {
    let (h, transport, _) = try Harness.replay(["CaptchaIT.monitorModeLetsAFailedPuzzleThroughWithAFlag"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let flow = h.sdk.authentication().startLogin(Self.itParameters)
    let (captcha, _) = try Self.puzzle(try await flow.start())
    let step = try await flow.respond(.captcha(payload: Self.notASolution), to: captcha)
    #expect(step.challenges?.types == ["username"])
    #expect(transport.remaining == 0)
  }

  /// Not recorded (the per-address limit is 60 a minute): `429 slow_down` with `Retry-After` and
  /// `500 server_error` end the flow and are thrown with their codes.
  @Test func slowDownAndServerErrorAreThrown() async throws {
    let t = try Transcript.load("CaptchaIT.coraSolvesThePuzzleAndSignsIn")
    let metadata = try Transcript.load(Self.metadataTranscript)
    for (status, code, retryAfter) in [(429, NativeAuthError.Code.slowDown, 30.0 as Double?), (500, NativeAuthError.Code.serverError, nil)] {
      let transport = ScriptedTransport([
        { _ in metadata.exchange(1).response.httpResponse },
        { _ in t.exchange(1).response.httpResponse },
        { _ in
          ScriptedTransport.json(status, ["error": .string(code), "error_description": "limit"], headers: retryAfter.map { ["Retry-After": String(Int($0))] } ?? [:])
        },
      ])
      let h = Harness(issuer: t.issuer, clientId: Self.client, transport: transport)
      let flow = h.sdk.authentication().startLogin(Self.itParameters)
      let (captcha, _) = try Self.puzzle(try await flow.start())
      let error = await #expect(throws: NativeAuthError.self) { try await flow.solveCaptcha(captcha) }
      #expect(error?.code == code && error?.statusCode == status && error?.retryAfter == retryAfter)
    }
  }

  @Test func solveCaptchaRefusesOtherTypesAndUnknownVendors() async throws {
    let (h, transport, _) = try Harness.replay([], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let flow = h.sdk.authentication().startLogin(Self.itParameters)
    let wrongType = await #expect(throws: NativeAuthError.self) { try await flow.solveCaptcha(Challenge(id: "u", type: .username)) }
    #expect(wrongType?.code == NativeAuthError.Code.unsupportedChallenge)
    let vendor = Challenge(id: "c", type: .captcha, params: ["vendor": "hcaptcha"])
    let unknown = await #expect(throws: NativeAuthError.self) { try await flow.solveCaptcha(vendor) }
    #expect(unknown?.code == NativeAuthError.Code.captchaFailed)
    #expect(transport.remaining == 1, "nothing was sent")
  }
}

/// The ALTCHA solver itself (`Altcha`), independent of the server.
@Suite struct AltchaSolverTests {
  // Vectors computed with Python's hashlib, not with the code under test.
  static let sha256Puzzle = AltchaPuzzle(
    algorithm: .sha256, challenge: "d2ff118bc4cceadbe82576a6b9d88446913b1b3531dc23628328f248f7f6bc4f",
    salt: "b9821a7820ee86e2?alg=SHA-256&expires=1796422732&max=10000&", maxNumber: 10000, signature: "sig")
  /// The default difficulty (maxnumber 100000, SHA-512) with the worst case: the last number.
  static let worstCaseSHA512 = AltchaPuzzle(
    algorithm: .sha512,
    challenge: "2529b78f7880e3b3ef25fbe9ca44bd2b093f2266a9103db610dde4011fb519f0fea8789e5a5b7c740b2a0c2d3d805744a6fa81472c85869a570525d8b3a5e729",
    salt: "0f1e2d3c4b5a6978?alg=SHA-512&expires=1796422732&max=100000&", maxNumber: 100_000, signature: "sig")

  @Test func solvesSHA256() async throws {
    let solution = try await Altcha.solve(Self.sha256Puzzle)
    #expect(solution.number == 4321)
    let decoded = try #require(Data(base64Encoded: solution.payload).flatMap { String(data: $0, encoding: .utf8) })
    #expect(decoded == #"{"algorithm":"SHA-256","challenge":"d2ff118bc4cceadbe82576a6b9d88446913b1b3531dc23628328f248f7f6bc4f","number":4321,"salt":"b9821a7820ee86e2?alg=SHA-256&expires=1796422732&max=10000&","signature":"sig"}"#)
  }

  @Test func solvesSHA512AtTheDefaultDifficulty() async throws {
    var durations: [Duration] = []
    for _ in 0..<3 {
      let solution = try await Altcha.solve(Self.worstCaseSHA512)
      #expect(solution.number == 100_000)
      durations.append(solution.duration)
    }
    let best = durations.min()!
    print("Altcha SHA-512, maxnumber 100000, worst case (n = 100000): \(durations.map { $0.formatted(.units(allowed: [.milliseconds], fractionalPart: .show(length: 1))) })")
    #expect(best < .seconds(5))
  }

  @Test func anUppercaseChallengeMatchesToo() throws {
    let upper = AltchaPuzzle(algorithm: .sha256, challenge: Self.sha256Puzzle.challenge.uppercased(), salt: Self.sha256Puzzle.salt, maxNumber: 10000, signature: "sig")
    #expect(try Altcha.search(upper) == 4321)
  }

  @Test func malformedOrUnsolvablePuzzlesFail() async throws {
    let p = Self.sha256Puzzle
    let cases: [AltchaPuzzle] = [
      AltchaPuzzle(algorithm: .sha256, challenge: "not hex", salt: p.salt, maxNumber: 10, signature: "s"),
      AltchaPuzzle(algorithm: .sha256, challenge: "abc", salt: p.salt, maxNumber: 10, signature: "s"),
      AltchaPuzzle(algorithm: .sha512, challenge: p.challenge, salt: p.salt, maxNumber: 10, signature: "s"),  // a SHA-256 length
      AltchaPuzzle(algorithm: .sha256, challenge: "", salt: p.salt, maxNumber: 10, signature: "s"),
      AltchaPuzzle(algorithm: .sha256, challenge: p.challenge, salt: p.salt, maxNumber: -1, signature: "s"),
      AltchaPuzzle(algorithm: .sha256, challenge: p.challenge, salt: p.salt, maxNumber: 4320, signature: "s"),  // below the number
      AltchaPuzzle(algorithm: .sha256, challenge: p.challenge, salt: p.salt + "x", maxNumber: 10000, signature: "s"),  // another salt
    ]
    for puzzle in cases {
      let error = await #expect(throws: NativeAuthError.self) { try await Altcha.solve(puzzle) }
      #expect(error?.code == NativeAuthError.Code.captchaFailed, "\(puzzle)")
    }
  }

  @Test func cancellingStopsTheSearch() async throws {
    // A puzzle without a solution and a huge bound: only cancellation ends it early.
    let endless = AltchaPuzzle(algorithm: .sha512, challenge: String(repeating: "0", count: 128), salt: "x&", maxNumber: Int(Int32.max), signature: "s")
    let clock = ContinuousClock()
    let started = clock.now
    let task = Task { try await Altcha.solve(endless) }
    try await Task.sleep(for: .milliseconds(50))
    task.cancel()
    let result = await task.result
    #expect(throws: CancellationError.self) { try result.get() }
    #expect(clock.now - started < .seconds(5), "the search noticed the cancellation")
  }

  @Test func zeroIsAValidNumber() throws {
    let salt = "s&"
    let target = AltchaSolverTests.sha256Hex(salt + "0")
    #expect(try Altcha.search(AltchaPuzzle(algorithm: .sha256, challenge: target, salt: salt, maxNumber: 0, signature: "s")) == 0)
  }

  @Test func jsonStringsAreEscapedLikeJSONStringify() {
    #expect(Altcha.jsonString(#"a"b\c/d"#) == #""a\"b\\c/d""#)
    #expect(Altcha.jsonString("tab\tnl\ncr\r\u{01}é") == #""tab\tnl\ncr\r\u0001é""#)
  }

  static func sha256Hex(_ s: String) -> String {
    SHA256.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined()
  }
}
