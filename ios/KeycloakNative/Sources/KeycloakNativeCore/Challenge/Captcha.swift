import CryptoKit
import Foundation

/// spec/03 §4.22 — a proof of work before the username step (captcha extension). The only vendor
/// served is ALTCHA: `puzzle` is set for it and `nil` for a vendor (or a puzzle) this SDK version
/// cannot solve. Solve it with `Altcha.solve(_:)` and answer `.captcha(payload:)`, or let
/// `LoginFlow.solveCaptcha(_:)` (or `NativeLoginView`, automatically) do both.
public struct CaptchaParams: Sendable, Equatable {
  /// The captcha vendor; `altcha` is the only one served.
  public let vendor: String
  /// The ALTCHA puzzle, when `vendor` is `altcha` and the params are complete.
  public let puzzle: AltchaPuzzle?

  public init(json: JSONValue) {
    let vendor = json["vendor"]?.stringValue ?? "altcha"
    self.vendor = vendor
    guard vendor == "altcha",
      let algorithm = json["algorithm"]?.stringValue.flatMap(AltchaPuzzle.Algorithm.init(rawValue:)),
      let challenge = json["challenge"]?.stringValue,
      let salt = json["salt"]?.stringValue,
      let maxNumber = json["maxnumber"]?.intValue, maxNumber >= 0,
      let signature = json["signature"]?.stringValue
    else {
      puzzle = nil
      return
    }
    puzzle = AltchaPuzzle(algorithm: algorithm, challenge: challenge, salt: salt, maxNumber: maxNumber, signature: signature)
  }
}

/// An ALTCHA challenge as the server issued it (spec/03 §4.22): find `number` in `0...maxNumber`
/// with `hex(hash(salt + String(number))) == challenge`.
public struct AltchaPuzzle: Sendable, Equatable {
  public enum Algorithm: String, Sendable {
    case sha256 = "SHA-256"
    case sha512 = "SHA-512"
  }

  /// `SHA-512` (the server's default) or `SHA-256`.
  public let algorithm: Algorithm
  /// Hex digest of `salt` followed by the secret number.
  public let challenge: String
  /// The signed parameters, ending in `&`; echoed back unchanged.
  public let salt: String
  /// Upper bound (inclusive) of the secret number: the difficulty.
  public let maxNumber: Int
  /// The server's signature; echoed back unchanged.
  public let signature: String

  public init(algorithm: Algorithm, challenge: String, salt: String, maxNumber: Int, signature: String) {
    self.algorithm = algorithm
    self.challenge = challenge
    self.salt = salt
    self.maxNumber = maxNumber
    self.signature = signature
  }
}

extension Challenge {
  /// The typed params of a `captcha` challenge (spec/03 §4.22).
  public var captchaParams: CaptchaParams? { type == .captcha ? CaptchaParams(json: params) : nil }
}

/// The ALTCHA proof of work of the `captcha` challenge (spec/03 §4.22), with CryptoKit.
public enum Altcha {
  public struct Solution: Sendable, Equatable {
    /// The secret number.
    public let number: Int
    /// The answer's `payload` field: ALTCHA's base64 JSON (`ChallengeAnswer.captcha(payload:)`).
    public let payload: String
    /// How long the search took.
    public let duration: Duration
  }

  /// Iterations between two cancellation checks.
  public static let cancellationInterval = 1024

  /// Finds the number off the caller's actor (a detached task) and builds the payload.
  ///
  /// - Throws `NativeAuthError` `captcha_failed` when the puzzle is malformed (the challenge is not
  ///   a hex digest of the algorithm's length) or no number in `0...maxNumber` matches (a puzzle
  ///   that was not issued for this salt), and `CancellationError` when the calling task is
  ///   cancelled (checked every `cancellationInterval` numbers).
  public static func solve(_ puzzle: AltchaPuzzle) async throws -> Solution {
    let search = Task.detached(priority: .userInitiated) { () throws -> (Int, Duration) in
      let clock = ContinuousClock()
      let started = clock.now
      let number = try Altcha.search(puzzle)
      return (number, clock.now - started)
    }
    let (number, duration) = try await withTaskCancellationHandler {
      try await search.value
    } onCancel: {
      search.cancel()
    }
    return Solution(number: number, payload: payload(puzzle, number: number), duration: duration)
  }

  /// The search itself, synchronous; checks for cancellation of the current task every
  /// `cancellationInterval` numbers. Throws like `solve(_:)`.
  public static func search(_ puzzle: AltchaPuzzle) throws -> Int {
    guard puzzle.maxNumber >= 0, let target = hexBytes(puzzle.challenge) else {
      throw NativeAuthError(code: NativeAuthError.Code.captchaFailed, description: "The captcha puzzle is malformed")
    }
    let found: Int?
    switch puzzle.algorithm {
    case .sha512:
      guard target.count == SHA512.byteCount else { throw malformed(puzzle) }
      found = try search(SHA512.self, salt: puzzle.salt, target: target, maxNumber: puzzle.maxNumber)
    case .sha256:
      guard target.count == SHA256.byteCount else { throw malformed(puzzle) }
      found = try search(SHA256.self, salt: puzzle.salt, target: target, maxNumber: puzzle.maxNumber)
    }
    guard let found else {
      throw NativeAuthError(code: NativeAuthError.Code.captchaFailed, description: "The captcha puzzle has no solution")
    }
    return found
  }

  /// ALTCHA's payload for a found number: the base64 of
  /// `{"algorithm","challenge","number","salt","signature"}` in that key order without spaces,
  /// with strings escaped as JavaScript's `JSON.stringify` does (`/` is not escaped), so every SDK
  /// sends the same bytes.
  public static func payload(_ puzzle: AltchaPuzzle, number: Int) -> String {
    let json = "{\"algorithm\":\(jsonString(puzzle.algorithm.rawValue)),\"challenge\":\(jsonString(puzzle.challenge)),\"number\":\(number),\"salt\":\(jsonString(puzzle.salt)),\"signature\":\(jsonString(puzzle.signature))}"
    return Data(json.utf8).base64EncodedString()
  }

  // MARK: -

  private static func malformed(_ puzzle: AltchaPuzzle) -> NativeAuthError {
    NativeAuthError(code: NativeAuthError.Code.captchaFailed, description: "The captcha challenge is not a \(puzzle.algorithm.rawValue) digest")
  }

  /// The hasher is fed the salt once and copied for every number, so each try hashes only the digits.
  private static func search<H: HashFunction>(_: H.Type, salt: String, target: [UInt8], maxNumber: Int) throws -> Int? {
    var prefix = H()
    prefix.update(data: Data(salt.utf8))
    var digits = [UInt8](repeating: 0, count: 20)
    var n = 0
    while n <= maxNumber {
      if n % cancellationInterval == 0 { try Task.checkCancellation() }
      var hasher = prefix
      let count = writeDecimal(n, into: &digits)
      digits.withUnsafeBytes { hasher.update(bufferPointer: UnsafeRawBufferPointer(rebasing: $0[(digits.count - count)...])) }
      let digest = hasher.finalize()
      if digest.withUnsafeBytes({ $0.elementsEqual(target) }) { return n }
      n += 1
    }
    return nil
  }

  /// Writes `n` (non-negative) right-aligned into `buffer`; returns the number of digits.
  private static func writeDecimal(_ n: Int, into buffer: inout [UInt8]) -> Int {
    var value = n
    var index = buffer.count
    repeat {
      index -= 1
      buffer[index] = UInt8(ascii: "0") + UInt8(value % 10)
      value /= 10
    } while value > 0
    return buffer.count - index
  }

  static func hexBytes(_ hex: String) -> [UInt8]? {
    let chars = Array(hex.utf8)
    guard !chars.isEmpty, chars.count % 2 == 0 else { return nil }
    var bytes: [UInt8] = []
    bytes.reserveCapacity(chars.count / 2)
    var i = 0
    while i < chars.count {
      guard let high = nibble(chars[i]), let low = nibble(chars[i + 1]) else { return nil }
      bytes.append(high << 4 | low)
      i += 2
    }
    return bytes
  }

  private static func nibble(_ c: UInt8) -> UInt8? {
    switch c {
    case UInt8(ascii: "0")...UInt8(ascii: "9"): c - UInt8(ascii: "0")
    case UInt8(ascii: "a")...UInt8(ascii: "f"): c - UInt8(ascii: "a") + 10
    case UInt8(ascii: "A")...UInt8(ascii: "F"): c - UInt8(ascii: "A") + 10
    default: nil
    }
  }

  /// A JSON string literal as `JSON.stringify` writes it.
  static func jsonString(_ value: String) -> String {
    var out = "\""
    for scalar in value.unicodeScalars {
      switch scalar {
      case "\"": out += "\\\""
      case "\\": out += "\\\\"
      case "\u{08}": out += "\\b"
      case "\u{0C}": out += "\\f"
      case "\n": out += "\\n"
      case "\r": out += "\\r"
      case "\t": out += "\\t"
      case let c where c.value < 0x20: out += String(format: "\\u%04x", c.value)
      default: out.unicodeScalars.append(scalar)
      }
    }
    return out + "\""
  }
}

extension LoginFlow {
  /// Solves a `captcha` challenge's puzzle (off the caller's actor) and answers it (spec/03 §4.22).
  /// Returns the next step: normally the username step; after a refused answer (`invalid_captcha`,
  /// `expired`, `missing_credential`) the set again with a fresh puzzle, which can be solved the
  /// same way. The server caps the puzzles of one login (`403 access_denied`) and the puzzles per
  /// address (`429 slow_down` with `retryAfter`); both end the flow and are thrown.
  ///
  /// Throws `unsupported_challenge` for another type, `captcha_failed` when the vendor or the puzzle
  /// cannot be solved by this SDK, and `CancellationError` when the task is cancelled while
  /// solving (nothing is sent; the flow keeps its set).
  public func solveCaptcha(_ challenge: Challenge) async throws -> FlowStep {
    guard challenge.type == .captcha else {
      throw NativeAuthError(code: NativeAuthError.Code.unsupportedChallenge, description: "solveCaptcha needs a captcha challenge, not \(challenge.type.wire)")
    }
    guard let puzzle = challenge.captchaParams?.puzzle else {
      throw NativeAuthError(
        code: NativeAuthError.Code.captchaFailed,
        description: "The captcha vendor '\(challenge.captchaParams?.vendor ?? "?")' is not supported by this SDK version")
    }
    let solution = try await Altcha.solve(puzzle)
    try Task.checkCancellation()
    return try await respond(.captcha(payload: solution.payload), to: challenge)
  }
}
