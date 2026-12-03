import Foundation
import Testing
@testable import KeycloakNativeCore

/// Magic-link extension contract tests (spec/03 §4.21), replaying `MagicLinkIT`'s recorded
/// transcripts (client `demo-native-magic-link`: username, then the password or a link emailed to
/// b***@example.com; the IT opens the link in Mailpit between two polls).
@Suite(.serialized) struct MagicLinkReplayTests {
  static let client = "demo-native-magic-link"
  static let metadataTranscript = "MagicLinkIT.metadataAdvertisesMagicLink"
  static let itParameters = TranscriptReplayTests.itParameters
  /// When the IT sent the link (the token's `iat`): `expires_at` and `resend_allowed_at` are ahead.
  static let sentAt = Date(timeIntervalSince1970: 1_796_274_313)

  /// bob's username; the server then offers his password or a link.
  private func identify(_ h: Harness) async throws -> (NativeLoginFlow, Challenge) {
    let flow = h.sdk.authentication().startLogin(Self.itParameters)
    let step = try await flow.respond(.username("bob"), to: try #require(try await flow.start().challenges?.first(.username)))
    #expect(step.challenges?.types == ["password", "magic_link"])
    return (flow, try #require(step.challenges?.first(.magicLink)))
  }

  /// Records the requested waits instead of sleeping.
  final class Sleeps: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [Duration] = []
    var durations: [Duration] { lock.withLock { items } }
    func sleep(_ duration: Duration) async throws { lock.withLock { items.append(duration) } }
  }

  @Test func metadataAdvertisesMagicLink() async throws {
    let (h, _, _) = try Harness.replay([], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let metadata = try await h.sdk.metadata()
    #expect(metadata.challengeTypesSupported.contains("magic_link"))
  }

  @Test func wireValuesAndClassification() {
    #expect(ChallengeType(wire: "magic_link") == .magicLink && ChallengeType.magicLink.wire == "magic_link")
    #expect(ChallengeType.magicLink.isSupported && !ChallengeType.magicLink.isRequiredAction)
  }

  @Test func paramsDecode() {
    let sent = Challenge(json: [
      "type": "magic_link", "id": "m",
      "params": ["sent": true, "status": "pending", "email_masked": "b***@example.com", "poll_interval": 2, "expires_at": 1_796_274_912, "resend_allowed_at": 1_796_274_317],
    ])
    let params = try? #require(sent?.magicLinkParams)
    #expect(params?.sent == true && params?.status == .pending && params?.isPending == true)
    #expect(params?.emailMasked == "b***@example.com" && params?.pollInterval == 2)
    #expect(params?.expiresAt == Date(timeIntervalSince1970: 1_796_274_912))
    #expect(params?.resendAllowedAt == Date(timeIntervalSince1970: 1_796_274_317))
    #expect(params?.resendWait(at: Self.sentAt) == 4 && params?.resendWait(at: Date(timeIntervalSince1970: 1_796_274_400)) == 0)
    #expect(params?.isExpired(at: Self.sentAt) == false && params?.isExpired(at: Date(timeIntervalSince1970: 1_796_274_912)) == true)
    #expect(sent?.pushParams == nil && sent?.otpParams == nil)

    let bare = Challenge(json: ["type": "magic_link", "id": "m", "params": ["poll_interval": 0]])
    #expect(bare?.magicLinkParams?.sent == false && bare?.magicLinkParams?.isPending == false)
    #expect(bare?.magicLinkParams?.pollInterval == 1, "the interval is at least a second")
    #expect(bare?.magicLinkParams?.status == nil && bare?.magicLinkParams?.isExpired() == false && bare?.magicLinkParams?.resendWait() == 0)
    #expect(Challenge(json: ["type": "magic_link", "id": "m"])?.magicLinkParams?.pollInterval == 3, "poll_interval defaults to 3")
  }

  @Test func answersEncodeAsResendAndPoll() {
    #expect(ChallengeAnswer.magicLinkSend.formFields.map { "\($0.name)=\($0.value)" } == ["action=resend"])
    #expect(ChallengeAnswer.magicLinkPoll.formFields.map { "\($0.name)=\($0.value)" } == ["action=poll"])
    #expect(ChallengeAnswer.magicLinkSend.challengeType == .magicLink && ChallengeAnswer.magicLinkPoll.challengeType == .magicLink)
  }

  @Test func bobSendsALinkPollsAndIsSignedInOnceItIsOpened() async throws {
    let (h, transport, t) = try Harness.replay(["MagicLinkIT.bobSignsInWithTheEmailedLink"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let (flow, link) = try await identify(h)
    #expect(link.label == "Email me a sign-in link" && !link.required)
    let offered = try #require(link.magicLinkParams)
    #expect(!offered.sent && !offered.isPending && offered.emailMasked == "b***@example.com" && offered.pollInterval == 2)

    var step = try await flow.respond(.magicLinkSend, to: link)
    let sent = try #require(step.challenges?.first(.magicLink))
    let params = try #require(sent.magicLinkParams)
    #expect(params.isPending && params.status == .pending && sent.error == nil)
    #expect(params.expiresAt == Date(timeIntervalSince1970: 1_796_274_912) && params.resendAllowedAt == Date(timeIntervalSince1970: 1_796_274_317))

    step = try await flow.respond(.magicLinkPoll, to: sent)
    let waiting = try #require(step.challenges?.first(.magicLink))
    #expect(waiting.error == nil && waiting.magicLinkParams?.isPending == true)

    step = try await flow.respond(.magicLinkPoll, to: waiting)
    let credentials = try #require(step.credentials)
    #expect(credentials.accessToken == t[0].exchange(6).response.json?["access_token"]?.stringValue)
    #expect(transport.remaining == 0)
  }

  @Test func pollMagicLinkWaitsOnPollIntervalUntilTheLinkIsOpened() async throws {
    let (h, transport, t) = try Harness.replay(["MagicLinkIT.bobSignsInWithTheEmailedLink"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let (flow, link) = try await identify(h)
    let sent = try #require(try await flow.respond(.magicLinkSend, to: link).challenges?.first(.magicLink))
    let sleeps = Sleeps()
    let waited = Counter()
    let step = try await flow.pollMagicLink(sent, onWaiting: { step in
      #expect(MagicLinkReplayTests.isWaiting(step))
      waited.increment()
    }, sleep: sleeps.sleep, now: { Self.sentAt })
    #expect(step.credentials?.accessToken == t[0].exchange(6).response.json?["access_token"]?.stringValue)
    #expect(sleeps.durations == [.seconds(2), .seconds(2)], "one poll_interval before each poll")
    #expect(waited.value == 1, "the first poll found the link unopened")
    #expect(transport.sent.compactMap(\.formFields).filter { $0.contains { $0.name == "action" && $0.value == "poll" } }.count == 2)
    #expect(transport.remaining == 0)
  }

  @Test func pollMagicLinkStopsWhenCancelled() async throws {
    let (h, transport, _) = try Harness.replay(["MagicLinkIT.bobSignsInWithTheEmailedLink"], clientId: Self.client, metadataFrom: Self.metadataTranscript, range: 1...3)
    let (flow, link) = try await identify(h)
    let sent = try #require(try await flow.respond(.magicLinkSend, to: link).challenges?.first(.magicLink))
    let before = transport.sent.count
    let task = Task { try await flow.pollMagicLink(sent, sleep: { try await Task.sleep(for: .seconds(60 * $0.components.seconds)) }, now: { Self.sentAt }) }
    task.cancel()
    await #expect(throws: CancellationError.self) { _ = try await task.value }
    #expect(transport.sent.count == before, "no poll after cancelling")
    #expect(await flow.pendingChallenges.contains { $0.type == .magicLink }, "the set stays: send again or pick another way")
  }

  @Test func pollMagicLinkSendsALastPollAtOnceAfterExpiresAt() async throws {
    // The recorded first poll still finds the link pending; past expires_at it is returned as is.
    let (h, transport, _) = try Harness.replay(["MagicLinkIT.bobSignsInWithTheEmailedLink"], clientId: Self.client, metadataFrom: Self.metadataTranscript, range: 1...4)
    let (flow, link) = try await identify(h)
    let sent = try #require(try await flow.respond(.magicLinkSend, to: link).challenges?.first(.magicLink))
    let sleeps = Sleeps()
    let step = try await flow.pollMagicLink(sent, sleep: sleeps.sleep, now: { Date(timeIntervalSince1970: 1_796_274_913) })
    #expect(sleeps.durations.isEmpty, "no wait once the link has expired")
    #expect(Self.isWaiting(step))
    #expect(transport.remaining == 0)
  }

  @Test func pollMagicLinkNeedsASentLink() async throws {
    let (h, transport, _) = try Harness.replay(["MagicLinkIT.pollingBeforeALinkWasSentIsExpired"], clientId: Self.client, metadataFrom: Self.metadataTranscript, range: 1...2)
    let (flow, link) = try await identify(h)
    let error = await #expect(throws: NativeAuthError.self) { _ = try await flow.pollMagicLink(link) }
    #expect(error?.code == NativeAuthError.Code.invalidParameter)
    let password = try #require(await flow.pendingChallenges.first(.password))
    await #expect(throws: NativeAuthError.self) { _ = try await flow.pollMagicLink(password) }
    #expect(transport.remaining == 0)
  }

  @Test func aPollBeforeAnyLinkWasSentIsExpired() async throws {
    let (h, transport, _) = try Harness.replay(["MagicLinkIT.pollingBeforeALinkWasSentIsExpired"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let (flow, link) = try await identify(h)
    let step = try await flow.respond(.magicLinkPoll, to: link)
    let expired = try #require(step.challenges?.first(.magicLink))
    #expect(expired.error == ChallengeError(code: ChallengeError.Code.expired, message: "No sign-in link is pending; request a new one"))
    #expect(expired.retry == nil && expired.magicLinkParams?.sent == false && expired.magicLinkParams?.isPending == false)
    #expect(MagicLinkReplayTests.isWaiting(step) == false, "expired ends a poll loop")
    #expect(transport.remaining == 0)
  }

  @Test func anotherLinkWaitsForResendAllowedAt() async throws {
    let (h, transport, _) = try Harness.replay(["MagicLinkIT.anotherLinkWaitsForTheCooldown"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let (flow, link) = try await identify(h)
    let sent = try #require(try await flow.respond(.magicLinkSend, to: link).challenges?.first(.magicLink))
    #expect(sent.magicLinkParams?.resendWait(at: Self.sentAt) == 4)
    let step = try await flow.respond(.magicLinkSend, to: sent)
    let again = try #require(step.challenges?.first(.magicLink))
    #expect(again.error?.code == ChallengeError.Code.resendTooSoon && again.error?.message == "Wait before requesting another link")
    #expect(again.magicLinkParams?.isPending == true, "the first link still works")
    #expect(MagicLinkReplayTests.isWaiting(step), "polling goes on after resend_too_soon")
    #expect(transport.remaining == 0)
  }

  @Test func aMagicLinkAnswerIsRefusedForAnotherType() async throws {
    let (h, _, _) = try Harness.replay(["MagicLinkIT.bobSignsInWithTheEmailedLink"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let flow = h.sdk.authentication().startLogin(Self.itParameters)
    let username = try #require(try await flow.start().challenges?.first(.username))
    let error = await #expect(throws: NativeAuthError.self) { try await flow.respond(.magicLinkPoll, to: username) }
    #expect(error?.code == NativeAuthError.Code.unsupportedChallenge)
  }

  static func isWaiting(_ step: FlowStep) -> Bool {
    NativeLoginFlow.waitingMagicLink(in: step) != nil
  }

  final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    var value: Int { lock.withLock { count } }
    func increment() { lock.withLock { count += 1 } }
  }
}
