import Foundation

extension LoginFlow {
  /// Waits for the user to open the emailed sign-in link (spec/03 §4.21): answers `.magicLinkPoll`
  /// every `pollInterval` seconds while the link is pending and returns the first step that is not
  /// "still waiting": `.authorized` (or the next challenge set) once the link was opened, the set
  /// with `expired` when the link expired, or whatever else the server answered.
  ///
  /// - `challenge` must be a `magic_link` challenge whose link was sent (`magicLinkParams.isPending`),
  ///   typically the one returned by `.magicLinkSend`; otherwise this throws `invalid_parameter`
  ///   without sending anything. A `resend_too_soon` error on it does not matter: the link already
  ///   sent still works.
  /// - Each poll uses the interval and challenge of the latest response. Once `expiresAt` has passed
  ///   by the local clock the next poll is sent at once and is the last one: its answer (normally
  ///   `expired`) is returned.
  /// - Cancel the surrounding task to stop: the wait ends with `CancellationError` and no further
  ///   poll is sent. The flow keeps its pending set, so the user can send another link or pick
  ///   another way.
  /// - `onWaiting` receives each "still pending" step, e.g. to refresh the screen with its challenge.
  /// - `sleep` and `now` are for tests.
  public func pollMagicLink(
    _ challenge: Challenge,
    onWaiting: @Sendable (FlowStep) async -> Void = { _ in },
    sleep: @Sendable (Duration) async throws -> Void = { try await Task.sleep(for: $0) },
    now: @Sendable () -> Date = { Date() }
  ) async throws -> FlowStep {
    guard challenge.type == .magicLink, var params = challenge.magicLinkParams, params.isPending else {
      throw NativeAuthError(
        code: NativeAuthError.Code.invalidParameter,
        description: "pollMagicLink needs a magic_link challenge whose link was sent (answer .magicLinkSend first)")
    }
    var current = challenge
    while true {
      let lastPoll = params.isExpired(at: now())
      if !lastPoll { try await sleep(.seconds(params.pollInterval)) }
      try Task.checkCancellation()
      let step = try await respond(.magicLinkPoll, to: current)
      guard !lastPoll, let next = Self.waitingMagicLink(in: step), let nextParams = next.magicLinkParams else {
        return step
      }
      await onWaiting(step)
      current = next
      params = nextParams
    }
  }

  /// The `magic_link` challenge of `step` when it still waits for its link to be opened.
  static func waitingMagicLink(in step: FlowStep) -> Challenge? {
    guard case .challenges(let challenges, _) = step,
      let link = challenges.first(where: { $0.type == .magicLink }),
      link.magicLinkParams?.isPending == true,
      link.error == nil || link.error?.code == ChallengeError.Code.resendTooSoon
    else { return nil }
    return link
  }
}
