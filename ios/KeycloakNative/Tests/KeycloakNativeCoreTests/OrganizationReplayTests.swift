import Foundation
import Testing
@testable import KeycloakNativeCore

/// Organizations extension contract tests (spec/03 §4.20, §2.1 `account_hint`), replaying
/// `OrganizationIT`'s recorded transcripts (client `demo-native-org`: username, password, then the
/// organization step; olga belongs to Acme and Globex, omar to one organization, otto to none).
@Suite(.serialized) struct OrganizationReplayTests {
  static let client = "demo-native-org"
  static let metadataTranscript = "OrganizationIT.metadataAdvertisesOrganizationSelect"
  static let acme = "35e240f1-be7a-4076-823d-48dad9ad681a"
  static let globex = "43ee9a11-94ec-450c-8a51-629285d56206"

  static func parameters(prompt: String? = nil, accountHint: String? = nil) -> LoginParameters {
    LoginParameters(scope: "openid profile", accountHint: accountHint, prompt: prompt, deviceName: "OrganizationIT")
  }

  private func signIn(_ flow: NativeLoginFlow, user: String) async throws -> FlowStep {
    var step = try await flow.start()
    step = try await flow.respond(.username(user), to: try #require(step.challenges?.first(.username)))
    return try await flow.respond(.password("\(user)-password"), to: try #require(step.challenges?.first(.password)))
  }

  @Test func metadataAdvertisesOrganizationSelect() async throws {
    let (h, _, _) = try Harness.replay([], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let metadata = try await h.sdk.metadata()
    #expect(metadata.challengeTypesSupported.contains("organization_select"))
  }

  @Test func wireValuesAndClassification() {
    #expect(ChallengeType(wire: "organization_select") == .organizationSelect && ChallengeType.organizationSelect.wire == "organization_select")
    #expect(ChallengeType.organizationSelect.isSupported && !ChallengeType.organizationSelect.isRequiredAction)
  }

  @Test func paramsDecode() {
    let challenge = Challenge(json: [
      "type": "organization_select", "id": "o",
      "params": [
        "organizations": [["id": "a", "name": "acme", "display_name": "Acme Inc."], ["id": "g", "name": "globex"], ["name": "no-id"]],
        "active_id": "g",
      ],
    ])
    let params = try? #require(challenge?.organizationSelectParams)
    #expect(params?.organizations.map(\.id) == ["a", "g"], "an entry without an id is dropped")
    #expect(params?.organizations.map(\.label) == ["Acme Inc.", "globex"], "the label falls back to the name")
    #expect(params?.organizations.first?.displayName == "Acme Inc." && params?.organizations.last?.displayName == nil)
    #expect(params?.activeId == "g" && challenge?.pinParams == nil)

    let stale = Challenge(json: ["type": "organization_select", "id": "o", "params": ["organizations": [["id": "a", "name": "acme"]], "active_id": "gone"]])
    #expect(stale?.organizationSelectParams?.activeId == nil, "an active_id outside the list is not preselected")
    let bare = Challenge(json: ["type": "organization_select", "id": "o"])
    #expect(bare?.organizationSelectParams?.organizations.isEmpty == true && bare?.organizationSelectParams?.activeId == nil)
  }

  @Test func answerCarriesTheOrganizationId() {
    let answer = ChallengeAnswer.organizationSelect(organizationId: Self.acme)
    #expect(answer.formFields.map { "\($0.name)=\($0.value)" } == ["organization_id=\(Self.acme)"])
    #expect(answer.challengeType == .organizationSelect)
    #expect(!Redactor.isSensitive("organization_id"), "an organization id is not a secret")
  }

  @Test func accountHintIsReservedForTheInitialRequest() throws {
    #expect(NativeLoginFlow.reservedFieldNames.contains("account_hint"))
    #expect(throws: NativeAuthError.self) { try NativeLoginFlow.extraFields(["account_hint": "x"], after: []) }
  }

  @Test func olgaPicksAnOrganizationAfterAMissingAndAnInvalidAnswer() async throws {
    let (h, transport, t) = try Harness.replay(["OrganizationIT.olgaPicksAnOrganization"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let flow = h.sdk.authentication().startLogin(Self.parameters(prompt: "select_account"))
    var step = try await signIn(flow, user: "olga")
    let challenge = try #require(step.challenges?.first(.organizationSelect))
    #expect(step.challenges?.count == 1 && challenge.required && challenge.error == nil)
    #expect(challenge.label == "Choose an organization")
    let params = try #require(challenge.organizationSelectParams)
    #expect(params.organizations == [
      .init(id: Self.acme, name: "acme", displayName: "Acme Inc."),
      .init(id: Self.globex, name: "globex", displayName: "Globex Corporation"),
    ])
    #expect(params.activeId == nil)

    step = try await flow.respond(.organizationSelect(organizationId: ""), to: challenge)
    let missing = try #require(step.challenges?.first(.organizationSelect))
    #expect(missing.error?.code == ChallengeError.Code.missingCredential && missing.retry == nil)

    step = try await flow.respond(.organizationSelect(organizationId: "not-an-organization"), to: missing)
    let invalid = try #require(step.challenges?.first(.organizationSelect))
    #expect(invalid.error?.code == ChallengeError.Code.invalidOrganization && invalid.error?.message == "Not one of the user's organizations")
    #expect(invalid.organizationSelectParams?.organizations.count == 2)

    step = try await flow.respond(.organizationSelect(organizationId: Self.globex), to: invalid)
    let credentials = try #require(step.credentials)
    #expect(credentials.accessToken == t[0].exchange(7).response.json?["access_token"]?.stringValue)
    #expect(transport.remaining == 0)
  }

  @Test func anAccountHintSignsInWithoutAChallenge() async throws {
    let (h, transport, t) = try Harness.replay(["OrganizationIT.olgaSignsInToTheHintedOrganizationWithoutBeingAsked"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let flow = h.sdk.authentication().startLogin(Self.parameters(accountHint: Self.acme))
    let step = try await signIn(flow, user: "olga")
    let credentials = try #require(step.credentials)
    #expect(credentials.accessToken == t[0].exchange(4).response.json?["access_token"]?.stringValue)
    #expect(transport.remaining == 0)
    let hints = transport.sent.compactMap(\.formFields).map { $0.filter { $0.name == "account_hint" }.map(\.value) }
    #expect(hints.first == [Self.acme] && hints.dropFirst().allSatisfy(\.isEmpty), "account_hint goes on the initial request only")
  }

  @Test func oneOrganizationIsChosenWithoutAsking() async throws {
    let (h, transport, _) = try Harness.replay(["OrganizationIT.omarHasOneOrganizationAndIsNotAsked"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let flow = h.sdk.authentication().startLogin(Self.parameters(prompt: "select_account"))
    #expect(try await signIn(flow, user: "omar").credentials != nil)
    #expect(transport.remaining == 0)
  }

  @Test func aHintOutsideTheUsersOrganizationsEndsTheLogin() async throws {
    let (h, transport, _) = try Harness.replay(["OrganizationIT.aHintOutsideTheUsersOrganizationsEndsTheLogin"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let flow = h.sdk.authentication().startLogin(Self.parameters(accountHint: Self.globex))
    let error = await #expect(throws: NativeAuthError.self) { _ = try await signIn(flow, user: "omar") }
    #expect(error?.code == NativeAuthError.Code.accessDenied)
    #expect(error?.errorDescription == "account_hint does not name one of the user's organizations")
    #expect(transport.remaining == 0)
  }

  @Test func aUserWithoutAnOrganizationIsDenied() async throws {
    let (h, transport, _) = try Harness.replay(["OrganizationIT.ottoHasNoOrganization"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let flow = h.sdk.authentication().startLogin(Self.parameters(prompt: "select_account"))
    let error = await #expect(throws: NativeAuthError.self) { _ = try await signIn(flow, user: "otto") }
    #expect(error?.code == NativeAuthError.Code.accessDenied)
    #expect(error?.errorDescription == "The user is not a member of any organization")
    #expect(transport.remaining == 0)
  }

  @Test func withoutPromptOrHintTheStepDoesNothing() async throws {
    let (h, transport, _) = try Harness.replay(["OrganizationIT.withoutPromptOrHintTheActiveOrganizationStays"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let hinted = h.sdk.authentication().startLogin(Self.parameters(accountHint: Self.globex))
    #expect(try await signIn(hinted, user: "olga").credentials != nil)
    let plain = h.sdk.authentication().startLogin(Self.parameters())
    #expect(try await signIn(plain, user: "olga").credentials != nil)
    #expect(transport.remaining == 0)
  }

  @Test func anOrganizationAnswerIsRefusedForAnotherType() async throws {
    let (h, _, _) = try Harness.replay(["OrganizationIT.olgaPicksAnOrganization"], clientId: Self.client, metadataFrom: Self.metadataTranscript)
    let flow = h.sdk.authentication().startLogin(Self.parameters(prompt: "select_account"))
    let step = try await flow.start()
    let username = try #require(step.challenges?.first(.username))
    let error = await #expect(throws: NativeAuthError.self) { try await flow.respond(.organizationSelect(organizationId: Self.acme), to: username) }
    #expect(error?.code == NativeAuthError.Code.unsupportedChallenge)
  }
}
