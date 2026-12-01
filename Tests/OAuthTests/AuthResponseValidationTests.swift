import Foundation
import Testing

@testable import OAuth4Swift

@Suite("Authorization response validation")
struct AuthResponseValidationTests {
	static func metadata() throws -> AuthServerMetadata {
		try JSONDecoder().decode(
			AuthServerMetadata.self,
			from: Data(
				DiscoveryTests.authServerBody(issuer: "https://as.example.com").utf8
			)
		)
	}

	@Test(
		"A state mismatch reports the expected state as expected and the received state as got"
	)
	func stateTokenMismatchNamesExpectedAndGot() throws {
		do {
			_ = try OAuth.validateAuthResponse(
				authServerMetadata: Self.metadata(),
				callbackParameters: [.init(name: "state", value: "received-state")],
				expectedState: "expected-state"
			)
			Issue.record("expected a throw")
		} catch let error as OAuth.Errors {
			#expect(
				error.errorDescription?.contains(
					"expected expected-state, got received-state")
					== true)
		}
	}

	@Test(
		"An issuer mismatch reports the metadata issuer as expected and the received iss as got"
	)
	func issuingServerMismatchNamesExpectedAndGot() throws {
		do {
			_ = try OAuth.validateAuthResponse(
				authServerMetadata: Self.metadata(),
				callbackParameters: [
					.init(name: "iss", value: "https://evil.example.com")
				],
				expectedState: nil
			)
			Issue.record("expected a throw")
		} catch let error as OAuth.Errors {
			#expect(
				error.errorDescription?.contains(
					"expected https://as.example.com, got https://evil.example.com"
				) == true)
		}
	}
}
