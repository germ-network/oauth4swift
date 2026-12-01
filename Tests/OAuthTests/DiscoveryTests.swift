import Foundation
import GermConvenience
import GermConvenienceHTTP
import GermConvenienceMocks
import Testing

@testable import OAuth4Swift

@Suite("Discovery requests and response processing")
struct DiscoveryTests {
	static func authServerBody(issuer: String) -> String {
		"""
		{
		  "issuer": "\(issuer)",
		  "authorization_endpoint": "\(issuer)/oauth/authorize",
		  "token_endpoint": "\(issuer)/oauth/token"
		}
		"""
	}

	@Test("resourceDiscoveryRequest issues GET at the RFC 9728 URL")
	func protectedResourceMetadataURL() async throws {
		let resource = try #require(URL(string: "https://rs.example.com/tenant1"))
		let expected = try #require(
			URL(
				string:
					"https://rs.example.com/.well-known/oauth-protected-resource/tenant1"
			)
		)
		let body = #"{"resource":"https://rs.example.com/tenant1"}"#

		let mock = await MockHTTPFetcher()
			.on(expected, method: .get)
			.enqueue(.success(.ok(body)))

		let response = try await OAuth.resourceDiscoveryRequest(
			resource: resource,
			fetcher: mock
		)
		let metadata = try OAuth.processResourceDiscoveryResponse(
			expectedResource: resource,
			response: response
		)

		#expect(metadata.resource == "https://rs.example.com/tenant1")
		#expect(await mock.requests(for: expected).count == 1)
	}

	@Test("resourceDiscoveryRequest issues GET at the RFC 9728 URL for a path-less resource")
	func protectedResourceMetadataURLNoPath() async throws {
		let resource = try #require(URL(string: "https://rs.example.com"))
		let expected = try #require(
			URL(string: "https://rs.example.com/.well-known/oauth-protected-resource")
		)
		let body = #"{"resource":"https://rs.example.com"}"#

		let mock = await MockHTTPFetcher()
			.on(expected, method: .get)
			.enqueue(.success(.ok(body)))

		let response = try await OAuth.resourceDiscoveryRequest(
			resource: resource,
			fetcher: mock
		)
		let metadata = try OAuth.processResourceDiscoveryResponse(
			expectedResource: resource,
			response: response
		)

		#expect(metadata.resource == "https://rs.example.com")
		#expect(await mock.requests(for: expected).count == 1)
	}

	@Test("discoveryRequest issues GET at the RFC 8414 URL")
	func authorizationServerMetadataURL() async throws {
		let issuer = try #require(URL(string: "https://as.example.com/tenant1"))
		let expected = try #require(
			URL(
				string:
					"https://as.example.com/.well-known/oauth-authorization-server/tenant1"
			)
		)

		let mock = await MockHTTPFetcher()
			.on(expected, method: .get)
			.enqueue(
				.success(
					.ok(
						Self.authServerBody(
							issuer: "https://as.example.com/tenant1")))
			)

		let response = try await OAuth.discoveryRequest(issuer: issuer, fetcher: mock)
		let metadata = try OAuth.processDiscoveryResponse(
			expectedIssuer: issuer,
			response: response
		)

		#expect(metadata.issuer == "https://as.example.com/tenant1")
		#expect(await mock.requests(for: expected).count == 1)
	}

	@Test("discoveryRequest with the oidc algorithm issues GET at the OIDC Discovery URL")
	func authorizationServerMetadataOIDCLocation() async throws {
		let issuer = try #require(URL(string: "https://kc.example.com/realms/myrealm"))
		let expected = try #require(
			URL(
				string:
					"https://kc.example.com/realms/myrealm/.well-known/openid-configuration"
			)
		)

		let mock = await MockHTTPFetcher()
			.on(expected, method: .get)
			.enqueue(
				.success(
					.ok(
						Self.authServerBody(
							issuer:
								"https://kc.example.com/realms/myrealm"
						))
				)
			)

		let response = try await OAuth.discoveryRequest(
			issuer: issuer,
			algorithm: .oidc,
			fetcher: mock
		)
		let metadata = try OAuth.processDiscoveryResponse(
			expectedIssuer: issuer,
			response: response
		)

		#expect(metadata.issuer == "https://kc.example.com/realms/myrealm")
		#expect(await mock.requests(for: expected).count == 1)
	}

	@Test("processDiscoveryResponse throws on a 404, and no other location is tried")
	func authorizationServerMetadata404() async throws {
		let issuer = try #require(URL(string: "https://as.example.com/tenant1"))
		let expected = try #require(
			URL(
				string:
					"https://as.example.com/.well-known/oauth-authorization-server/tenant1"
			)
		)

		let mock = await MockHTTPFetcher()
			.on(expected, method: .get)
			.enqueue(.success(.status(.notFound)))

		let response = try await OAuth.discoveryRequest(issuer: issuer, fetcher: mock)

		#expect(throws: (any Error).self) {
			try OAuth.processDiscoveryResponse(
				expectedIssuer: issuer, response: response)
		}
		#expect(await mock.requests(for: expected).count == 1)
	}

	@Test(
		"processDiscoveryResponse rejects a non-200 success status",
		arguments: [201, 202, 203, 204, 206]
	)
	func authorizationServerMetadataRequires200(status: Int) throws {
		let issuer = try #require(URL(string: "https://as.example.com/tenant1"))
		let body = Data(Self.authServerBody(issuer: issuer.absoluteString).utf8)
		let response = HTTPDataResponse.status(.init(code: status), data: body)

		do {
			_ = try OAuth.processDiscoveryResponse(
				expectedIssuer: issuer, response: response)
			Issue.record("expected a throw")
		} catch HTTPResponseError.unsuccessful(let code, let data) {
			#expect(code == status)
			#expect(data == body)
		}
	}

	@Test(
		"processResourceDiscoveryResponse rejects a non-200 success status",
		arguments: [201, 202, 203, 204, 206]
	)
	func protectedResourceMetadataRequires200(status: Int) throws {
		let resource = try #require(URL(string: "https://rs.example.com/tenant1"))
		let body = Data(#"{"resource":"https://rs.example.com/tenant1"}"#.utf8)
		let response = HTTPDataResponse.status(.init(code: status), data: body)

		do {
			_ = try OAuth.processResourceDiscoveryResponse(
				expectedResource: resource, response: response)
			Issue.record("expected a throw")
		} catch HTTPResponseError.unsuccessful(let code, let data) {
			#expect(code == status)
			#expect(data == body)
		}
	}

	@Test("discoveryRequest asks for application/json")
	func authorizationServerMetadataAcceptsJSON() async throws {
		let issuer = try #require(URL(string: "https://as.example.com/tenant1"))
		let expected = try #require(
			URL(
				string:
					"https://as.example.com/.well-known/oauth-authorization-server/tenant1"
			)
		)
		let mock = await MockHTTPFetcher()
			.on(expected, method: .get)
			.enqueue(.success(.ok(Self.authServerBody(issuer: issuer.absoluteString))))

		_ = try await OAuth.discoveryRequest(issuer: issuer, fetcher: mock)

		let request = try await mock.firstRequest(for: expected)
		#expect(request.request.headerFields[.accept] == "application/json")
	}

	@Test("resourceDiscoveryRequest asks for application/json")
	func protectedResourceMetadataAcceptsJSON() async throws {
		let resource = try #require(URL(string: "https://rs.example.com/tenant1"))
		let expected = try #require(
			URL(
				string:
					"https://rs.example.com/.well-known/oauth-protected-resource/tenant1"
			)
		)
		let mock = await MockHTTPFetcher()
			.on(expected, method: .get)
			.enqueue(.success(.ok(#"{"resource":"https://rs.example.com/tenant1"}"#)))

		_ = try await OAuth.resourceDiscoveryRequest(resource: resource, fetcher: mock)

		let request = try await mock.firstRequest(for: expected)
		#expect(request.request.headerFields[.accept] == "application/json")
	}

	@Test(
		"discoverAuthorizationServer resolves a relative issuer against its base and matches the absolute issuer"
	)
	func discoverAuthorizationServerRelativeIssuer() async throws {
		let base = try #require(URL(string: "https://as.example.com/"))
		let issuer = try #require(URL(string: "tenant1", relativeTo: base))
		let expected = try #require(
			URL(
				string:
					"https://as.example.com/.well-known/oauth-authorization-server/tenant1"
			)
		)
		let mock = await MockHTTPFetcher()
			.on(expected, method: .get)
			.enqueue(
				.success(
					.ok(
						Self.authServerBody(
							issuer: "https://as.example.com/tenant1"))))

		let metadata = try await OAuth.discoverAuthorizationServer(
			issuer: issuer, fetcher: mock)

		#expect(metadata.issuer == "https://as.example.com/tenant1")
		#expect(await mock.requests(for: expected).count == 1)
	}

	@Test(
		"discoverProtectedResource resolves a relative resource against its base and matches the absolute resource"
	)
	func discoverProtectedResourceRelativeResource() async throws {
		let base = try #require(URL(string: "https://rs.example.com/"))
		let resource = try #require(URL(string: "tenant1", relativeTo: base))
		let expected = try #require(
			URL(
				string:
					"https://rs.example.com/.well-known/oauth-protected-resource/tenant1"
			)
		)
		let mock = await MockHTTPFetcher()
			.on(expected, method: .get)
			.enqueue(.success(.ok(#"{"resource":"https://rs.example.com/tenant1"}"#)))

		let metadata = try await OAuth.discoverProtectedResource(
			resource: resource, fetcher: mock)

		#expect(metadata.resource == "https://rs.example.com/tenant1")
		#expect(await mock.requests(for: expected).count == 1)
	}

	@Test(
		"discoverAuthorizationServer requests an uppercase-scheme https issuer and accepts metadata echoing it"
	)
	func discoverAuthorizationServerUppercaseScheme() async throws {
		let issuer = try #require(URL(string: "HTTPS://as.example.com/tenant1"))
		let expected = try #require(
			URL(
				string:
					"HTTPS://as.example.com/.well-known/oauth-authorization-server/tenant1"
			)
		)
		let mock = await MockHTTPFetcher()
			.on(expected, method: .get)
			.enqueue(
				.success(
					.ok(
						Self.authServerBody(
							issuer: "HTTPS://as.example.com/tenant1"))))

		let metadata = try await OAuth.discoverAuthorizationServer(
			issuer: issuer, fetcher: mock)

		#expect(metadata.issuer == "HTTPS://as.example.com/tenant1")
		#expect(await mock.requests(for: expected).count == 1)
	}

	@Test(
		"discoverAuthorizationServer rejects metadata whose issuer differs from an uppercase-scheme issuer only in scheme case"
	)
	func discoverAuthorizationServerUppercaseSchemeComparesExactly() async throws {
		let issuer = try #require(URL(string: "HTTPS://as.example.com/tenant1"))
		let expected = try #require(
			URL(
				string:
					"HTTPS://as.example.com/.well-known/oauth-authorization-server/tenant1"
			)
		)
		let mock = await MockHTTPFetcher()
			.on(expected, method: .get)
			.enqueue(
				.success(
					.ok(
						Self.authServerBody(
							issuer: "https://as.example.com/tenant1"))))

		do {
			_ = try await OAuth.discoverAuthorizationServer(
				issuer: issuer, fetcher: mock)
			Issue.record("expected a throw")
		} catch OAuth.Errors.discoveredIssuerMismatch(let actual, let wanted) {
			#expect(actual == "https://as.example.com/tenant1")
			#expect(wanted == "HTTPS://as.example.com/tenant1")
		}
	}

	@Test(
		"discoverProtectedResource rejects metadata whose resource differs from an uppercase-scheme resource only in scheme case"
	)
	func discoverProtectedResourceUppercaseSchemeComparesExactly() async throws {
		let resource = try #require(URL(string: "HTTPS://rs.example.com/tenant1"))
		let expected = try #require(
			URL(
				string:
					"HTTPS://rs.example.com/.well-known/oauth-protected-resource/tenant1"
			)
		)
		let mock = await MockHTTPFetcher()
			.on(expected, method: .get)
			.enqueue(.success(.ok(#"{"resource":"https://rs.example.com/tenant1"}"#)))

		do {
			_ = try await OAuth.discoverProtectedResource(
				resource: resource, fetcher: mock)
			Issue.record("expected a throw")
		} catch OAuth.Errors.discoveredResourceMismatch(let actual, let wanted) {
			#expect(actual == "https://rs.example.com/tenant1")
			#expect(wanted == "HTTPS://rs.example.com/tenant1")
		}
	}

	@Test("discoveryRequest refuses a non-https issuer")
	func authorizationServerMetadataInsecureScheme() async throws {
		let issuer = try #require(URL(string: "http://as.example.com"))
		let mock = MockHTTPFetcher()

		await #expect(throws: OAuth.Errors.self) {
			try await OAuth.discoveryRequest(issuer: issuer, fetcher: mock)
		}
	}

	@Test(
		"processDiscoveryResponse rejects issuers that are not identical to the expected issuer",
		arguments: [
			("https://as.example.com/tenant1", "https://attacker.example.com"),
			("https://AS.Example.com:443/tenant1", "https://as.example.com/tenant1"),
			("https://as.example.com/tenant1/", "https://as.example.com/tenant1"),
		]
	)
	func authorizationServerMetadataIssuerMismatch(
		expectedIssuer: String,
		claimedIssuer: String
	) throws {
		let issuer = try #require(URL(string: expectedIssuer))
		let response = HTTPDataResponse.ok(Self.authServerBody(issuer: claimedIssuer))

		#expect(throws: OAuth.Errors.self) {
			try OAuth.processDiscoveryResponse(
				expectedIssuer: issuer, response: response)
		}
	}

	@Test(
		"processResourceDiscoveryResponse rejects a resource that is not identical to the expected resource"
	)
	func protectedResourceMetadataResourceMismatch() throws {
		let resource = try #require(URL(string: "https://rs.example.com/tenant1"))
		let response = HTTPDataResponse.ok(#"{"resource":"https://attacker.example.com"}"#)

		#expect(throws: OAuth.Errors.self) {
			try OAuth.processResourceDiscoveryResponse(
				expectedResource: resource,
				response: response
			)
		}
	}

	@Test("discoverAuthorizationServer requests and validates in one call")
	func discoverAuthorizationServer() async throws {
		let issuer = try #require(URL(string: "https://kc.example.com/realms/myrealm"))
		let expected = try #require(
			URL(
				string:
					"https://kc.example.com/realms/myrealm/.well-known/openid-configuration"
			)
		)

		let mock = await MockHTTPFetcher()
			.on(expected, method: .get)
			.enqueue(
				.success(
					.ok(
						Self.authServerBody(
							issuer: "https://attacker.example.com"))
				)
			)

		await #expect(throws: OAuth.Errors.self) {
			try await OAuth.discoverAuthorizationServer(
				issuer: issuer,
				algorithm: .oidc,
				fetcher: mock
			)
		}
		#expect(await mock.requests(for: expected).count == 1)
	}

	@Test("discoverProtectedResource requests and validates in one call")
	func discoverProtectedResource() async throws {
		let resource = try #require(URL(string: "https://rs.example.com/tenant1"))
		let expected = try #require(
			URL(
				string:
					"https://rs.example.com/.well-known/oauth-protected-resource/tenant1"
			)
		)
		let body = #"{"resource":"https://rs.example.com/tenant1"}"#

		let mock = await MockHTTPFetcher()
			.on(expected, method: .get)
			.enqueue(.success(.ok(body)))

		let metadata = try await OAuth.discoverProtectedResource(
			resource: resource,
			fetcher: mock
		)

		#expect(metadata.resource == "https://rs.example.com/tenant1")
		#expect(await mock.requests(for: expected).count == 1)
	}
}
