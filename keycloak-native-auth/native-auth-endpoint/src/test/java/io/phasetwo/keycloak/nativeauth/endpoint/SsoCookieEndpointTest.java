package io.phasetwo.keycloak.nativeauth.endpoint;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class SsoCookieEndpointTest {

  /** The redirect URI's origin as a browser serializes it in the {@code Origin} header (RFC 6454). */
  @Test
  void originOfARedirectUri() {
    assertEquals("http://localhost:5173", SsoCookieEndpoint.origin("http://localhost:5173/callback.html"));
    assertEquals("https://app.example.com", SsoCookieEndpoint.origin("https://App.Example.com:443/cb?x=1#f"));
    assertEquals("https://app.example.com:8443", SsoCookieEndpoint.origin("https://app.example.com:8443/cb"));
    assertEquals("http://app.example.com", SsoCookieEndpoint.origin("http://app.example.com:80/"));
  }
}
