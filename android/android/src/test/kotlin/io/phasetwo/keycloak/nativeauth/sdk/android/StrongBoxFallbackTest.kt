package io.phasetwo.keycloak.nativeauth.sdk.android

import android.security.keystore.StrongBoxUnavailableException
import java.security.ProviderException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Test

class StrongBoxFallbackTest {
  private val attempts = mutableListOf<Boolean>()

  private fun create(hasStrongBox: Boolean, strongBoxFailure: Exception? = null, teeFailure: Exception? = null): String =
    withStrongBoxFallback(hasStrongBox) { strongBox ->
      attempts += strongBox
      (if (strongBox) strongBoxFailure else teeFailure)?.let { throw it }
      if (strongBox) "strongbox" else "tee"
    }

  @Test
  fun usesStrongBoxWhenItWorks() {
    assertEquals("strongbox", create(hasStrongBox = true))
    assertEquals(listOf(true), attempts)
  }

  @Test
  fun skipsStrongBoxWhenTheDeviceHasNone() {
    assertEquals("tee", create(hasStrongBox = false))
    assertEquals(listOf(false), attempts)
  }

  @Test
  fun fallsBackToTheTeeWhenStrongBoxIsUnavailable() {
    assertEquals("tee", create(hasStrongBox = true, strongBoxFailure = StrongBoxUnavailableException()))
    assertEquals(listOf(true, false), attempts)
  }

  @Test
  fun fallsBackToTheTeeOnAPlainProviderException() {
    assertEquals("tee", create(hasStrongBox = true, strongBoxFailure = ProviderException("Keystore key generation failed")))
    assertEquals(listOf(true, false), attempts)
  }

  @Test
  fun throwsTheTeeFailureWithTheStrongBoxFailureSuppressed() {
    val strongBox = ProviderException("strongbox")
    val tee = ProviderException("tee")
    val thrown = assertThrows(ProviderException::class.java) { create(true, strongBox, tee) }
    assertSame(tee, thrown)
    assertEquals(listOf<Throwable>(strongBox), thrown.suppressed.toList())
  }

  @Test
  fun doesNotHideOtherFailures() {
    assertThrows(IllegalStateException::class.java) { create(true, IllegalStateException("bug")) }
    assertEquals(listOf(true), attempts)
  }
}
