package io.tenova.swt3

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

/** Swt3.VERSION reported 0.1.1 through 8.4.0. It must match the build version. */
class VersionTest {
    @Test
    fun `VERSION matches the Gradle project version`() {
        val projectVersion = System.getProperty("swt3.projectVersion")
        assertNotNull(projectVersion, "swt3.projectVersion is set by the Gradle test task")
        assertEquals(projectVersion, Swt3.VERSION)
    }
}
