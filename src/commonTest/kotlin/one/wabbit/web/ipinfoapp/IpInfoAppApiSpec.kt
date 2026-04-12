// SPDX-License-Identifier: LicenseRef-Wabbit-Public-Test-License-1.1

@file:OptIn(ExperimentalTime::class)

package one.wabbit.web.ipinfoapp

import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.MockRequestHandleScope
import io.ktor.client.engine.mock.respond
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.time.Clock
import kotlin.time.Duration.Companion.ZERO
import kotlin.time.Duration.Companion.days
import kotlin.time.ExperimentalTime
import kotlinx.coroutines.test.runTest

class IpInfoAppApiSpec {
    @Test
    fun `checkV1 caches decisive answer`() = runTest {
        var attempts = 0
        val api =
            BlackboxApi(
                http =
                    testClient { request ->
                        attempts += 1
                        assertEquals("/api/v1/8.8.8.8", request.url.encodedPath)

                        respond(
                            content = "Y",
                            status = HttpStatusCode.OK,
                            headers =
                                headersOf(
                                    HttpHeaders.ContentType,
                                    ContentType.Text.Plain.toString(),
                                ),
                        )
                    }
            )

        val first = api.checkV1("8.8.8.8")
        val second = api.checkV1("8.8.8.8")

        assertIs<BlackboxApi.V1Verdict.Yes>(first)
        assertIs<BlackboxApi.V1Verdict.Yes>(second)
        assertEquals(1, attempts)
    }

    @Test
    fun `checkV1 serves stale cache on refresh failure`() = runTest {
        val cache = BlackboxApi.Cache.inMemory()
        cache.putV1("8.8.8.8", BlackboxApi.V1Verdict.Yes, updatedAt = Clock.System.now())

        val api =
            BlackboxApi(
                http = testClient { _ -> error("simulated upstream failure") },
                cache = cache,
                config = BlackboxApi.Config(v1Ttl = ZERO, staleWhileError = 1.days),
            )

        val result = api.checkV1("8.8.8.8")

        assertIs<BlackboxApi.V1Verdict.Yes>(result)
    }

    @Test
    fun `checkV2 serves stale cache on refresh failure`() = runTest {
        val cache = BlackboxApi.Cache.inMemory()
        val cached =
            BlackboxApi.V2Response(
                ip = "8.8.8.8",
                detection = BlackboxApi.V2Detection(proxy = true),
                suggestion = "block",
            )
        cache.putV2("8.8.8.8", cached, updatedAt = Clock.System.now())

        val api =
            BlackboxApi(
                http = testClient { _ -> error("simulated upstream failure") },
                cache = cache,
                config = BlackboxApi.Config(v2Ttl = ZERO, staleWhileError = 1.days),
            )

        val result = api.checkV2("8.8.8.8")

        assertEquals(cached, result)
        assertEquals(true, result?.isDetected())
        assertEquals(BlackboxApi.V2Response.Suggestion.Block, result?.suggestionEnum())
    }

    @Test
    fun `checkV2 parses payload when request succeeds`() = runTest {
        val api =
            BlackboxApi(
                http =
                    testClient { request ->
                        assertEquals("/api/v2/1.1.1.1", request.url.encodedPath)

                        respond(
                            content =
                                """
                                {
                                  "ip": "1.1.1.1",
                                  "suggestion": "allow",
                                  "detection": {
                                    "bogon": false,
                                    "cloud": false,
                                    "hosting": false,
                                    "proxy": false,
                                    "spamhaus": false,
                                    "tor": false
                                  },
                                  "future_field": "ignored"
                                }
                                """
                                    .trimIndent(),
                            status = HttpStatusCode.OK,
                            headers =
                                headersOf(
                                    HttpHeaders.ContentType,
                                    ContentType.Application.Json.toString(),
                                ),
                        )
                    }
            )

        val result = api.checkV2("1.1.1.1")

        assertEquals("1.1.1.1", result?.ip)
        assertEquals(BlackboxApi.V2Response.Suggestion.Allow, result?.suggestionEnum())
        assertEquals(false, result?.isDetected())
    }

    private fun testClient(
        handler: suspend MockRequestHandleScope.(HttpRequestData) -> HttpResponseData
    ): HttpClient = HttpClient(MockEngine(handler)) { install(HttpTimeout) }
}
