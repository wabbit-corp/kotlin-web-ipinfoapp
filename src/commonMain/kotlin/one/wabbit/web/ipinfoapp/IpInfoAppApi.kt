// SPDX-License-Identifier: AGPL-3.0-or-later

@file:OptIn(ExperimentalTime::class)

package one.wabbit.web.ipinfoapp

import io.ktor.client.HttpClient
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.ResponseException
import io.ktor.client.plugins.expectSuccess
import io.ktor.client.plugins.pluginOrNull
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.accept
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds
import kotlin.time.ExperimentalTime
import kotlin.time.Instant
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import one.wabbit.data.ConcurrentHashMap
import one.wabbit.web.common.Etiquette
import one.wabbit.web.common.Timeouts
import one.wabbit.web.common.applyEtiquette
import one.wabbit.web.common.applyTimeouts
import one.wabbit.web.common.responseBodySampleOrNull
import one.wabbit.web.common.retryingIdempotentHttpCall

class BlackboxApi(
    private val http: HttpClient,
    private val cache: Cache = Cache.inMemory(),
    private val config: Config = Config(),
) {
    init {
        check(runCatching { http.pluginOrNull(HttpTimeout) }.getOrNull() != null) {
            "HttpTimeout plugin must be installed on the provided HttpClient."
        }
    }

    data class Config(
        val baseUrl: String = "https://blackbox.ipinfo.app",
        val v1Ttl: Duration = 30.days,
        val v2Ttl: Duration = 1.days,
        val staleWhileError: Duration = 12.hours,
        val etiquette: Etiquette = Etiquette("one.wabbit.web.ipinfoapp/2.0"),
        val requestTimeout: Duration = 4.seconds,
        val connectTimeout: Duration = 2.seconds,
        val socketTimeout: Duration = 6.seconds,
        val preferV2: Boolean = false,
    ) {
        init {
            require(baseUrl.isNotBlank()) { "baseUrl must not be blank" }
            require(v1Ttl >= Duration.ZERO) { "v1Ttl must be non-negative" }
            require(v2Ttl >= Duration.ZERO) { "v2Ttl must be non-negative" }
            require(staleWhileError >= Duration.ZERO) { "staleWhileError must be non-negative" }
        }

        internal fun timeouts(): Timeouts =
            Timeouts(request = requestTimeout, connect = connectTimeout, socket = socketTimeout)
    }

    sealed class V1Verdict {
        data object Yes : V1Verdict()

        data object No : V1Verdict()

        data class Error(val reason: String) : V1Verdict()
    }

    @Serializable
    data class V2Asn(
        val name: String? = null,
        val number: Long? = null,
        val network: String? = null,
        val cidr: Int? = null,
    )

    @Serializable
    data class V2Detection(
        val bogon: Boolean = false,
        val cloud: Boolean = false,
        val hosting: Boolean = false,
        val proxy: Boolean = false,
        val spamhaus: Boolean = false,
        val tor: Boolean = false,
    )

    @Serializable
    data class V2Response(
        val ip: String,
        val error: String? = null,
        val asn: V2Asn? = null,
        val detection: V2Detection? = null,
        val suggestion: String? = null,
    ) {
        fun suggestionEnum(): Suggestion =
            when (suggestion?.lowercase()) {
                "block" -> Suggestion.Block
                "allow" -> Suggestion.Allow
                else -> Suggestion.Unknown
            }

        enum class Suggestion {
            Block,
            Allow,
            Unknown,
        }

        fun isDetected(): Boolean =
            detection?.let {
                it.bogon || it.cloud || it.hosting || it.proxy || it.spamhaus || it.tor
            } ?: false
    }

    interface Cache {
        data class Entry<T>(val value: T, val updatedAt: Instant)

        suspend fun getV1(ip: String): Entry<V1Verdict>?

        suspend fun putV1(ip: String, value: V1Verdict, updatedAt: Instant = Clock.System.now())

        suspend fun getV2(ip: String): Entry<V2Response>?

        suspend fun putV2(ip: String, value: V2Response, updatedAt: Instant = Clock.System.now())

        companion object {
            fun inMemory(): Cache =
                object : Cache {
                    private val v1 = ConcurrentHashMap<String, Entry<V1Verdict>>()
                    private val v2 = ConcurrentHashMap<String, Entry<V2Response>>()

                    override suspend fun getV1(ip: String): Entry<V1Verdict>? = v1[ip]

                    override suspend fun putV1(ip: String, value: V1Verdict, updatedAt: Instant) {
                        v1.put(ip, Entry(value, updatedAt))
                    }

                    override suspend fun getV2(ip: String): Entry<V2Response>? = v2[ip]

                    override suspend fun putV2(ip: String, value: V2Response, updatedAt: Instant) {
                        v2.put(ip, Entry(value, updatedAt))
                    }
                }
        }
    }

    sealed class BlackboxApiError(message: String, cause: Throwable? = null) :
        RuntimeException(message, cause) {
        class Http(val url: String, val status: Int, val bodySample: String?) :
            BlackboxApiError(
                buildString {
                    append("HTTP ")
                    append(status)
                    append(" from ")
                    append(url)
                    if (!bodySample.isNullOrBlank()) {
                        append(", body sample: ")
                        append(bodySample.take(256))
                    }
                }
            )

        class Network(val url: String, cause: Throwable) :
            BlackboxApiError("Network failure talking to $url", cause)

        class Parse(val url: String, val bodySample: String?, cause: Throwable) :
            BlackboxApiError("Failed to parse response from $url", cause)

        class UnexpectedResponse(val url: String, val bodySample: String?) :
            BlackboxApiError("Unexpected response from $url")
    }

    private val json = Json {
        ignoreUnknownKeys = true
        explicitNulls = false
    }
    private val v1Locks = ConcurrentHashMap<String, Mutex>()
    private val v2Locks = ConcurrentHashMap<String, Mutex>()

    private val ipv4Like = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
    private val ipv6Like = Regex("""^[0-9A-Fa-f:%.]+$""")

    private fun looksLikeIp(s: String): Boolean = ipv4Like.matches(s) || ipv6Like.matches(s)

    private fun acquireLock(locks: ConcurrentHashMap<String, Mutex>, key: String): Mutex {
        val mutex = Mutex()
        return locks.putIfAbsent(key, mutex) ?: mutex
    }

    private fun releaseLock(locks: ConcurrentHashMap<String, Mutex>, key: String, mutex: Mutex) {
        locks.remove(key, mutex)
    }

    suspend fun checkV1(ip: String, forceRefresh: Boolean = false): V1Verdict {
        if (!looksLikeIp(ip)) return V1Verdict.Error("invalid_ip_format")

        val now = Clock.System.now()
        cache.getV1(ip)?.let { cached ->
            if (!forceRefresh && (now - cached.updatedAt) < config.v1Ttl) {
                return cached.value
            }
        }

        val lock = acquireLock(v1Locks, ip)
        try {
            return lock.withLock {
                val freshNow = Clock.System.now()
                val cached = cache.getV1(ip)
                if (
                    !forceRefresh && cached != null && (freshNow - cached.updatedAt) < config.v1Ttl
                ) {
                    return@withLock cached.value
                }

                val stale =
                    cached?.takeIf {
                        (freshNow - it.updatedAt) <= (config.v1Ttl + config.staleWhileError)
                    }

                try {
                    val verdict = fetchV1(ip)
                    when (verdict) {
                        is V1Verdict.Yes,
                        is V1Verdict.No -> cache.putV1(ip, verdict)
                        is V1Verdict.Error -> Unit
                    }
                    verdict
                } catch (t: Throwable) {
                    stale?.value ?: V1Verdict.Error(t.toReason())
                }
            }
        } finally {
            releaseLock(v1Locks, ip, lock)
        }
    }

    private suspend fun fetchV1(ip: String): V1Verdict {
        val urls = listOf("${config.baseUrl}/api/v1/$ip", "${config.baseUrl}/lookup/$ip")
        var lastError: BlackboxApiError? = null

        for (url in urls) {
            try {
                val text =
                    getText(url, ContentType.Text.Plain) {
                            header(HttpHeaders.CacheControl, "no-cache")
                        }
                        .trim()

                return when (text.firstOrNull()?.uppercaseChar() ?: 'E') {
                    'Y' -> V1Verdict.Yes
                    'N' -> V1Verdict.No
                    'E' -> throw BlackboxApiError.UnexpectedResponse(url, text.take(2048))
                    else -> throw BlackboxApiError.UnexpectedResponse(url, text.take(2048))
                }
            } catch (e: BlackboxApiError) {
                lastError = e
            }
        }

        throw (lastError
            ?: BlackboxApiError.Network(urls.last(), IllegalStateException("all endpoints failed")))
    }

    suspend fun checkV2(ip: String, forceRefresh: Boolean = false): V2Response? {
        if (!looksLikeIp(ip)) return V2Response(ip = ip, error = "invalid_ip_format")

        val now = Clock.System.now()
        cache.getV2(ip)?.let { cached ->
            if (!forceRefresh && (now - cached.updatedAt) < config.v2Ttl) {
                return cached.value
            }
        }

        val lock = acquireLock(v2Locks, ip)
        try {
            return lock.withLock {
                val freshNow = Clock.System.now()
                val cached = cache.getV2(ip)
                if (
                    !forceRefresh && cached != null && (freshNow - cached.updatedAt) < config.v2Ttl
                ) {
                    return@withLock cached.value
                }

                val stale =
                    cached?.takeIf {
                        (freshNow - it.updatedAt) <= (config.v2Ttl + config.staleWhileError)
                    }

                try {
                    val response = fetchV2(ip)
                    if (response.error == null) {
                        cache.putV2(ip, response)
                    }
                    response
                } catch (t: Throwable) {
                    stale?.value ?: V2Response(ip = ip, error = t.toReason())
                }
            }
        } finally {
            releaseLock(v2Locks, ip, lock)
        }
    }

    private suspend fun fetchV2(ip: String): V2Response {
        val url = "${config.baseUrl}/api/v2/$ip"
        val body = getText(url, ContentType.Application.Json)
        return try {
            json.decodeFromString(V2Response.serializer(), body)
        } catch (t: Throwable) {
            if (t is CancellationException) throw t
            throw BlackboxApiError.Parse(url, body.take(2048), t)
        }
    }

    suspend fun isMalicious(ip: String): Boolean {
        return if (config.preferV2) {
            val v2 = checkV2(ip)
            when {
                v2 == null -> checkV1(ip) is V1Verdict.Yes
                v2.error == null ->
                    v2.isDetected() || (v2.suggestionEnum() == V2Response.Suggestion.Block)
                else -> checkV1(ip) is V1Verdict.Yes
            }
        } else {
            when (checkV1(ip)) {
                is V1Verdict.Yes -> true
                is V1Verdict.No -> false
                is V1Verdict.Error -> false
            }
        }
    }

    suspend fun warm(ip: String, v1: Boolean = true, v2: Boolean = config.preferV2) {
        if (v1) checkV1(ip)
        if (v2) checkV2(ip)
    }

    private suspend fun getText(
        url: String,
        contentType: ContentType,
        customize: HttpRequestBuilder.() -> Unit = {},
    ): String {
        val response =
            try {
                retryingIdempotentHttpCall {
                    http.get(url) {
                        expectSuccess = true
                        applyEtiquette(config.etiquette)
                        applyTimeouts(config.timeouts())
                        accept(contentType)
                        customize()
                    }
                }
            } catch (t: Throwable) {
                throw t.toBlackboxError(url)
            }

        return try {
            response.bodyAsText()
        } catch (t: Throwable) {
            if (t is CancellationException) throw t
            throw BlackboxApiError.Network(url, t)
        }
    }

    private suspend fun Throwable.toBlackboxError(url: String): BlackboxApiError {
        if (this is CancellationException) throw this
        return if (this is ResponseException) {
            BlackboxApiError.Http(url, response.status.value, responseBodySampleOrNull())
        } else if (this is BlackboxApiError) {
            this
        } else {
            BlackboxApiError.Network(url, this)
        }
    }

    private fun Throwable.toReason(): String =
        when (this) {
            is BlackboxApiError.Http -> "http_error:${status}"
            is BlackboxApiError.Parse -> "json_parse_error"
            is BlackboxApiError.UnexpectedResponse -> "unexpected_response"
            is BlackboxApiError.Network ->
                "http_error:${cause?.let { it::class.simpleName } ?: "network"}"
            is CancellationException -> throw this
            else -> "http_error:${this::class.simpleName ?: "unknown"}"
        }
}
