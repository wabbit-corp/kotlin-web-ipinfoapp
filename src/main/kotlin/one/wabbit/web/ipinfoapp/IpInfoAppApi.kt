@file:OptIn(ExperimentalTime::class)

package one.wabbit.web.ipinfoapp

import io.ktor.client.HttpClient
import io.ktor.client.plugins.pluginOrNull
import io.ktor.client.request.accept
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.bodyAsText
import io.ktor.client.plugins.expectSuccess
import io.ktor.client.plugins.timeout
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant
import java.util.concurrent.ConcurrentHashMap
import kotlin.time.ExperimentalTime

/**
 * Blackbox IP Reputation API client (v1 + v2).
 *
 *  - v1: free, returns 'Y' | 'N' | 'E'
 *  - v2: paid, JSON details + "suggestion"
 *
 * Caching:
 *  - You can supply any Cache implementation (in-memory default included).
 *  - TTL defaults match Blackbox's documented cache windows (v1=30d, v2=1d).
 *  - Stale-while-error lets you serve stale on transient failures.
 *
 * Concurrency:
 *  - Per-IP single-flight ensures we don't stampede the API.
 */
class BlackboxApi(
    private val http: HttpClient,
    private val cache: Cache = Cache.inMemory(),
    private val config: Config = Config()
) {
    init {
        // Make sure HttpTimeout is installed so our per-request timeouts work.
        check(runCatching { http.pluginOrNull(io.ktor.client.plugins.HttpTimeout) }.getOrNull() != null) {
            "HttpTimeout plugin must be installed on the provided HttpClient."
        }
    }

    data class Config(
        val baseUrl: String = "https://blackbox.ipinfo.app",
        val v1Ttl: Duration = 30.days,
        val v2Ttl: Duration = 1.days,
        val staleWhileError: Duration = 12.hours,

        // per-request timeouts
        val requestTimeout: Duration = 4.seconds,
        val connectTimeout: Duration = 2.seconds,
        val socketTimeout: Duration = 6.seconds,

        // decide how high-level helpers behave
        val preferV2: Boolean = false
    )

    // ----- Public model -----

    sealed class V1Verdict {
        data object Yes : V1Verdict()       // 'Y'
        data object No : V1Verdict()        // 'N'
        data class Error(val reason: String) : V1Verdict() // 'E' or failure
    }

    @Serializable
    data class V2Asn(
        val name: String? = null,
        val number: Long? = null,
        val network: String? = null,
        val cidr: Int? = null
    )

    @Serializable
    data class V2Detection(
        val bogon: Boolean = false,
        val cloud: Boolean = false,
        val hosting: Boolean = false,
        val proxy: Boolean = false,
        val spamhaus: Boolean = false,
        val tor: Boolean = false
    )

    @Serializable
    data class V2Response(
        val ip: String,
        val error: String? = null,
        val asn: V2Asn? = null,
        val detection: V2Detection? = null,
        val suggestion: String? = null // "block" | "allow"
    ) {
        fun suggestionEnum(): Suggestion = when (suggestion?.lowercase()) {
            "block" -> Suggestion.Block
            "allow" -> Suggestion.Allow
            else -> Suggestion.Unknown
        }
        enum class Suggestion { Block, Allow, Unknown }

        /** Convenience: true if any detection flag is true (matches server's "block" logic). */
        fun isDetected(): Boolean = detection?.let {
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
            fun inMemory(): Cache = object : Cache {
                private val v1 = ConcurrentHashMap<String, Entry<V1Verdict>>()
                private val v2 = ConcurrentHashMap<String, Entry<V2Response>>()
                override suspend fun getV1(ip: String) = v1[ip]
                override suspend fun putV1(ip: String, value: V1Verdict, updatedAt: Instant) {
                    v1[ip] = Entry(value, updatedAt)
                }
                override suspend fun getV2(ip: String) = v2[ip]
                override suspend fun putV2(ip: String, value: V2Response, updatedAt: Instant) {
                    v2[ip] = Entry(value, updatedAt)
                }
            }
        }
    }

    // ----- Implementation -----

    private val json = Json { ignoreUnknownKeys = true }
    private val v1Locks = ConcurrentHashMap<String, Mutex>()
    private val v2Locks = ConcurrentHashMap<String, Mutex>()

    private val IPV4_LIKE = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
    // permissive: hex, colons, dots (v4-mapped), '%' (zone ids)
    private val IPV6_LIKE = Regex("""^[0-9A-Fa-f:%.]+$""")
    private fun looksLikeIp(s: String) = IPV4_LIKE.matches(s) || IPV6_LIKE.matches(s)

    // ---- v1 ----

    /**
     * Blackbox v1: returns Y|N|E. We ONLY treat 'Y' as positive.
     * Errors are NOT cached (to avoid pinning transient failures).
     */
    suspend fun checkV1(ip: String, forceRefresh: Boolean = false): V1Verdict {
        if (!looksLikeIp(ip)) return V1Verdict.Error("invalid_ip_format")
        val now = Clock.System.now()
        val cached = cache.getV1(ip)

        if (!forceRefresh && cached != null && (now - cached.updatedAt) < config.v1Ttl) {
            return cached.value
        }

        val lock = v1Locks.computeIfAbsent(ip) { Mutex() }
        return lock.withLock {
            val freshNow = Clock.System.now()
            val cached2 = cache.getV1(ip)
            if (!forceRefresh && cached2 != null && (freshNow - cached2.updatedAt) < config.v1Ttl) {
                return@withLock cached2.value
            }

            val prior = cached2
            try {
                val verdict = fetchV1(ip)
                // Only cache decisive answers
                when (verdict) {
                    is V1Verdict.Yes, is V1Verdict.No -> cache.putV1(ip, verdict)
                    is V1Verdict.Error -> { /* do not cache */ }
                }
                verdict
            } catch (t: Throwable) {
                // Stale-while-error: serve stale if within extension window
                if (prior != null && (freshNow - prior.updatedAt) <= (config.v1Ttl + config.staleWhileError)) {
                    prior.value
                } else {
                    V1Verdict.Error("http_error:${t::class.simpleName}")
                }
            } finally {
                v1Locks.remove(ip, lock)
            }
        }
    }

    private suspend fun fetchV1(ip: String): V1Verdict {
        // Prefer /api/v1/{ip}, fall back to /lookup/{ip}
        val urls = listOf(
            "${config.baseUrl}/api/v1/$ip",
            "${config.baseUrl}/lookup/$ip"
        )
        var lastError: Throwable? = null

        for (u in urls) {
            try {
                val text = http.get(u) {
                    expectSuccess = true
                    accept(ContentType.Text.Plain)
                    // no reason to send validators here; service caches its own data
                    header(HttpHeaders.CacheControl, "no-cache")
                    timeout {
                        requestTimeoutMillis = config.requestTimeout.inWholeMilliseconds
                        connectTimeoutMillis = config.connectTimeout.inWholeMilliseconds
                        socketTimeoutMillis = config.socketTimeout.inWholeMilliseconds
                    }
                }.bodyAsText().trim()

                val c = text.firstOrNull()?.uppercaseChar() ?: 'E'
                return when (c) {
                    'Y' -> V1Verdict.Yes
                    'N' -> V1Verdict.No
                    'E' -> V1Verdict.Error("server_error")
                    else -> V1Verdict.Error("unexpected_response:$text")
                }
            } catch (t: Throwable) {
                lastError = t
            }
        }
        return V1Verdict.Error("http_error:${lastError?.let { it::class.simpleName } ?: "unknown"}")
    }

    // ---- v2 ----

    /**
     * Blackbox v2: detailed JSON. Cached for 1 day by default.
     * Returns the last good payload on transient failures if within stale-while-error.
     */
    suspend fun checkV2(ip: String, forceRefresh: Boolean = false): V2Response? {
        if (!looksLikeIp(ip)) return V2Response(ip = ip, error = "invalid_ip_format")
        val now = Clock.System.now()
        val cached = cache.getV2(ip)

        if (!forceRefresh && cached != null && (now - cached.updatedAt) < config.v2Ttl) {
            return cached.value
        }

        val lock = v2Locks.computeIfAbsent(ip) { Mutex() }
        return lock.withLock {
            val freshNow = Clock.System.now()
            val cached2 = cache.getV2(ip)
            if (!forceRefresh && cached2 != null && (freshNow - cached2.updatedAt) < config.v2Ttl) {
                return@withLock cached2.value
            }

            val prior = cached2
            try {
                val v2 = fetchV2(ip)
                if (v2 != null && v2.error == null) {
                    cache.putV2(ip, v2)
                }
                v2 ?: prior?.value // fall back to stale if fetch returned null (e.g., 401)
            } catch (t: Throwable) {
                // Stale-while-error
                if (prior != null && (freshNow - prior.updatedAt) <= (config.v2Ttl + config.staleWhileError)) {
                    prior.value
                } else {
                    V2Response(ip = ip, error = "http_error:${t::class.simpleName}")
                }
            } finally {
                v2Locks.remove(ip, lock)
            }
        }
    }

    private suspend fun fetchV2(ip: String): V2Response? {
        val url = "${config.baseUrl}/api/v2/$ip"
        val txt = http.get(url) {
            expectSuccess = true
            accept(ContentType.Application.Json)
            timeout {
                requestTimeoutMillis = config.requestTimeout.inWholeMilliseconds
                connectTimeoutMillis = config.connectTimeout.inWholeMilliseconds
                socketTimeoutMillis = config.socketTimeout.inWholeMilliseconds
            }
        }.bodyAsText()

        return runCatching { json.decodeFromString(V2Response.serializer(), txt) }
            .getOrElse { V2Response(ip = ip, error = "json_parse_error") }
    }

    // ---- High-level helpers ----

    /**
     * Decides "malicious?" quickly:
     *  - If preferV2=true: try v2, fall back to v1.
     *  - Else: v1 only.
     *
     * IMPORTANT: v1 follows strict 'Y' only. We don't play "not N" roulette.
     */
    suspend fun isMalicious(ip: String): Boolean {
        return if (config.preferV2) {
            val v2 = checkV2(ip)
            when {
                v2 == null -> (checkV1(ip) is V1Verdict.Yes)
                v2.error == null -> v2.isDetected() || (v2.suggestionEnum() == V2Response.Suggestion.Block)
                else -> (checkV1(ip) is V1Verdict.Yes)
            }
        } else {
            when (checkV1(ip)) {
                is V1Verdict.Yes -> true
                is V1Verdict.No -> false
                is V1Verdict.Error -> false // explicit: errors are NOT positives
            }
        }
    }

    /** Pre-warm cache for an IP (v1 and/or v2). */
    suspend fun warm(ip: String, v1: Boolean = true, v2: Boolean = config.preferV2) {
        if (v1) checkV1(ip)
        if (v2) checkV2(ip)
    }
}
