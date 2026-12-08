package io.github.majuss.multiscan.core.protocols

import io.github.majuss.multiscan.core.net.IPv4
import io.github.majuss.multiscan.core.BlockingIo
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509TrustManager

/** Small HTTP(S) client for device dashboards: any certificate, few redirects, head of body only. */
object HttpProbe {
    data class Response(val status: Int, val headers: Map<String, String>, val body: String)

    /** Device web UIs use self-signed certificates; we only read names, never send data. */
    internal object TrustAll : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    internal val trustAllFactory: SSLSocketFactory by lazy {
        SSLContext.getInstance("TLS").apply { init(null, arrayOf(TrustAll), SecureRandom()) }.socketFactory
    }

    suspend fun fetch(
        url: String,
        method: String = "GET",
        timeoutMs: Int,
        maxBytes: Int,
        maxRedirects: Int,
        body: ByteArray? = null,
        headers: Map<String, String> = emptyMap(),
    ): Response? =
        withContext(BlockingIo) {
            var current = url
            repeat(maxRedirects + 1) {
                val connection = runCatching { URL(current).openConnection() as HttpURLConnection }.getOrNull() ?: return@withContext null
                try {
                    (connection as? HttpsURLConnection)?.apply {
                        sslSocketFactory = trustAllFactory
                        setHostnameVerifier { _, _ -> true }
                    }
                    connection.instanceFollowRedirects = false
                    connection.connectTimeout = timeoutMs
                    connection.readTimeout = timeoutMs
                    connection.requestMethod = method
                    connection.setRequestProperty("Accept-Encoding", "identity")
                    connection.setRequestProperty("User-Agent", "MultiScan")
                    headers.forEach(connection::setRequestProperty)
                    if (body != null) {
                        connection.doOutput = true
                        connection.outputStream.use { it.write(body) }
                    }
                    val status = connection.responseCode
                    val headers = connection.headerFields.filterKeys { it != null }.mapKeys { it.key.lowercase() }
                        .mapValues { it.value.firstOrNull().orEmpty() }
                    val location = headers["location"]
                    if (status in 300..399 && location != null && it < maxRedirects) {
                        current = URI(current).resolve(location).toString()
                        return@repeat
                    }
                    val body = if (method == "HEAD") "" else runCatching {
                        (if (status >= 400) connection.errorStream else connection.inputStream)?.use { stream ->
                            val buffer = ByteArray(maxBytes.coerceAtLeast(1))
                            var total = 0
                            while (total < maxBytes) {
                                val read = stream.read(buffer, total, maxBytes - total)
                                if (read <= 0) break
                                total += read
                            }
                            String(buffer, 0, total, Charsets.UTF_8)
                        }.orEmpty()
                    }.getOrDefault("")
                    return@withContext Response(status, headers, body)
                } catch (_: Exception) {
                    return@withContext null
                } finally {
                    connection.disconnect()
                }
            }
            null
        }

    /** `<title>` of the device web UI (http first, then https, then common paths). */
    suspend fun title(ip: IPv4, includeFallbacks: Boolean, timeoutMs: Int): String? {
        val paths = listOf("/") + if (includeFallbacks) listOf("/login", "/login.html", "/index.html", "/index.htm", "/main.html") else emptyList()
        for (path in paths) for (scheme in listOf("http", "https")) {
            val response = fetch("$scheme://$ip$path", timeoutMs = timeoutMs, maxBytes = 12_000, maxRedirects = 2) ?: continue
            HtmlNames.title(response.body)?.let { return it }
        }
        return null
    }

    /** Server header, auth realm, vendor headers, redirect host and page titles. */
    suspend fun hints(ip: IPv4, timeoutMs: Int): Set<String> {
        val names = LinkedHashSet<String>()
        for (scheme in listOf("http", "https")) {
            val url = "$scheme://$ip/"
            var response = fetch(url, "HEAD", timeoutMs, 0, 0)
            val usedGet = response == null
            if (usedGet) response = fetch(url, timeoutMs = timeoutMs, maxBytes = 8000, maxRedirects = 0)
            response ?: continue
            names += HtmlNames.headerNames(response.headers)
            response.headers["location"]?.let { runCatching { URI(it).host }.getOrNull() }?.takeIf(String::isNotEmpty)?.let(names::add)
            if (usedGet) names += HtmlNames.htmlNames(response.body)
        }
        return names
    }

    suspend fun hintsFromUrl(url: String, timeoutMs: Int): Set<String> {
        val response = fetch(url, timeoutMs = timeoutMs, maxBytes = 8000, maxRedirects = 2) ?: return emptySet()
        return HtmlNames.headerNames(response.headers) + HtmlNames.htmlNames(response.body)
    }
}

/** Name extraction from device web interfaces. */
object HtmlNames {
    private val title = Regex("<title[^>]*>([^<]{1,120})</title>", RegexOption.IGNORE_CASE)
    private val jsTitle = Regex("""document\.title\s*=\s*['"]([^'"]{1,120})['"]""", RegexOption.IGNORE_CASE)
    private val metaNameFirst = Regex(
        """<meta[^>]+(?:name|property)=['"](?:application-name|apple-mobile-web-app-title|og:site_name)['"][^>]+content=['"]([^'"]{1,120})['"]""",
        RegexOption.IGNORE_CASE,
    )
    private val metaContentFirst = Regex(
        """<meta[^>]+content=['"]([^'"]{1,120})['"][^>]+(?:name|property)=['"](?:application-name|apple-mobile-web-app-title|og:site_name)['"]""",
        RegexOption.IGNORE_CASE,
    )

    fun title(body: String): String? =
        listOf(title, jsTitle).firstNotNullOfOrNull { it.find(body)?.groupValues?.get(1)?.trim()?.takeIf(String::isNotEmpty)?.let(::decode) }

    fun htmlNames(body: String): Set<String> {
        val names = LinkedHashSet<String>()
        title(body)?.let(names::add)
        for (regex in listOf(metaNameFirst, metaContentFirst)) {
            regex.findAll(body).forEach { m -> m.groupValues[1].trim().takeIf(String::isNotEmpty)?.let { names += decode(it) } }
        }
        return names
    }

    fun headerNames(headers: Map<String, String>): Set<String> {
        val names = LinkedHashSet<String>()
        headers["server"]?.takeIf(String::isNotEmpty)?.let(names::add)
        headers["www-authenticate"]?.substringAfter("realm=\"", "")?.substringBefore('"')?.takeIf(String::isNotEmpty)?.let(names::add)
        for (key in listOf("x-device-name", "x-hostname", "x-router-name", "x-model-name", "x-serial-number")) {
            headers[key]?.takeIf(String::isNotEmpty)?.let(names::add)
        }
        return names
    }

    private fun decode(text: String) = text.replace("&amp;", "&").replace("&quot;", "\"").replace("&#39;", "'")
        .replace("&lt;", "<").replace("&gt;", ">")
}
