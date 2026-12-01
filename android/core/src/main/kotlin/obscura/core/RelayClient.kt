package obscura.core

import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

sealed class RelayError(message: String) : Exception(message) {
    data object BadURL : RelayError("ongeldige relay-URL")
    data object Unauthorized : RelayError("geen toegang tot de relay")
    data object CodeInUse : RelayError("code is al in gebruik")
    data object UnknownRecipient : RelayError("onbekende ontvanger")
    data object Expired : RelayError("bericht verlopen")
    data object MalformedResponse : RelayError("onleesbaar antwoord van de relay")
    data class Http(val status: Int, val detail: String) : RelayError("relay gaf $status: $detail")
}

data class FetchedMessage(
    val id: String,
    val seq: Int,
    val header: String,
    val blob: String,
    val expiresAt: Long,
)

data class PubkeyResponse(
    val userId: String,
    val pubkey: String,
    val bundle: String,
)

/**
 * Client voor dezelfde relay als de web-app en de iOS-app: `/register`, `/send`,
 * `/fetch`, `/blob`, `/pubkey`, `/signal`. Geen account, geen naam, geen
 * geschiedenis.
 *
 * Bewust blokkerend (`HttpURLConnection`): de app roept dit vanuit
 * `Dispatchers.IO`, zodat dezelfde code ook op de JVM te testen is.
 */
class RelayClient(
    baseURL: String,
    var accessKey: String? = null,
) {
    val baseURL: String = baseURL.trimEnd('/')

    // MARK: - Verzoeken

    private fun request(path: String, method: String = "GET", query: Map<String, String> = emptyMap()): HttpURLConnection {
        val clean = path.removePrefix("/")
        val suffix = if (query.isEmpty()) "" else "?" + query.entries.joinToString("&") { (key, value) ->
            URLEncoder.encode(key, "UTF-8") + "=" + URLEncoder.encode(value, "UTF-8")
        }
        val connection = try {
            URL("$baseURL/$clean$suffix").openConnection() as HttpURLConnection
        } catch (error: Exception) {
            throw RelayError.BadURL
        }
        connection.requestMethod = method
        connection.connectTimeout = 20_000
        connection.readTimeout = 20_000
        accessKey?.let { connection.setRequestProperty("x-access-key", it) }
        return connection
    }

    private fun post(path: String, body: String, extraHeader: Pair<String, String>? = null): String {
        val connection = request(path, method = "POST")
        connection.doOutput = true
        connection.setRequestProperty("content-type", "application/json")
        extraHeader?.let { (name, value) -> connection.setRequestProperty(name, value) }
        try {
            connection.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        } catch (error: IOException) {
            throw RelayError.BadURL
        }
        return perform(connection)
    }

    private fun get(path: String, query: Map<String, String> = emptyMap()): String =
        perform(request(path, query = query))

    private fun perform(connection: HttpURLConnection): String {
        val status = try {
            connection.responseCode
        } catch (error: IOException) {
            throw RelayError.BadURL
        }
        val stream = if (status in 200..299) connection.inputStream else connection.errorStream
        val body = stream?.bufferedReader()?.use { it.readText() } ?: ""
        when {
            status in 200..299 -> return body
            status == 401 -> throw RelayError.Unauthorized
            status == 404 -> {
                val error = Json.parseObject(body)?.get("error") as? String
                if (error == "code is al in gebruik") throw RelayError.CodeInUse
                throw RelayError.Expired
            }
            status == 409 -> throw RelayError.CodeInUse
            else -> {
                val message = Json.parseObject(body)?.get("error") as? String ?: ""
                throw RelayError.Http(status, message)
            }
        }
    }

    // MARK: - Endpoints

    fun register(userId: String, accessKey: String, pubkey: ByteArray, bundleJSON: String) {
        val body = Json.stringify(
            linkedMapOf(
                "userId" to userId,
                "accessKey" to accessKey,
                "pubkey" to Bytes.base64(pubkey),
                "bundle" to bundleJSON,
            )
        )
        // Ook zonder bestaande accessKey insturen: registreren gebeurt vóór we
        // die in de kluis hebben.
        post("/register", body, extraHeader = "x-access-key" to accessKey)
    }

    fun send(to: String, header: Header, blob: ByteArray, ttlMs: Int) {
        if (blob.size != WireFormat.bucket) throw CryptoError.BadCiphertext
        val body = Json.stringify(
            linkedMapOf(
                "to" to to,
                "header" to header.wireString,
                "blob" to Bytes.base64(blob),
                "ttlMs" to ttlMs,
            )
        )
        post("/send", body)
    }

    fun fetch(since: Int): Pair<List<FetchedMessage>, Int> {
        val root = Json.parseObject(get("/fetch", mapOf("since" to since.toString())))
            ?: throw RelayError.MalformedResponse
        val messages = (root["messages"] as? List<*>)?.mapNotNull { entry ->
            val item = entry as? Map<*, *> ?: return@mapNotNull null
            FetchedMessage(
                id = item["id"] as? String ?: return@mapNotNull null,
                seq = item["seq"].asInt() ?: return@mapNotNull null,
                header = item["header"] as? String ?: return@mapNotNull null,
                blob = item["blob"] as? String ?: return@mapNotNull null,
                expiresAt = item["expiresAt"].asLong() ?: 0,
            )
        } ?: throw RelayError.MalformedResponse
        val cursor = root["cursor"].asInt() ?: 0
        return messages to cursor
    }

    fun uploadBlob(to: String, data: ByteArray, ttlMs: Int): String {
        val body = Json.stringify(
            linkedMapOf(
                "to" to to,
                "data" to Bytes.base64(data),
                "ttlMs" to ttlMs,
            )
        )
        val root = Json.parseObject(post("/blob", body)) ?: throw RelayError.MalformedResponse
        return root["id"] as? String ?: throw RelayError.MalformedResponse
    }

    fun downloadBlob(id: String): ByteArray {
        val root = Json.parseObject(get("/blob", mapOf("id" to id)))
            ?: throw RelayError.MalformedResponse
        val base64 = root["data"] as? String ?: throw RelayError.MalformedResponse
        return Bytes.fromBase64(base64) ?: throw RelayError.MalformedResponse
    }

    fun pubkey(userId: String): PubkeyResponse {
        val root = Json.parseObject(get("/pubkey", mapOf("userId" to userId)))
            ?: throw RelayError.MalformedResponse
        return PubkeyResponse(
            userId = root["userId"] as? String ?: throw RelayError.MalformedResponse,
            pubkey = root["pubkey"] as? String ?: throw RelayError.MalformedResponse,
            bundle = root["bundle"] as? String ?: throw RelayError.MalformedResponse,
        )
    }

    fun sendSignal(to: String, data: String, call: Boolean = false, push: Boolean = false, ttlMs: Int = 120_000) {
        val body = Json.stringify(
            linkedMapOf(
                "to" to to,
                "data" to data,
                "ttlMs" to ttlMs,
                "call" to if (call) true else null,
                "push" to if (push) true else null,
            )
        )
        post("/signal", body)
    }

    fun health(): Boolean =
        (Json.parseObject(get("/health"))?.get("ok") as? Boolean) ?: false

    /** Verbindingstest zonder inhoud: alleen kijken of de relay antwoordt. */
    fun reachable(): Boolean = runCatching { health() }.getOrDefault(false)
}
