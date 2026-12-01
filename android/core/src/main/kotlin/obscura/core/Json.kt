package obscura.core

/**
 * Een piepklein JSON-lezer/schrijver. De kluis, de sessies en de relay praten
 * JSON; we willen daarvoor geen dependency meeslepen in de kern.
 */
object Json {
    fun parse(text: String): Any? {
        val reader = Reader(text)
        val value = reader.value()
        reader.skipWhitespace()
        if (!reader.done()) throw IllegalArgumentException("overtollige tekst in JSON")
        return value
    }

    fun parseObject(text: String): Map<String, Any?>? = parse(text) as? Map<String, Any?>

    fun stringify(value: Any?): String = buildString { write(value, this) }

    val emptyObject: Map<String, Any?> get() = emptyMap()

    private fun write(value: Any?, out: StringBuilder) {
        when (value) {
            null -> out.append("null")
            is String -> quote(value, out)
            is Boolean -> out.append(value.toString())
            is Int, is Long, is Short, is Byte -> out.append(value.toString())
            is Double -> out.append(if (value.isFinite()) value.toString() else "null")
            is Float -> out.append(if (value.isFinite()) value.toString() else "null")
            is Number -> out.append(value.toString())
            is Map<*, *> -> {
                out.append('{')
                value.entries.forEachIndexed { index, entry ->
                    if (index > 0) out.append(',')
                    quote(entry.key.toString(), out)
                    out.append(':')
                    write(entry.value, out)
                }
                out.append('}')
            }
            is List<*> -> {
                out.append('[')
                value.forEachIndexed { index, item ->
                    if (index > 0) out.append(',')
                    write(item, out)
                }
                out.append(']')
            }
            is ByteArray -> quote(Bytes.base64(value), out)
            else -> quote(value.toString(), out)
        }
    }

    private fun quote(text: String, out: StringBuilder) {
        out.append('"')
        for (character in text) {
            when (character) {
                '"' -> out.append("\\\"")
                '\\' -> out.append("\\\\")
                '\n' -> out.append("\\n")
                '\r' -> out.append("\\r")
                '\t' -> out.append("\\t")
                else -> if (character < ' ') {
                    out.append(String.format("\\u%04x", character.code))
                } else {
                    out.append(character)
                }
            }
        }
        out.append('"')
    }

    private class Reader(private val text: String) {
        private var index = 0

        fun done(): Boolean = index >= text.length

        fun skipWhitespace() {
            while (index < text.length && text[index].isWhitespace()) index++
        }

        fun value(): Any? {
            skipWhitespace()
            if (done()) throw IllegalArgumentException("onverwacht einde van JSON")
            return when (val character = text[index]) {
                '{' -> objectValue()
                '[' -> arrayValue()
                '"' -> stringValue()
                't' -> literal("true", true)
                'f' -> literal("false", false)
                'n' -> literal("null", null)
                else -> if (character == '-' || character.isDigit()) numberValue()
                else throw IllegalArgumentException("onverwacht teken in JSON: $character")
            }
        }

        private fun literal(word: String, result: Any?): Any? {
            if (!text.startsWith(word, index)) throw IllegalArgumentException("onbekend literal")
            index += word.length
            return result
        }

        private fun objectValue(): Map<String, Any?> {
            index++ // {
            val out = LinkedHashMap<String, Any?>()
            skipWhitespace()
            if (!done() && text[index] == '}') {
                index++
                return out
            }
            while (true) {
                skipWhitespace()
                if (done() || text[index] != '"') throw IllegalArgumentException("sleutel verwacht")
                val key = stringValue()
                skipWhitespace()
                if (done() || text[index] != ':') throw IllegalArgumentException("dubbele punt verwacht")
                index++
                out[key] = value()
                skipWhitespace()
                if (done()) throw IllegalArgumentException("einde van object verwacht")
                when (text[index]) {
                    ',' -> index++
                    '}' -> {
                        index++
                        return out
                    }
                    else -> throw IllegalArgumentException("komma of accolade verwacht")
                }
            }
        }

        private fun arrayValue(): List<Any?> {
            index++ // [
            val out = ArrayList<Any?>()
            skipWhitespace()
            if (!done() && text[index] == ']') {
                index++
                return out
            }
            while (true) {
                out.add(value())
                skipWhitespace()
                if (done()) throw IllegalArgumentException("einde van lijst verwacht")
                when (text[index]) {
                    ',' -> index++
                    ']' -> {
                        index++
                        return out
                    }
                    else -> throw IllegalArgumentException("komma of blokhaak verwacht")
                }
            }
        }

        private fun stringValue(): String {
            index++ // "
            val out = StringBuilder()
            while (true) {
                if (done()) throw IllegalArgumentException("tekenreeks niet afgesloten")
                val character = text[index++]
                when (character) {
                    '"' -> return out.toString()
                    '\\' -> {
                        if (done()) throw IllegalArgumentException("escape niet afgesloten")
                        when (val escaped = text[index++]) {
                            '"' -> out.append('"')
                            '\\' -> out.append('\\')
                            '/' -> out.append('/')
                            'b' -> out.append('\b')
                            'f' -> out.append('\u000c')
                            'n' -> out.append('\n')
                            'r' -> out.append('\r')
                            't' -> out.append('\t')
                            'u' -> {
                                if (index + 4 > text.length) throw IllegalArgumentException("korte unicode-escape")
                                out.append(text.substring(index, index + 4).toInt(16).toChar())
                                index += 4
                            }
                            else -> throw IllegalArgumentException("onbekende escape: $escaped")
                        }
                    }
                    else -> out.append(character)
                }
            }
        }

        private fun numberValue(): Any {
            val start = index
            if (text[index] == '-') index++
            while (index < text.length && (text[index].isDigit() || text[index] == '.' ||
                    text[index] == 'e' || text[index] == 'E' || text[index] == '+' || text[index] == '-')
            ) index++
            val raw = text.substring(start, index)
            if (!raw.contains('.') && !raw.contains('e') && !raw.contains('E')) {
                raw.toLongOrNull()?.let { value ->
                    return if (value in Int.MIN_VALUE..Int.MAX_VALUE) value.toInt() else value
                }
            }
            return raw.toDoubleOrNull() ?: throw IllegalArgumentException("ongeldig getal: $raw")
        }
    }
}

/** Getal als Int, ook als de lezer een Long teruggaf. */
fun Any?.asLong(): Long? = when (this) {
    is Long -> this
    is Int -> this.toLong()
    is Double -> toLong()
    is Number -> toLong()
    else -> null
}

fun Any?.asInt(): Int? = asLong()?.toInt()
