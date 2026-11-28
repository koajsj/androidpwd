package com.offlinevault.utils

import com.offlinevault.data.backup.CsvUtils
import java.util.Locale

object ImportFormatDetector {
    enum class Kind { EMPTY, TOO_LARGE, CSV, JSON }

    fun inspect(sourceName: String, content: String): Kind = when {
        content.isBlank() -> Kind.EMPTY
        !FileIo.isTextWithinImportLimit(content) -> Kind.TOO_LARGE
        looksLikeCsv(sourceName, content) -> Kind.CSV
        else -> Kind.JSON
    }

    private fun looksLikeCsv(sourceName: String, content: String): Boolean {
        if (sourceName.endsWith(".csv", ignoreCase = true)) return true

        val start = content.indexOfFirst { it != '\uFEFF' && !it.isWhitespace() }
        if (start < 0 || content[start] == '{' || content[start] == '[') return false

        var end = start
        while (end < content.length && content[end] !in "\r\n") {
            if (content[end] == ',') return true
            end++
        }
        if (end - start > 64) return false
        return content.substring(start, end).trim().removeSurrounding("\"")
            .lowercase(Locale.ROOT).replace(' ', '_').replace('-', '_') in CsvUtils.passwordHeaders
    }
}
