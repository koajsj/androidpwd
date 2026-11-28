package com.offlinevault.data.backup

import com.offlinevault.utils.ImportFormatDetector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class CsvUtilsTest {
    @Test fun classifiesSingleColumnCsvWithoutFilenameExtension() {
        assertEquals(ImportFormatDetector.Kind.CSV,
            ImportFormatDetector.inspect("", "\uFEFF\"密码\"\nsynthetic-secret "))
        assertEquals(ImportFormatDetector.Kind.JSON,
            ImportFormatDetector.inspect("", "{\"encrypted\":true,\"version\":2}"))
    }

    @Test fun escapesFormulaCells() {
        assertEquals("'=SUM(A1:A2)", CsvUtils.escape("=SUM(A1:A2)"))
        assertEquals("'+secret", CsvUtils.escape("+secret"))
        assertEquals("'  =SUM(A1:A2)", CsvUtils.escape("  =SUM(A1:A2)"))
        assertEquals("'\t@danger", CsvUtils.escape("\t@danger"))
    }

    @Test fun rejectsUnterminatedQuotedField() {
        assertThrows(IllegalArgumentException::class.java) {
            CsvUtils.parse("name,password\n\"broken,value")
        }
    }

    @Test fun rejectsQuotesInUnquotedFieldsAndCharactersAfterClosingQuote() {
        assertThrows(IllegalArgumentException::class.java) {
            CsvUtils.parse("name,password\nbad\"value,secret")
        }
        assertThrows(IllegalArgumentException::class.java) {
            CsvUtils.parse("name,password\n\"closed\"junk,secret")
        }
    }

    @Test fun parsesQuotedMultilineFieldsEscapedQuotesAndBothLineEndings() {
        assertEquals(listOf(listOf("name", "note"), listOf("示例", "第一行\n第二行")),
            CsvUtils.parse("name,note\n\"示例\",\"第一行\n第二行\"\n"))
        val rows = CsvUtils.parse("name,note,empty\r\n\"示\"\"例\",\"a\r\nb\",\r\n")

        assertEquals(listOf("name", "note", "empty"), rows[0])
        assertEquals(listOf("示\"例", "a\r\nb", ""), rows[1])
    }

    @Test fun quotedCredentialNewlinesSurviveCsvRoundTrip() {
        val credentials = listOf("a\rb", "c\r\nd", "e\nf")
        assertEquals(listOf(credentials), CsvUtils.parse(CsvUtils.buildRow(credentials)))
    }

    @Test fun utf8BomBeforeQuotedHeaderDoesNotBecomeAFieldCharacter() {
        val rows = CsvUtils.parse("\uFEFF\"name\",\"password\"\r\nSynthetic,\"\uFEFFsecret\"")
        assertEquals(listOf(listOf("name", "password"), listOf("Synthetic", "\uFEFFsecret")), rows)
    }

    @Test fun rejectsRowsColumnsAndFieldsBeyondConfiguredLimits() {
        assertThrows(IllegalArgumentException::class.java) {
            CsvUtils.parse("a\nb\nc", maxRows = 2)
        }
        assertThrows(IllegalArgumentException::class.java) {
            CsvUtils.parse("a,b,c", maxColumns = 2)
        }
        assertThrows(IllegalArgumentException::class.java) {
            CsvUtils.parse("abcdef", maxFieldChars = 5)
        }
    }
}
