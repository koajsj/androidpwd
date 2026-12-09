package com.offlinevault.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.log2
import kotlin.math.pow

class PasswordGeneratorTest {
    @Test fun minimumClassCountAndDenylistLimitEveryBatchResult() {
        val options = GeneratorOptions(
            length = 8,
            requireEveryClass = false,
            minimumClasses = 2,
            customCharacters = "aA8!",
            excludedCharacters = "8!"
        )
        val results = PasswordGenerator.generateBatch(options, 5)
        assertEquals(5, results.size)
        for (result in results) {
            assertEquals(8, result.value.length)
            assertEquals(setOf('a', 'A'), result.value.toSet())
            // All eight-character strings over a/A except the two single-class strings.
            assertEquals(log2(2.0.pow(8) - 2), result.entropyBits, 1e-9)
        }
    }

    @Test fun minimumClassCountDoesNotRequireEveryAvailableClass() {
        val result = PasswordGenerator.generate(GeneratorOptions(
            length = 8, requireEveryClass = false, minimumClasses = 2, customCharacters = "aA8"
        ))
        assertTrue(result.value.toSet().size >= 2)
        assertEquals(log2(3.0.pow(8) - 3), result.entropyBits, 1e-9)
    }

    @Test fun anImpossibleMinimumOrInvalidDenylistFailsClosed() {
        val tooFew = assertThrows(InvalidGeneratorOptions::class.java) {
            PasswordGenerator.generate(GeneratorOptions(
                requireEveryClass = false, minimumClasses = 3, customCharacters = "abAB"
            ))
        }
        assertEquals(GeneratorIssue.UnavailableRequiredClass, tooFew.issue)
        val invalid = assertThrows(InvalidGeneratorOptions::class.java) {
            PasswordGenerator.generate(GeneratorOptions(excludedCharacters = "x\n"))
        }
        assertEquals(GeneratorIssue.InvalidCharacters, invalid.issue)
        assertThrows(IllegalArgumentException::class.java) {
            PasswordGenerator.generateBatch(GeneratorOptions(), PasswordGenerator.MAX_BATCH_COUNT + 1)
        }
    }

    @Test fun requiredClassesUseEntropyOfExactlyTheAllowedSequences() {
        val options = GeneratorOptions(length = 8, excludeAmbiguous = false, customCharacters = "aA0")
        // Three disjoint one-character groups: count strings containing all three characters.
        val allowed = 3.0.pow(8) - 3 * 2.0.pow(8) + 3
        repeat(12) {
            val result = PasswordGenerator.generate(options)
            assertEquals(8, result.value.length)
            assertEquals(setOf('a', 'A', '0'), result.value.toSet())
            assertEquals(log2(allowed), result.entropyBits, 1e-9)
        }
    }

    @Test fun customAlphabetIsDeduplicatedAndAmbiguousCharactersCanBeExcluded() {
        val result = PasswordGenerator.generate(
            GeneratorOptions(length = 12, customCharacters = "A1!1A0!OlI", requireEveryClass = false)
        )
        assertEquals(12, result.value.length)
        assertTrue(result.value.all { it == 'A' || it == '!' })
        assertEquals(12.0, result.entropyBits, 1e-9)
    }

    @Test fun invalidAlphabetsNeverSilentlyProduceCredentialsFromAnotherRule() {
        for ((alphabet, expected) in listOf(
            "" to GeneratorIssue.TooFewCharacters,
            "A0" to GeneratorIssue.TooFewCharacters,
            "AB0" to GeneratorIssue.UnavailableRequiredClass,
            "A\n!" to GeneratorIssue.InvalidCharacters,
            "A字!" to GeneratorIssue.InvalidCharacters,
        )) {
            val error = assertThrows(InvalidGeneratorOptions::class.java) {
                PasswordGenerator.generate(GeneratorOptions(customCharacters = alphabet))
            }
            assertEquals(expected, error.issue)
        }
        val error = assertThrows(InvalidGeneratorOptions::class.java) {
            PasswordGenerator.generate(GeneratorOptions(useUpper = false, useLower = false, useDigits = false, useSymbols = false))
        }
        assertEquals(GeneratorIssue.TooFewCharacters, error.issue)
        val invalidLength = assertThrows(InvalidGeneratorOptions::class.java) {
            PasswordGenerator.generate(GeneratorOptions(length = PasswordGenerator.MAX_LENGTH + 1))
        }
        assertEquals(GeneratorIssue.InvalidLength, invalidLength.issue)
    }
}
