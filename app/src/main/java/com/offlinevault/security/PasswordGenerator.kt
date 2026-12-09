package com.offlinevault.security

import java.math.BigInteger
import java.security.SecureRandom
import kotlin.math.log2

data class GeneratorOptions(
    val length: Int = 16,
    val useUpper: Boolean = true,
    val useLower: Boolean = true,
    val useDigits: Boolean = true,
    val useSymbols: Boolean = true,
    val excludeAmbiguous: Boolean = true,
    val requireEveryClass: Boolean = true,
    val customCharacters: String? = null,
    val excludedCharacters: String = "",
    val minimumClasses: Int = 1
) {
    // Rule inputs may accidentally contain a pasted credential.
    override fun toString(): String = "GeneratorOptions(length=$length, minimumClasses=$minimumClasses)"
}

class GeneratedPassword(val value: String, val entropyBits: Double)

enum class GeneratorIssue { InvalidLength, InvalidCharacters, TooFewCharacters, UnavailableRequiredClass }

class InvalidGeneratorOptions(val issue: GeneratorIssue) : IllegalArgumentException()

/** Cryptographically strong, fully offline password generator. */
object PasswordGenerator {

    private const val LOWER = "abcdefghijklmnopqrstuvwxyz"
    private const val UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    private const val DIGITS = "0123456789"
    private const val SYMBOLS = "!@#\$%^&*()-_=+[]{};:,.?/"
    private const val AMBIGUOUS = "01IOl"
    private const val ASCII_PRINTABLE_COUNT = 94

    const val MIN_LENGTH = 8
    const val MAX_LENGTH = 32
    const val MAX_CUSTOM_INPUT = ASCII_PRINTABLE_COUNT * 2
    const val MAX_BATCH_COUNT = 5
    const val MAX_CHARACTER_CLASSES = 4

    private val random = SecureRandom()

    fun generatePassphrase(wordCount: Int = 6, separator: String = "-"): String {
        require(wordCount in 6..10) { "口令短语需要 6–10 个单词" }
        require(separator in listOf("-", " ", ".")) { "分隔符无效" }
        val words = MnemonicManager.WORD_LIST
        return List(wordCount) { words[random.nextInt(words.size)] }.joinToString(separator)
    }

    fun passphraseEntropyBits(wordCount: Int): Double {
        require(wordCount in 6..10)
        return wordCount * log2(MnemonicManager.WORD_LIST.size.toDouble())
    }

    fun generate(options: GeneratorOptions): GeneratedPassword = generateBatch(options, 1).single()

    /** Independent draws; prepare the count table once, then sample without modulo bias. */
    fun generateBatch(options: GeneratorOptions, count: Int): List<GeneratedPassword> {
        require(count in 1..MAX_BATCH_COUNT)
        val length = options.length
        if (length !in MIN_LENGTH..MAX_LENGTH) throw InvalidGeneratorOptions(GeneratorIssue.InvalidLength)
        val groups = pools(options)
        val minimum = if (options.requireEveryClass) groups.size else options.minimumClasses
        if (minimum !in 1..groups.size) {
            throw InvalidGeneratorOptions(GeneratorIssue.UnavailableRequiredClass)
        }
        val groupSizes = groups.map { BigInteger.valueOf(it.length.toLong()) }
        // Count valid suffixes for each length and mask of classes already seen.
        val maskCount = 1 shl groups.size
        val ways = Array(length + 1) { Array(maskCount) { BigInteger.ZERO } }
        for (mask in 0 until maskCount) {
            if (Integer.bitCount(mask) >= minimum) ways[0][mask] = BigInteger.ONE
        }
        for (remaining in 1..length) {
            for (mask in 0 until maskCount) {
                ways[remaining][mask] = groups.indices.fold(BigInteger.ZERO) { total, index ->
                    total + groupSizes[index] * ways[remaining - 1][mask or (1 shl index)]
                }
            }
        }
        val spaceSize = ways[length][0]
        val entropy = log2(spaceSize.toDouble())
        val rankBits = spaceSize.subtract(BigInteger.ONE).bitLength()
        return List(count) { sample(length, groups, groupSizes, ways, spaceSize, rankBits, entropy) }
    }

    private fun sample(
        length: Int,
        groups: List<String>,
        groupSizes: List<BigInteger>,
        ways: Array<Array<BigInteger>>,
        spaceSize: BigInteger,
        rankBits: Int,
        entropy: Double
    ): GeneratedPassword {
        // A uniformly sampled rank selects exactly one valid password; modulo would bias it.
        var rank: BigInteger
        do {
            rank = BigInteger(rankBits, random)
        } while (rank >= spaceSize)
        val result = CharArray(length)
        try {
            var seen = 0
            for (position in result.indices) {
                for ((index, characters) in groups.withIndex()) {
                    val nextMask = seen or (1 shl index)
                    val suffixes = ways[length - position - 1][nextMask]
                    val groupCount = groupSizes[index] * suffixes
                    if (rank < groupCount) {
                        val (characterIndex, nextRank) = rank.divideAndRemainder(suffixes)
                        result[position] = characters[characterIndex.toInt()]
                        rank = nextRank
                        seen = nextMask
                        break
                    }
                    rank -= groupCount
                }
            }
            return GeneratedPassword(String(result), entropy)
        } finally {
            result.fill('\u0000')
        }
    }

    private fun pools(options: GeneratorOptions): List<String> {
        val custom = options.customCharacters
        val exclusions = options.excludedCharacters
        if (exclusions.length > MAX_CUSTOM_INPUT || exclusions.any { it !in '!'..'~' }) {
            throw InvalidGeneratorOptions(GeneratorIssue.InvalidCharacters)
        }
        val denied = (exclusions + if (options.excludeAmbiguous) AMBIGUOUS else "").toHashSet()
        val groups = if (custom == null) {
            listOf(
                LOWER.takeIf { options.useLower }.orEmpty(),
                UPPER.takeIf { options.useUpper }.orEmpty(),
                DIGITS.takeIf { options.useDigits }.orEmpty(),
                SYMBOLS.takeIf { options.useSymbols }.orEmpty()
            )
        } else {
            if (custom.length > MAX_CUSTOM_INPUT || custom.any { it !in '!'..'~' }) {
                throw InvalidGeneratorOptions(GeneratorIssue.InvalidCharacters)
            }
            custom.toSet().groupBy { ch ->
                when (ch) {
                    in 'a'..'z' -> 0
                    in 'A'..'Z' -> 1
                    in '0'..'9' -> 2
                    else -> 3
                }
            }.values.map { it.joinToString("") }
        }
        val filtered = groups.filter(String::isNotEmpty).map { pool -> pool.filterNot { it in denied } }
        if (filtered.sumOf { it.length } < 2) throw InvalidGeneratorOptions(GeneratorIssue.TooFewCharacters)
        if (options.requireEveryClass && filtered.any(String::isEmpty)) {
            throw InvalidGeneratorOptions(GeneratorIssue.UnavailableRequiredClass)
        }
        return filtered.filter(String::isNotEmpty)
    }
}
