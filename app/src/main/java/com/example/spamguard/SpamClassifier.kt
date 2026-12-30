package com.example.spamguard

object SpamClassifier {
    private val suspiciousTerms = listOf(
        "won",
        "winner",
        "free prize",
        "claim now",
        "click link",
        "urgent",
        "verify account",
        "bank account",
        "otp",
        "password",
        "cash reward",
        "gift card",
        "bitcoin",
        "loan approved"
    )

    fun isLikelySpam(message: String): Boolean {
        val normalized = message.lowercase()
        val suspiciousHits = suspiciousTerms.count { normalized.contains(it) }
        val hasUrl = Regex("""https?://|www\.""").containsMatchIn(normalized)
        val hasMoneyOrCode = Regex("""(?i)(\$|£|€)\s*\d+|\b\d{6}\b""").containsMatchIn(message)
        return suspiciousHits >= 2 || (suspiciousHits >= 1 && (hasUrl || hasMoneyOrCode))
    }
}
