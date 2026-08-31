class RiskScorer:
    """
    Computes a 0–100 risk score and classifies into LOW / MEDIUM / HIGH / CRITICAL.
    """

    def score(self, features: dict) -> tuple[int, str, list[str]]:
        score = 0
        reasons = []

        # --- Instant high-risk triggers ---
        if features.get("has_ip_address"):
            score += 30
            reasons.append("URL uses an IP address instead of a domain name")

        if features.get("has_data_uri"):
            score += 35
            reasons.append("URL uses data: URI scheme — common in phishing")

        if features.get("has_brand_impersonation"):
            score += 25
            reasons.append("URL contains a well-known brand name not in the registered domain")

        # --- HTTPS / scheme ---
        if not features.get("uses_https"):
            score += 10
            reasons.append("URL does not use HTTPS")

        # --- Domain / TLD ---
        if features.get("suspicious_tld"):
            score += 15
            reasons.append(f"Suspicious TLD detected: {features.get('tld')}")

        if features.get("subdomain_count", 0) >= 3:
            score += 10
            reasons.append("Unusually deep subdomain structure")

        if features.get("subdomain_length", 0) > 20:
            score += 8
            reasons.append("Very long subdomain — possible obfuscation attempt")

        if features.get("domain_length", 0) > 25:
            score += 8
            reasons.append("Unusually long domain name")

        # --- URL structure ---
        if features.get("url_length", 0) > 100:
            score += 8
            reasons.append("Excessively long URL")

        if features.get("num_hyphens", 0) >= 4:
            score += 8
            reasons.append("Multiple hyphens in URL — common in typosquatting")

        if features.get("num_at", 0) > 0:
            score += 20
            reasons.append("@ symbol in URL — can redirect to a different host")

        if features.get("has_double_slash"):
            score += 5
            reasons.append("Double slash in URL path")

        if features.get("has_redirect"):
            score += 12
            reasons.append("URL contains redirect parameters")

        if features.get("has_url_encoding") or features.get("has_hex_chars"):
            score += 8
            reasons.append("URL contains encoded characters — possible obfuscation")

        # --- Keywords ---
        if features.get("has_phishing_keywords"):
            score += 10
            reasons.append("URL contains phishing-related keywords (login, verify, secure…)")

        if features.get("has_misleading_path"):
            score += 6
            reasons.append("URL path contains sensitive path segments")

        # --- Trust bonus ---
        if features.get("is_trusted_domain") and score < 20:
            score = max(0, score - 15)

        score = min(score, 100)
        level = self._level(score)
        return score, level, reasons

    def score_message(self, features: dict) -> tuple[int, str, list[str]]:
        score = 0
        reasons = []

        if features.get("has_personal_info_request"):
            score += 30
            reasons.append("Message requests personal/financial information")

        if features.get("impersonates_authority"):
            score += 20
            reasons.append("Message appears to impersonate a trusted authority")

        urgency = features.get("urgency_count", 0)
        if urgency >= 3:
            score += 20
            reasons.append(f"High urgency language detected ({urgency} indicators)")
        elif urgency >= 1:
            score += 10
            reasons.append(f"Urgency language detected: {', '.join(features.get('urgency_keywords', []))}")

        threat = features.get("threat_count", 0)
        if threat >= 2:
            score += 18
            reasons.append(f"Threat language detected: {', '.join(features.get('threat_keywords', []))}")
        elif threat == 1:
            score += 10
            reasons.append(f"Threat language detected: {', '.join(features.get('threat_keywords', []))}")

        if features.get("reward_count", 0) >= 2:
            score += 15
            reasons.append("Message promises rewards/prizes — common social engineering tactic")
        elif features.get("reward_count", 0) == 1:
            score += 8
            reasons.append("Message mentions rewards or prizes")

        if features.get("request_count", 0) >= 2:
            score += 12
            reasons.append("Multiple calls-to-action requesting user clicks or input")
        elif features.get("request_count", 0) == 1:
            score += 6
            reasons.append("Message urges the user to click a link or provide data")

        if features.get("has_suspicious_url"):
            score += 20
            reasons.append("Message contains a suspicious URL (IP address, shortener, or bad TLD)")
        elif features.get("has_url"):
            score += 5
            reasons.append("Message contains a URL")

        if features.get("all_caps_words", 0) >= 3:
            score += 5
            reasons.append("Excessive use of ALL CAPS — common in phishing messages")

        if features.get("exclamation_count", 0) >= 3:
            score += 5
            reasons.append("Excessive exclamation marks")

        if features.get("has_dollar_amount"):
            score += 5
            reasons.append("Message references a dollar amount")

        if features.get("has_attachment_mention"):
            score += 10
            reasons.append("Message mentions an attachment — potential malware vector")

        score = min(score, 100)
        level = self._level(score)
        return score, level, reasons

    @staticmethod
    def _level(score: int) -> str:
        if score >= 70:
            return "CRITICAL"
        elif score >= 45:
            return "HIGH"
        elif score >= 20:
            return "MEDIUM"
        else:
            return "LOW"
