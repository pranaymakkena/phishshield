import re


class MessageAnalyzer:
    URGENCY_WORDS = [
        "urgent", "immediately", "asap", "right away", "act now",
        "limited time", "expires", "deadline", "last chance", "today only",
        "within 24 hours", "within 48 hours", "account will be", "suspended",
        "deactivated", "terminated", "blocked",
    ]

    THREAT_WORDS = [
        "suspended", "locked", "disabled", "unauthorized access",
        "unusual activity", "suspicious activity", "verify your identity",
        "confirm your information", "security alert", "breach",
        "compromised", "hacked", "fraudulent",
    ]

    REWARD_WORDS = [
        "winner", "won", "prize", "reward", "free", "gift card",
        "congratulations", "selected", "lottery", "bonus", "cash",
        "claim your", "$", "€", "£",
    ]

    REQUEST_WORDS = [
        "click here", "click the link", "click below", "follow the link",
        "open the attachment", "download", "provide your", "enter your",
        "confirm your password", "update your payment", "verify your account",
        "submit your", "fill out",
    ]

    URL_PATTERN = re.compile(
        r"https?://[^\s<>\"]+|www\.[^\s<>\"]+",
        re.IGNORECASE,
    )

    EMAIL_PATTERN = re.compile(r"[\w.+-]+@[\w-]+\.[a-zA-Z]{2,}")

    def analyze(self, message: str) -> dict:
        text_lower = message.lower()
        words = re.findall(r"\b\w+\b", text_lower)
        word_count = len(words)

        urls = self.URL_PATTERN.findall(message)
        emails = self.EMAIL_PATTERN.findall(message)

        urgency_hits = [w for w in self.URGENCY_WORDS if w in text_lower]
        threat_hits = [w for w in self.THREAT_WORDS if w in text_lower]
        reward_hits = [w for w in self.REWARD_WORDS if w in text_lower]
        request_hits = [w for w in self.REQUEST_WORDS if w in text_lower]

        features = {
            "word_count": word_count,
            "char_count": len(message),
            # URL indicators
            "url_count": len(urls),
            "urls": urls[:5],
            "has_url": len(urls) > 0,
            "has_suspicious_url": self._has_suspicious_url(urls),
            # Email indicators
            "has_email": len(emails) > 0,
            "email_count": len(emails),
            # NLP keyword features
            "urgency_count": len(urgency_hits),
            "urgency_keywords": urgency_hits,
            "threat_count": len(threat_hits),
            "threat_keywords": threat_hits,
            "reward_count": len(reward_hits),
            "reward_keywords": reward_hits,
            "request_count": len(request_hits),
            "request_keywords": request_hits,
            # Structural features
            "all_caps_words": sum(1 for w in message.split() if w.isupper() and len(w) > 2),
            "exclamation_count": message.count("!"),
            "has_dollar_amount": bool(re.search(r"\$\d+|\d+\s*dollars?", text_lower)),
            "has_personal_info_request": any(
                p in text_lower for p in [
                    "ssn", "social security", "date of birth", "credit card",
                    "bank account", "routing number", "pin", "password",
                ]
            ),
            "has_attachment_mention": any(
                w in text_lower for w in ["attachment", "attached", "invoice", "receipt", "document"]
            ),
            "impersonates_authority": any(
                w in text_lower for w in [
                    "irs", "fbi", "police", "government", "bank", "paypal",
                    "amazon", "apple", "microsoft", "google", "your bank",
                ]
            ),
        }

        return features

    def _has_suspicious_url(self, urls: list) -> bool:
        suspicious_indicators = [
            r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",  # IP address
            r"bit\.ly|tinyurl|t\.co|goo\.gl|ow\.ly|short\.",  # URL shorteners
            r"\.tk|\.ml|\.ga|\.cf|\.xyz",  # Suspicious TLDs
        ]
        for url in urls:
            for pattern in suspicious_indicators:
                if re.search(pattern, url, re.IGNORECASE):
                    return True
        return False
