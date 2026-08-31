import re
import urllib.parse
import tldextract


class URLAnalyzer:
    SUSPICIOUS_TLDS = {
        ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club",
        ".online", ".site", ".web", ".info", ".biz", ".work", ".click",
    }

    TRUSTED_DOMAINS = {
        "google.com", "microsoft.com", "apple.com", "amazon.com",
        "paypal.com", "facebook.com", "twitter.com", "instagram.com",
        "linkedin.com", "github.com", "youtube.com", "netflix.com",
    }

    IP_PATTERN = re.compile(
        r"^(\d{1,3}\.){3}\d{1,3}$"
    )

    def analyze(self, url: str) -> dict:
        if not url.startswith(("http://", "https://")):
            url = "http://" + url

        parsed = urllib.parse.urlparse(url)
        ext = tldextract.extract(url)
        domain = ext.registered_domain.lower() if ext.registered_domain else ""
        subdomain = ext.subdomain.lower()
        full_host = parsed.hostname or ""
        path = parsed.path
        query = parsed.query

        features = {
            # URL structural features
            "url_length": len(url),
            "has_ip_address": bool(self.IP_PATTERN.match(full_host)),
            "uses_https": parsed.scheme == "https",
            "num_dots": url.count("."),
            "num_hyphens": url.count("-"),
            "num_at": url.count("@"),
            "num_slash": url.count("/"),
            "num_question_mark": url.count("?"),
            "num_percent": url.count("%"),
            "num_ampersand": url.count("&"),
            "num_equals": url.count("="),
            # Domain features
            "domain": domain,
            "subdomain": subdomain,
            "subdomain_length": len(subdomain),
            "subdomain_count": len(subdomain.split(".")) if subdomain else 0,
            "tld": "." + ext.suffix if ext.suffix else "",
            "suspicious_tld": ("." + ext.suffix) in self.SUSPICIOUS_TLDS if ext.suffix else False,
            "domain_length": len(domain),
            "is_trusted_domain": domain in self.TRUSTED_DOMAINS,
            # Keyword-based features
            "has_phishing_keywords": self._check_phishing_keywords(url.lower()),
            "has_brand_impersonation": self._check_brand_impersonation(url.lower(), domain),
            "has_misleading_path": self._check_misleading_path(path.lower()),
            # Encoding / obfuscation
            "has_url_encoding": "%" in url,
            "has_double_slash": "//" in path,
            "has_hex_chars": bool(re.search(r"%[0-9a-fA-F]{2}", url)),
            # Redirect indicators
            "has_redirect": any(k in query.lower() for k in ["redirect", "url=", "link=", "goto=", "return="]),
            "has_data_uri": url.startswith("data:"),
            # Path/query length
            "path_length": len(path),
            "query_length": len(query),
            "num_params": len(urllib.parse.parse_qs(query)),
        }

        return features

    def _check_phishing_keywords(self, url: str) -> bool:
        keywords = [
            "login", "signin", "sign-in", "account", "update", "secure",
            "verify", "verification", "confirm", "banking", "password",
            "credential", "wallet", "alert", "suspended", "unusual",
            "limited", "recover", "unlock", "support", "helpdesk",
            "webscr", "ebayisapi", "paypal", "billing",
        ]
        return any(k in url for k in keywords)

    def _check_brand_impersonation(self, url: str, domain: str) -> bool:
        """
        Flag when a brand name appears in the URL but the registered domain
        is NOT exactly that brand's official domain (e.g. paypal-secure-login.xyz).
        """
        brand_domains = {
            "paypal":       "paypal.com",
            "apple":        "apple.com",
            "microsoft":    "microsoft.com",
            "google":       "google.com",
            "amazon":       "amazon.com",
            "facebook":     "facebook.com",
            "netflix":      "netflix.com",
            "bankofamerica":"bankofamerica.com",
            "wellsfargo":   "wellsfargo.com",
            "chase":        "chase.com",
            "citibank":     "citi.com",
            "instagram":    "instagram.com",
            "twitter":      "twitter.com",
            "linkedin":     "linkedin.com",
        }
        for brand, official in brand_domains.items():
            if brand in url and domain != official:
                return True
        return False

    def _check_misleading_path(self, path: str) -> bool:
        patterns = [
            r"\.php$", r"\.html?$",
            "secure", "login", "account", "verify", "update",
        ]
        for p in patterns:
            if re.search(p, path):
                return True
        return False
