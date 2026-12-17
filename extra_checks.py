from urllib.parse import urlparse

# Common brand names that get impersonated in phishing attacks
KNOWN_BRANDS = [
    "google", "paypal", "facebook", "amazon", "microsoft", "apple",
    "netflix", "instagram", "whatsapp", "bankofamerica", "chase",
    "linkedin", "twitter", "ebay", "yahoo", "outlook", "dropbox"
]

# TLDs frequently abused for phishing (free/cheap, easy to get)
SUSPICIOUS_TLDS = [".tk", ".xyz", ".ml", ".ga", ".cf", ".gq", ".top", ".club", ".online"]


def levenshtein_distance(a, b):
    # Basic edit-distance function: counts how many single-letter changes
    # turn string 'a' into string 'b'
    if len(a) < len(b):
        return levenshtein_distance(b, a)
    if len(b) == 0:
        return len(a)

    previous_row = range(len(b) + 1)
    for i, c1 in enumerate(a):
        current_row = [i + 1]
        for j, c2 in enumerate(b):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def get_domain_only(url):
    parsed = urlparse(url if "://" in url else "http://" + url)
    domain = parsed.netloc.split(":")[0]
    if domain.startswith("www."):
        domain = domain[4:]
    return domain


def check_typosquatting(url):
    domain = get_domain_only(url)
    # take just the main name part, e.g. "gooogle" from "gooogle.com"
    main_part = domain.split(".")[0].lower()

    for brand in KNOWN_BRANDS:
        if main_part == brand:
            return None  # exact match = real brand, no flag

        distance = levenshtein_distance(main_part, brand)
        max_len = max(len(main_part), len(brand))

        # Allow distance up to 35% of the longer string's length
        # (covers both small typos AND repeated-letter tricks)
        threshold = max(2, int(max_len * 0.35))

        if distance <= threshold:
            return {
                "feature": "Typosquatting",
                "detail": f"Domain '{domain}' closely resembles the brand '{brand}' but is not an exact match — a common phishing technique."
            }
    return None


def check_suspicious_tld(url):
    domain = get_domain_only(url)
    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            return {
                "feature": "Suspicious_TLD",
                "detail": f"Domain uses '{tld}', a top-level domain frequently abused in phishing campaigns due to low cost and weak registration checks."
            }
    return None


def get_extra_reasons(url):
    reasons = []
    typo_result = check_typosquatting(url)
    if typo_result:
        reasons.append(typo_result)
    tld_result = check_suspicious_tld(url)
    if tld_result:
        reasons.append(tld_result)
    return reasons