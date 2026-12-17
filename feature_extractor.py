import re
from urllib.parse import urlparse
import requests
from bs4 import BeautifulSoup

SHORTENING_SERVICES = [
    "bit.ly", "goo.gl", "shorte.st", "go2l.ink", "x.co", "ow.ly", "t.co",
    "tinyurl.com", "tr.im", "is.gd", "cli.gs", "yfrog.com", "migre.me",
    "ff.im", "tiny.cc", "url4.eu", "twit.ac", "su.pr", "twurl.nl", "snipurl.com",
    "short.to", "budurl.com", "ping.fm", "post.ly", "just.as", "bkite.com",
    "snipr.com", "fic.kr", "loopt.us", "doiop.com", "short.ie", "kl.am",
    "wp.me", "rubyurl.com", "om.ly", "to.ly", "bit.do", "lnkd.in"
]

def get_domain(url):
    parsed = urlparse(url if "://" in url else "http://" + url)
    return parsed.netloc.split(":")[0], parsed

def having_IP_Address(url):
    domain, _ = get_domain(url)
    ip_pattern = re.match(r"^(\d{1,3}\.){3}\d{1,3}$", domain)
    return -1 if ip_pattern else 1

def URL_Length(url):
    length = len(url)
    if length < 54:
        return 1
    elif length <= 75:
        return 0
    else:
        return -1

def Shortining_Service(url):
    domain, _ = get_domain(url)
    return -1 if any(s in domain for s in SHORTENING_SERVICES) else 1

def having_At_Symbol(url):
    return -1 if "@" in url else 1

def double_slash_redirecting(url):
    # position of LAST '//' occurrence; standard protocol puts it at index 6 (http://) or 7 (https://)
    last_pos = url.rfind("//")
    return -1 if last_pos > 7 else 1

def Prefix_Suffix(url):
    domain, _ = get_domain(url)
    return -1 if "-" in domain else 1

def having_Sub_Domain(url):
    domain, _ = get_domain(url)

    # Strip 'www.' if present
    if domain.startswith("www."):
        domain = domain[4:]

    parts = domain.split(".")

    # Common ccTLD-style multi-part suffixes to treat as ONE token (e.g. .co.uk, .com.br, .ac.uk)
    common_second_level = {"co", "com", "org", "net", "ac", "gov", "edu"}

    # If last two parts look like a compound ccTLD (e.g. com.br, co.uk), drop both;
    # otherwise drop only the final TLD.
    if len(parts) >= 3 and parts[-2] in common_second_level:
        core_parts = parts[:-2]
    elif len(parts) >= 2:
        core_parts = parts[:-1]
    else:
        core_parts = parts

    dot_count = len(core_parts) - 1  # dots BETWEEN remaining labels

    if dot_count <= 1:
        return 1   # legitimate
    elif dot_count == 2:
        return 0   # suspicious
    else:
        return -1  # phishing

def HTTPS_token(url):
    domain, _ = get_domain(url)
    return -1 if "https" in domain else 1

def safe_to_fetch(url):
    """Do not let the server fetch localhost / private-network addresses."""
    import ipaddress, socket
    try:
        host = get_domain(url)[0]
        for info in socket.getaddrinfo(host, None):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return False
        return True
    except Exception:
        return False

def Redirect(url):
    if not safe_to_fetch(url):
        return 1
    try:
        response = requests.get(url, timeout=5, allow_redirects=True)
        num_redirects = len(response.history)
        if num_redirects <= 1:
            return 1
        elif num_redirects <= 3:
            return 0
        else:
            return -1
    except Exception:
        return 1  # fallback: assume legitimate if request fails, don't crash

def Favicon(url):
    if not safe_to_fetch(url):
        return 1
    try:
        domain, _ = get_domain(url)
        response = requests.get(url, timeout=5)
        soup = BeautifulSoup(response.text, "html.parser")
        icon_link = soup.find("link", rel=lambda x: x and "icon" in x.lower())
        if icon_link and icon_link.get("href"):
            href = icon_link["href"]
            if href.startswith("http"):
                icon_domain, _ = get_domain(href)
                return -1 if icon_domain and domain not in icon_domain else 1
        return 1  # no favicon tag found or relative path -> assume same-domain
    except Exception:
        return 1  # fallback: assume legitimate if request fails

def extract_features(url):
    return {
        "having_IP_Address": having_IP_Address(url),
        "URL_Length": URL_Length(url),
        "Shortining_Service": Shortining_Service(url),
        "having_At_Symbol": having_At_Symbol(url),
        "double_slash_redirecting": double_slash_redirecting(url),
        "Prefix_Suffix": Prefix_Suffix(url),
        "having_Sub_Domain": having_Sub_Domain(url),
        "HTTPS_token": HTTPS_token(url),
        "Redirect": Redirect(url),
        "Favicon": Favicon(url),
    }

if __name__ == "__main__":
    test_urls = [
        "https://www.google.com",
        "http://https-paypal-secure-login.com.br/3f/aze/ab51e2e",
        "https://en.wikipedia.org/wiki/Phishing",
    ]
    for u in test_urls:
        print(u)
        print(extract_features(u))
        print()