"""Find web links inside a pasted message (email, SMS, chat)."""
import re

MAX_LINKS = 5
MAX_TEXT = 5000

_TLDS = ("com|net|org|info|biz|xyz|top|tk|ml|ga|cf|gq|pk|co|io|me|ly|gl|app|site|online|"
         "click|link|live|shop|support|edu|gov|us|uk|ru|cn|br|in|cc|ws|vip|club|icu")
_PATTERN = re.compile(
    r"""(?<![@\w.\-])(?:
        https?://[^\s<>"'`]+
      | www\.[^\s<>"'`]+
      | (?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:%s)\b(?:/[^\s<>"'`]*)?
    )""" % _TLDS, re.IGNORECASE | re.VERBOSE)
_TRAIL = ".,;:!?)]}'\""


def extract_links(text):
    """Return (links, total_found). Links are de-duplicated, in order, at most MAX_LINKS."""
    seen, out = set(), []
    for m in _PATTERN.finditer(text or ""):
        link = m.group(0).rstrip(_TRAIL)
        key = link.lower()
        if len(link) < 4 or key in seen:
            continue
        seen.add(key)
        out.append(link)
    return out[:MAX_LINKS], len(out)
