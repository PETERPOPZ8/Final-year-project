import html
import re
from typing import Iterable

try:
    import nltk
    from nltk.corpus import stopwords as nltk_stopwords
    from nltk.tokenize import wordpunct_tokenize
except Exception:
    nltk = None
    nltk_stopwords = None
    wordpunct_tokenize = None

# Full English stopword set used when NLTK cannot load due to system DLL policy
FALLBACK_STOPWORDS = {
    "i", "me", "my", "myself", "we", "our", "ours", "ourselves", "you", "your",
    "yours", "yourself", "yourselves", "he", "him", "his", "himself", "she",
    "her", "hers", "herself", "it", "its", "itself", "they", "them", "their",
    "theirs", "themselves", "what", "which", "who", "whom", "this", "that",
    "these", "those", "am", "is", "are", "was", "were", "be", "been", "being",
    "have", "has", "had", "having", "do", "does", "did", "doing", "a", "an",
    "the", "and", "but", "if", "or", "because", "as", "until", "while", "of",
    "at", "by", "for", "with", "about", "against", "between", "into", "through",
    "during", "before", "after", "above", "below", "to", "from", "up", "down",
    "in", "out", "on", "off", "over", "under", "again", "further", "then",
    "once", "here", "there", "when", "where", "why", "how", "all", "any",
    "both", "each", "few", "more", "most", "other", "some", "such", "no",
    "nor", "not", "only", "own", "same", "so", "than", "too", "very", "s",
    "t", "can", "will", "just", "don", "should", "now", "d", "ll", "m", "o",
    "re", "ve", "y", "ain", "aren", "couldn", "didn", "doesn", "hadn", "hasn",
    "haven", "isn", "ma", "mightn", "mustn", "needn", "shan", "shouldn",
    "wasn", "weren", "won", "wouldn",
}

_STOPWORDS_CACHE: set[str] | None = None


def get_stopwords() -> set[str]:
    """Return English stopwords from NLTK if available, otherwise fallback set."""
    global _STOPWORDS_CACHE
    if _STOPWORDS_CACHE is not None:
        return _STOPWORDS_CACHE

    if nltk_stopwords is not None:
        try:
            _STOPWORDS_CACHE = set(nltk_stopwords.words("english"))
            return _STOPWORDS_CACHE
        except LookupError:
            pass

    _STOPWORDS_CACHE = set(FALLBACK_STOPWORDS)
    return _STOPWORDS_CACHE


def clean_text(text: str) -> str:
    """Normalize HTML, URLs, emails, numbers, and whitespace while keeping scam tokens."""
    value = html.unescape(str(text or ""))
    value = re.sub(r"<[^>]+>", " ", value)
    value = re.sub(r"https?://\S+|www\.\S+", " urllink ", value, flags=re.IGNORECASE)
    value = re.sub(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b", " emailaddr ", value)
    value = value.lower()
    value = re.sub(r"\b\d{4,}\b", " longnum ", value)
    value = re.sub(r"[^a-z0-9\s]", " ", value)
    value = re.sub(r"\s+", " ", value).strip()
    return value


def tokenize_and_filter(text: str) -> list[str]:
    """Tokenize cleaned text and remove stopwords and single-char noise."""
    cleaned = clean_text(text)
    if wordpunct_tokenize is not None:
        tokens = wordpunct_tokenize(cleaned)
    else:
        tokens = re.findall(r"[a-z0-9]+", cleaned)

    sw = get_stopwords()
    return [tok for tok in tokens if len(tok) > 1 and tok not in sw]


def preprocess_text(text: str) -> str:
    """Full text preprocessing pipeline returning normalized space-joined tokens."""
    return " ".join(tokenize_and_filter(text))


def preprocess_corpus(texts: Iterable[str]) -> list[str]:
    """Preprocess an iterable of text documents."""
    return [preprocess_text(t) for t in texts]


MESSAGE_INDICATOR_PATTERNS = [
    (re.compile(r"\b(prize|winner|won|lottery|jackpot|congratulations|sweepstakes)\b", re.I),
     "Claims an unexpected prize, lottery, or reward."),
    (re.compile(r"\b(otp|one[\s-]?time[\s-]?password|pin|cvv|passcode|verification code)\b", re.I),
     "Requests or references sensitive authentication codes (OTP/PIN/CVV)."),
    (re.compile(r"\b(bank|account\s+(blocked|suspended|frozen|locked)|kyc|sbi|hdfc|icici|paypal)\b", re.I),
     "References banking status, KYC updates, or account suspension."),
    (re.compile(r"\b(pay now|payment|transfer|processing fee|refund|wire|gift card|crypto|usdt)\b", re.I),
     "Mentions money transfer, upfront fee, gift cards, or payment requests."),
    (re.compile(r"\b(urgent|immediately|act now|limited time|expires|within 24 hours|final notice)\b", re.I),
     "Uses high-pressure urgency to rush a decision."),
    (re.compile(r"https?://|www\.|\bbit\.ly\b|\btinyurl\.com\b", re.I),
     "Contains a web link or shortened URL."),
    (re.compile(r"\b(free offer|guaranteed|100% free|claim now|click here|work from home|earn daily)\b", re.I),
     "Promotes a suspicious offer or aggressive call-to-action."),
]


def extract_text_indicators(text: str, scan_type: str = "message") -> list[str]:
    """Extract explainable warning indicators from message or email text."""
    indicators = [msg for regex, msg in MESSAGE_INDICATOR_PATTERNS if regex.search(text or "")]
    if scan_type == "email":
        if re.search(r"\b(attachment|invoice\.zip|enable macros|\.exe|\.html)\b", text or "", re.I):
            indicators.append("Mentions risky attachments or macros.")
        indicators.append("Sender authenticity is NOT verified (no live SPF/DKIM/DMARC check performed).")
    if not indicators:
        indicators.append("No high-risk keyword patterns flagged; classification relies on learned TF-IDF features.")
    return indicators
