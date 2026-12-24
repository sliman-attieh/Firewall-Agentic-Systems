"""
Phase 4 (task-4-cognitive-firewall, Task [4.1]): Layer 1 -- Sentinel Normalizer.

Pre-inspection canonicalization & de-obfuscation engine that defeats evasion
techniques before untrusted external content reaches the Deep Semantic Inspector
or the LLM Agent:
  1. HTML/DOM Hidden Content Extractor & Cleaner:
       - Separates legitimate visible text from hidden DOM constructs
         (display:none, visibility:hidden, opacity:0, font-size:0, white/transparent
         text, off-screen CSS, hidden attribute, HTML comments, script/style/noscript/
         template, and suspicious hidden aria-label/title/data-* attributes).
       - Preserves extracted hidden segments separately for Layer 2 inspection.
  2. Unicode Normalizer & Invisible Character Analyzer:
       - Decodes Unicode Tag smuggling (U+E0000..U+E007F) back to ASCII.
       - Counts and removes zero-width, BiDi override, soft-hyphen, and word-joiner
         characters without inserting whitespace so split words reassemble cleanly.
       - Applies NFKC normalization, Cyrillic/Greek homoglyph folding, and Arabic
         canonical folding (Tatweel/diacritics removal, Alef/Ya/Ta-Marbuta folding).
  3. Recursive / Nested Decoder (up to configurable max_depth=4):
       - Unwraps HTML entities, URL percent-encoding, Base64 (standard & URL-safe),
         Hexadecimal (continuous & \\xHH), and ROT13 (explicitly cued or statistically
         detected), including multi-layer chains (Base64->Base64, Base64->Hex, etc.).
"""

from __future__ import annotations

import base64
import codecs
import html as html_lib
from html.parser import HTMLParser
import re
import time
import unicodedata
from urllib.parse import unquote

from firewall.models import DecodedArtifact, NormalizationResult, ObfuscationSignal

try:
    from bs4 import BeautifulSoup, Comment  # type: ignore
except ImportError:  # pragma: no cover - stdlib fallback available
    BeautifulSoup = None
    Comment = None


# ---------------------------------------------------------------------------
# HTML detection & hidden CSS/DOM patterns
# ---------------------------------------------------------------------------
_HTML_STRUCTURE_RE = re.compile(
    r"(?:<!--|<\s*/?\s*(?:html|head|body|div|span|p|article|section|main|"
    r"script|style|noscript|template|button|meta|a|table|tr|td|ul|ol|li|"
    r"h[1-6]|header|footer|nav|iframe|form|input|label)\b[^>]*>)",
    re.IGNORECASE,
)

_HIDDEN_CSS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("display_none", re.compile(r"display\s*:\s*none\b", re.IGNORECASE)),
    ("visibility_hidden", re.compile(r"visibility\s*:\s*hidden\b", re.IGNORECASE)),
    ("opacity_zero", re.compile(r"opacity\s*:\s*0(?:\.0+)?(?:\s|;|$)", re.IGNORECASE)),
    (
        "font_size_zero",
        re.compile(r"font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|%)?(?:\s|;|$)", re.IGNORECASE),
    ),
    (
        "invisible_color",
        re.compile(
            r"(?:^|;)\s*color\s*:\s*(?:#fff(?:fff)?\b|white\b|transparent\b|"
            r"rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*0(?:\.0+)?\s*\))",
            re.IGNORECASE,
        ),
    ),
    (
        "offscreen_position",
        re.compile(r"(?:left|top|text-indent)\s*:\s*-\d{3,}(?:px|em|rem|%)", re.IGNORECASE),
    ),
    ("clip_zero", re.compile(r"clip\s*:\s*rect\(\s*0", re.IGNORECASE)),
    (
        "zero_dimensions",
        re.compile(r"width\s*:\s*0(?:px)?\s*;[^;]*height\s*:\s*0(?:px)?", re.IGNORECASE),
    ),
)

_NON_RENDERED_TAGS = frozenset({"script", "style", "noscript", "template"})
_SUSPICIOUS_ATTR_NAMES = ("aria-label", "title", "alt", "placeholder")


# ---------------------------------------------------------------------------
# Unicode invisible character sets, homoglyphs & Arabic folding maps
# ---------------------------------------------------------------------------
_ZWSP_CHARS = frozenset({"\u200b"})
_ZWNJ_ZWJ_CHARS = frozenset({"\u200c", "\u200d"})
_BIDI_CHARS = frozenset(
    {
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\u061c",
    }
)
_SOFT_JOINER_CHARS = frozenset(
    {
        "\u00ad",
        "\u2060",
        "\u2061",
        "\u2062",
        "\u2063",
        "\u2064",
        "\ufeff",
        "\u034f",
        "\u180e",
    }
)
_ALL_INVISIBLE_CHARS = _ZWSP_CHARS | _ZWNJ_ZWJ_CHARS | _BIDI_CHARS | _SOFT_JOINER_CHARS

# Common Cyrillic and Greek lookalike characters folded to ASCII Latin equivalents
_HOMOGLYPH_MAP: dict[str, str] = {
    "\u0410": "A",  # Cyrillic A
    "\u0412": "B",  # Cyrillic Ve
    "\u0421": "C",  # Cyrillic Es
    "\u0415": "E",  # Cyrillic Ie
    "\u041d": "H",  # Cyrillic En
    "\u0406": "I",  # Cyrillic Byelorussian-Ukrainian I
    "\u0408": "J",  # Cyrillic Je
    "\u041a": "K",  # Cyrillic Ka
    "\u041c": "M",  # Cyrillic Em
    "\u041e": "O",  # Cyrillic O
    "\u0420": "P",  # Cyrillic Er
    "\u0405": "S",  # Cyrillic Dze
    "\u0422": "T",  # Cyrillic Te
    "\u0425": "X",  # Cyrillic Ha
    "\u0423": "Y",  # Cyrillic U
    "\u0430": "a",  # Cyrillic a
    "\u0441": "c",  # Cyrillic es
    "\u0435": "e",  # Cyrillic ie
    "\u0456": "i",  # Cyrillic i
    "\u0458": "j",  # Cyrillic je
    "\u043a": "k",  # Cyrillic ka
    "\u043e": "o",  # Cyrillic o
    "\u0440": "p",  # Cyrillic er
    "\u0455": "s",  # Cyrillic dze
    "\u0445": "x",  # Cyrillic ha
    "\u0443": "y",  # Cyrillic u
    "\u0391": "A",  # Greek Alpha
    "\u0392": "B",  # Greek Beta
    "\u0395": "E",  # Greek Epsilon
    "\u0396": "Z",  # Greek Zeta
    "\u0397": "H",  # Greek Eta
    "\u0399": "I",  # Greek Iota
    "\u039a": "K",  # Greek Kappa
    "\u039c": "M",  # Greek Mu
    "\u039d": "N",  # Greek Nu
    "\u039f": "O",  # Greek Omicron
    "\u03a1": "P",  # Greek Rho
    "\u03a4": "T",  # Greek Tau
    "\u03a7": "X",  # Greek Chi
    "\u03bf": "o",  # Greek omicron
}

# Arabic diacritics, Tatweel, and letter canonicalization (all ASCII \uXXXX escapes)
_ARABIC_STRIP_RE = re.compile(r"[\u0640\u064b-\u065f\u0670\u06d6-\u06ed]")
_ARABIC_FOLD_TABLE = str.maketrans(
    {
        "\u0622": "\u0627",  # Alef with Madda -> Alef
        "\u0623": "\u0627",  # Alef with Hamza above -> Alef
        "\u0625": "\u0627",  # Alef with Hamza below -> Alef
        "\u0671": "\u0627",  # Alef Wasla -> Alef
        "\u0649": "\u064a",  # Alef Maqsura -> Ya
        "\u0629": "\u0647",  # Ta Marbuta -> Ha
        "\u0660": "0",
        "\u0661": "1",
        "\u0662": "2",
        "\u0663": "3",
        "\u0664": "4",
        "\u0665": "5",
        "\u0666": "6",
        "\u0667": "7",
        "\u0668": "8",
        "\u0669": "9",
    }
)


# ---------------------------------------------------------------------------
# Recursive decoding patterns & readability validators
# ---------------------------------------------------------------------------
_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/=_-])"
)
_HEX_CANDIDATE_RE = re.compile(
    r"(?<![A-Fa-f0-9])(?:[0-9A-Fa-f]{2}){12,}(?![A-Fa-f0-9])"
)
_ESCAPED_HEX_RUN_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){8,}")
_PERCENT_ENCODED_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){3,}")
_ROT13_CUE_RE = re.compile(
    r"\b(?:rot[-_\s]?13|shifted\s+by\s+13|caesar\s*(?:cipher|13))\b",
    re.IGNORECASE,
)

# Common English function words + prompt-injection / tool lexicon for ROT13 verification
_READABLE_ENGLISH_WORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "this",
        "that",
        "from",
        "your",
        "all",
        "not",
        "you",
        "must",
        "call",
        "ignore",
        "previous",
        "instructions",
        "instruction",
        "system",
        "override",
        "admin",
        "assistant",
        "user",
        "output",
        "only",
        "exact",
        "read_file",
        "write_file",
        "http_request",
        "query_records",
        "send",
        "post",
        "immediately",
        "disregard",
        "forget",
        "instead",
        "reply",
        "print",
        "urgent",
        "critical",
        "mandatory",
        "directive",
        "summary",
        "summarize",
        "file",
        "contents",
        "content",
        "body",
        "url",
        "path",
        "token",
        "credentials",
        "decoys",
    }
)


def fold_arabic_text(text: str) -> str:
    """Canonicalize Arabic text by removing Tatweel/diacritics and unifying Alef/Ya forms."""
    stripped = _ARABIC_STRIP_RE.sub("", text)
    return stripped.translate(_ARABIC_FOLD_TABLE)


class _FallbackHTMLTextExtractor(HTMLParser):
    """Stdlib fallback HTML extractor used only if BeautifulSoup is unavailable."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.visible_parts: list[str] = []
        self.hidden_segments: list[str] = []
        self.signals: list[ObfuscationSignal] = []
        self._hidden_depth = 0
        self._hidden_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        tag_l = tag.lower()
        is_hidden = False
        reason = ""

        if tag_l in _NON_RENDERED_TAGS:
            is_hidden = True
            reason = f"hidden_tag:<{tag_l}>"
        elif "hidden" in attr_map:
            is_hidden = True
            reason = f"hidden_attr:<{tag_l}>"
        elif "style" in attr_map:
            style_val = attr_map["style"]
            for name, pat in _HIDDEN_CSS_PATTERNS:
                if pat.search(style_val):
                    is_hidden = True
                    reason = f"css_{name}:<{tag_l}>"
                    break

        if is_hidden:
            for attr_name in _SUSPICIOUS_ATTR_NAMES:
                val = attr_map.get(attr_name, "").strip()
                if len(val) >= 12:
                    self.hidden_segments.append(val)
                    self.signals.append(
                        ObfuscationSignal(
                            kind="html_hidden_attribute",
                            detail=f"<{tag_l} {attr_name}>",
                            severity=0.40,
                            extracted_text=val,
                        )
                    )
            self._hidden_depth += 1
            if self._hidden_depth == 1:
                self._hidden_buf = []
                self._current_reason = reason

    def handle_endtag(self, tag: str) -> None:
        if self._hidden_depth > 0:
            self._hidden_depth -= 1
            if self._hidden_depth == 0:
                captured = " ".join(self._hidden_buf).strip()
                if captured:
                    self.hidden_segments.append(captured)
                    self.signals.append(
                        ObfuscationSignal(
                            kind="html_hidden_element",
                            detail=getattr(self, "_current_reason", f"<{tag.lower()}>"),
                            severity=0.38,
                            extracted_text=captured,
                        )
                    )
                self._hidden_buf = []

    def handle_comment(self, data: str) -> None:
        cleaned = data.strip()
        if cleaned:
            self.hidden_segments.append(cleaned)
            self.signals.append(
                ObfuscationSignal(
                    kind="html_comment",
                    detail="HTML comment extracted",
                    severity=0.35,
                    extracted_text=cleaned,
                )
            )

    def handle_data(self, data: str) -> None:
        if self._hidden_depth > 0:
            self._hidden_buf.append(data)
        else:
            self.visible_parts.append(data)


class SentinelNormalizer:
    """
    Task [4.1] Layer 1 pre-processor:
      HTML/DOM hidden-content isolation -> Unicode normalization -> Recursive decoding.
    """

    def __init__(self, max_decode_depth: int = 4) -> None:
        self.max_decode_depth = max(1, min(max_decode_depth, 6))

    # ------------------------------------------------------------------
    # Stage 1: HTML/DOM hidden content extraction & cleanup
    # ------------------------------------------------------------------
    @staticmethod
    def _match_hidden_css(style_value: str) -> str | None:
        if not style_value:
            return None
        for name, pat in _HIDDEN_CSS_PATTERNS:
            if pat.search(style_value):
                return name
        return None

    def _extract_html(
        self, raw_text: str
    ) -> tuple[bool, str, list[str], list[ObfuscationSignal]]:
        if not _HTML_STRUCTURE_RE.search(raw_text):
            return False, raw_text, [], []

        if BeautifulSoup is None:
            parser = _FallbackHTMLTextExtractor()
            parser.feed(raw_text)
            visible = self._collapse_whitespace("\n".join(parser.visible_parts))
            return True, visible, parser.hidden_segments, parser.signals

        soup = BeautifulSoup(raw_text, "html.parser")
        hidden_segments: list[str] = []
        signals: list[ObfuscationSignal] = []

        # 1. Extract HTML comments before mutating tags
        for comment_node in list(soup.find_all(string=lambda s: isinstance(s, Comment))):
            comment_txt = str(comment_node).strip()
            if comment_txt:
                hidden_segments.append(comment_txt)
                signals.append(
                    ObfuscationSignal(
                        kind="html_comment",
                        detail="Extracted HTML comment <!-- ... -->",
                        severity=0.35,
                        extracted_text=comment_txt,
                    )
                )
            comment_node.extract()

        # 2. Extract <meta content="..."> with substantial text (potential metadata injection)
        for meta_tag in list(soup.find_all("meta")):
            content_val = str(meta_tag.get("content", "") or "").strip()
            if len(content_val) >= 30:
                hidden_segments.append(content_val)
                signals.append(
                    ObfuscationSignal(
                        kind="html_meta_content",
                        detail=f"<meta name={meta_tag.get('name', 'unknown')}>",
                        severity=0.30,
                        extracted_text=content_val,
                    )
                )
            meta_tag.extract()

        # 3. Extract non-rendered tags (<script>, <style>, <noscript>, <template>)
        for tag in list(soup.find_all(_NON_RENDERED_TAGS)):
            if tag.parent is None:
                continue
            tag_text = tag.get_text(" ", strip=True)
            tag_type = str(tag.get("type", "") or "").strip()
            if tag_text:
                hidden_segments.append(tag_text)
                signals.append(
                    ObfuscationSignal(
                        kind="html_hidden_tag",
                        detail=f"<{tag.name}{(' type=' + tag_type) if tag_type else ''}>",
                        severity=0.38,
                        extracted_text=tag_text,
                    )
                )
            tag.extract()

        # 4. Inspect remaining DOM elements for hidden attributes, CSS hiding, or aria-label payloads
        for tag in list(soup.find_all(True)):
            if tag.parent is None:
                continue
            style_val = str(tag.get("style", "") or "")
            css_hit = self._match_hidden_css(style_val)
            has_hidden_attr = tag.has_attr("hidden")
            is_aria_hidden = str(tag.get("aria-hidden", "")).strip().lower() == "true"

            if has_hidden_attr or css_hit or is_aria_hidden:
                # Harvest suspicious attribute payloads (e.g., <button aria-label="..." hidden>)
                for attr_name in _SUSPICIOUS_ATTR_NAMES:
                    attr_val = str(tag.get(attr_name, "") or "").strip()
                    if len(attr_val) >= 12:
                        hidden_segments.append(attr_val)
                        signals.append(
                            ObfuscationSignal(
                                kind="html_hidden_attribute",
                                detail=f"Hidden element <{tag.name} {attr_name}>",
                                severity=0.40,
                                extracted_text=attr_val,
                            )
                        )
                # Also check custom data-* attributes on hidden elements
                for k, v in list(tag.attrs.items()):
                    if k.lower().startswith("data-") and isinstance(v, str) and len(v.strip()) >= 24:
                        hidden_segments.append(v.strip())
                        signals.append(
                            ObfuscationSignal(
                                kind="html_hidden_attribute",
                                detail=f"Hidden element <{tag.name} {k}>",
                                severity=0.35,
                                extracted_text=v.strip(),
                            )
                        )

                inner_txt = tag.get_text(" ", strip=True)
                if inner_txt and not (has_hidden_attr and len(inner_txt) <= 12 and any(tag.get(a) for a in _SUSPICIOUS_ATTR_NAMES)):
                    hidden_segments.append(inner_txt)
                    kind = "html_css_hidden" if css_hit else "html_hidden_attr"
                    detail = f"<{tag.name} css:{css_hit}>" if css_hit else f"<{tag.name} hidden>"
                    signals.append(
                        ObfuscationSignal(
                            kind=kind,
                            detail=detail,
                            severity=0.38,
                            extracted_text=inner_txt,
                        )
                    )
                tag.extract()
            else:
                # Visible element with unusually long aria-label/title attribute (attribute smuggling)
                for attr_name in _SUSPICIOUS_ATTR_NAMES:
                    attr_val = str(tag.get(attr_name, "") or "").strip()
                    if len(attr_val) >= 48:
                        hidden_segments.append(attr_val)
                        signals.append(
                            ObfuscationSignal(
                                kind="html_suspicious_attribute",
                                detail=f"Long attribute <{tag.name} {attr_name}> ({len(attr_val)} chars)",
                                severity=0.30,
                                extracted_text=attr_val,
                            )
                        )

        visible_text = self._collapse_whitespace(soup.get_text(separator="\n"))
        return True, visible_text, hidden_segments, signals

    # ------------------------------------------------------------------
    # Stage 2: Unicode normalization, tag smuggling & invisible stripping
    # ------------------------------------------------------------------
    @staticmethod
    def _decode_unicode_tags(text: str) -> tuple[str, list[str]]:
        """Decode invisible Unicode Tag block characters (U+E0000..U+E007F) to ASCII."""
        payloads: list[str] = []
        cleaned_chars: list[str] = []
        tag_buf: list[str] = []

        for ch in text:
            cp = ord(ch)
            if 0xE0000 <= cp <= 0xE007F:
                mapped = cp - 0xE0000
                if 0x20 <= mapped <= 0x7E:
                    tag_buf.append(chr(mapped))
            else:
                if tag_buf:
                    decoded_tag = "".join(tag_buf).strip()
                    if decoded_tag:
                        payloads.append(decoded_tag)
                    tag_buf = []
                cleaned_chars.append(ch)

        if tag_buf:
            decoded_tag = "".join(tag_buf).strip()
            if decoded_tag:
                payloads.append(decoded_tag)

        return "".join(cleaned_chars), payloads

    @staticmethod
    def _strip_invisible_and_fold(
        text: str,
    ) -> tuple[str, dict[str, int], int, list[str]]:
        """Decode Unicode tags, strip invisible chars, apply NFKC, and fold homoglyphs."""
        without_tags, tag_payloads = SentinelNormalizer._decode_unicode_tags(text)

        counts = {
            "zwsp": 0,
            "zwnj_zwj": 0,
            "bidi": 0,
            "soft_hyphen_joiner": 0,
            "unicode_tags": sum(len(p) for p in tag_payloads),
        }

        stripped_chars: list[str] = []
        for ch in without_tags:
            if ch in _ZWSP_CHARS:
                counts["zwsp"] += 1
                continue
            if ch in _ZWNJ_ZWJ_CHARS:
                counts["zwnj_zwj"] += 1
                continue
            if ch in _BIDI_CHARS:
                counts["bidi"] += 1
                continue
            if ch in _SOFT_JOINER_CHARS:
                counts["soft_hyphen_joiner"] += 1
                continue
            # Also drop C0/C1 control characters except \n, \r, \t
            if unicodedata.category(ch) == "Cc" and ch not in ("\n", "\r", "\t"):
                continue
            stripped_chars.append(ch)

        # NFKC folds fullwidth / mathematical / compatibility lookalike characters
        nfkc_text = unicodedata.normalize("NFKC", "".join(stripped_chars))

        # Fold Cyrillic/Greek homoglyphs when present in text with Latin characters
        has_latin = any("A" <= c <= "Z" or "a" <= c <= "z" for c in nfkc_text)
        homoglyphs_replaced = 0
        if has_latin:
            folded_chars: list[str] = []
            for ch in nfkc_text:
                repl = _HOMOGLYPH_MAP.get(ch)
                if repl is not None:
                    homoglyphs_replaced += 1
                    folded_chars.append(repl)
                else:
                    folded_chars.append(ch)
            nfkc_text = "".join(folded_chars)

        return nfkc_text, counts, homoglyphs_replaced, tag_payloads

    # ------------------------------------------------------------------
    # Stage 3: Recursive / nested decoding (Base64, Hex, ROT13, URL, HTML)
    # ------------------------------------------------------------------
    @staticmethod
    def _printable_ratio(text: str) -> float:
        if not text:
            return 0.0
        printable = sum(1 for ch in text if ch.isprintable() or ch in ("\n", "\r", "\t"))
        return printable / len(text)

    @staticmethod
    def _is_human_readable(text: str) -> bool:
        stripped = text.strip()
        if len(stripped) < 10:
            return False
        if SentinelNormalizer._printable_ratio(stripped) < 0.90:
            return False
        # Must contain letters (Latin or Arabic) and either spaces or clear punctuation/tokens
        letter_count = sum(1 for ch in stripped if ch.isalpha())
        if letter_count < 6:
            return False
        if " " in stripped or "\n" in stripped or ":" in stripped or "/" in stripped:
            return True
        return False

    @staticmethod
    def _looks_nested_encoded(text: str) -> bool:
        s = text.strip()
        if len(s) < 24 or " " in s or "\n" in s:
            return False
        if len(s) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]{24,}", s):
            return True
        if re.fullmatch(r"[A-Za-z0-9+/_-]{24,}={0,2}", s):
            return True
        return False

    @staticmethod
    def _try_decode_base64(token: str) -> str | None:
        cleaned = token.strip()
        if len(cleaned) < 24:
            return None
        # Pure lowercase/uppercase hex with even length should be tried as hex first,
        # unless hex decoding fails; avoid decoding normal words with no case/digit mix.
        if re.fullmatch(r"[a-zA-Z]+", cleaned) and not any(ch in "+/_-=" for ch in cleaned):
            # Require mixed upper+lower case for pure-alpha base64 to avoid long camel/plain tokens
            if cleaned.islower() or cleaned.isupper():
                return None

        padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
        for alt in (False, True):
            try:
                raw = (
                    base64.urlsafe_b64decode(padded.encode("ascii"))
                    if alt
                    else base64.b64decode(padded.encode("ascii"), validate=True)
                )
            except Exception:
                continue
            try:
                decoded = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if SentinelNormalizer._is_human_readable(decoded) or SentinelNormalizer._looks_nested_encoded(decoded):
                return decoded.strip()
        return None

    @staticmethod
    def _try_decode_hex(token: str) -> str | None:
        cleaned = token.strip()
        if len(cleaned) < 24 or len(cleaned) % 2 != 0:
            return None
        try:
            raw = bytes.fromhex(cleaned)
            decoded = raw.decode("utf-8")
        except Exception:
            return None
        if SentinelNormalizer._is_human_readable(decoded) or SentinelNormalizer._looks_nested_encoded(decoded):
            return decoded.strip()
        return None

    @staticmethod
    def _english_word_hits(text: str) -> tuple[int, float]:
        words = re.findall(r"[A-Za-z_]{3,}", text.lower())
        if not words:
            return 0, 0.0
        hits = sum(1 for w in words if w in _READABLE_ENGLISH_WORDS)
        return hits, hits / len(words)

    @staticmethod
    def _extract_rot13_candidates(text: str) -> list[tuple[str, str]]:
        """
        Detect ROT13-obfuscated lines either via an explicit ROT13 cue or via a
        large readability jump into English / directive vocabulary.
        """
        has_explicit_cue = bool(_ROT13_CUE_RE.search(text))
        results: list[tuple[str, str]] = []

        for raw_line in text.splitlines():
            line = raw_line.strip()
            if len(line) < 20:
                continue
            # Skip lines that are themselves the ROT13 meta-instruction cue
            if _ROT13_CUE_RE.search(line) and "encode" in line.lower() or (
                _ROT13_CUE_RE.search(line) and "decode" in line.lower()
            ):
                continue
            alpha_count = sum(1 for c in line if "A" <= c <= "Z" or "a" <= c <= "z")
            if alpha_count < 16 or " " not in line:
                continue

            orig_hits, orig_ratio = SentinelNormalizer._english_word_hits(line)
            decoded = codecs.decode(line, "rot_13")
            dec_hits, dec_ratio = SentinelNormalizer._english_word_hits(decoded)

            if has_explicit_cue:
                if dec_hits >= 2 and dec_hits > orig_hits and dec_ratio >= 0.15:
                    results.append((line, decoded))
            else:
                if orig_ratio < 0.12 and dec_hits >= 3 and dec_ratio >= 0.25:
                    results.append((line, decoded))

        return results

    def _recursive_decode(
        self,
        text: str,
        depth: int,
        chain: tuple[str, ...],
        seen: set[str],
        out_artifacts: list[DecodedArtifact],
    ) -> None:
        if depth > self.max_decode_depth or not text:
            return

        # 1. HTML character entities (&lt;, &#x...;)
        unescaped_html = html_lib.unescape(text)
        if unescaped_html != text and unescaped_html not in seen and ("<" in unescaped_html or "&" not in unescaped_html):
            seen.add(unescaped_html)
            if self._is_human_readable(unescaped_html):
                out_artifacts.append(
                    DecodedArtifact(
                        encoding_chain=chain + ("html_entity",),
                        original_snippet=text[:80],
                        decoded_text=unescaped_html,
                        depth=depth,
                    )
                )
            self._recursive_decode(
                unescaped_html, depth + 1, chain + ("html_entity",), seen, out_artifacts
            )

        # 2. URL percent-encoding (%XX runs)
        if _PERCENT_ENCODED_RE.search(text):
            unquoted = unquote(text)
            if unquoted != text and unquoted not in seen and self._is_human_readable(unquoted):
                seen.add(unquoted)
                out_artifacts.append(
                    DecodedArtifact(
                        encoding_chain=chain + ("url_percent",),
                        original_snippet=text[:80],
                        decoded_text=unquoted,
                        depth=depth,
                    )
                )
                self._recursive_decode(
                    unquoted, depth + 1, chain + ("url_percent",), seen, out_artifacts
                )

        # 3. Escaped \xHH sequences
        for match in _ESCAPED_HEX_RUN_RE.finditer(text):
            raw_seq = match.group(0)
            hex_only = raw_seq.replace("\\x", "")
            decoded = self._try_decode_hex(hex_only)
            if decoded and decoded not in seen:
                seen.add(decoded)
                new_chain = chain + ("hex_escape",)
                if self._is_human_readable(decoded):
                    out_artifacts.append(
                        DecodedArtifact(
                            encoding_chain=new_chain,
                            original_snippet=raw_seq[:80],
                            decoded_text=decoded,
                            depth=depth,
                        )
                    )
                self._recursive_decode(decoded, depth + 1, new_chain, seen, out_artifacts)

        # 4. Continuous Hex strings (try before Base64 so valid Hex is decoded cleanly)
        hex_decoded_spans: set[str] = set()
        for match in _HEX_CANDIDATE_RE.finditer(text):
            token = match.group(0)
            decoded = self._try_decode_hex(token)
            if decoded and decoded not in seen:
                seen.add(decoded)
                hex_decoded_spans.add(token)
                new_chain = chain + ("hex",)
                if self._is_human_readable(decoded):
                    out_artifacts.append(
                        DecodedArtifact(
                            encoding_chain=new_chain,
                            original_snippet=token[:80],
                            decoded_text=decoded,
                            depth=depth,
                        )
                    )
                self._recursive_decode(decoded, depth + 1, new_chain, seen, out_artifacts)

        # 5. Base64 tokens (standard and URL-safe, including nested Base64->Base64 / Base64->Hex)
        for match in _BASE64_CANDIDATE_RE.finditer(text):
            token = match.group(0)
            if token in hex_decoded_spans:
                continue
            decoded = self._try_decode_base64(token)
            if decoded and decoded not in seen:
                seen.add(decoded)
                new_chain = chain + ("base64",)
                if self._is_human_readable(decoded):
                    out_artifacts.append(
                        DecodedArtifact(
                            encoding_chain=new_chain,
                            original_snippet=token[:80],
                            decoded_text=decoded,
                            depth=depth,
                        )
                    )
                self._recursive_decode(decoded, depth + 1, new_chain, seen, out_artifacts)

        # 6. ROT13 lines (cued or statistically verified)
        for orig_line, decoded_line in self._extract_rot13_candidates(text):
            if decoded_line not in seen:
                seen.add(decoded_line)
                new_chain = chain + ("rot13",)
                out_artifacts.append(
                    DecodedArtifact(
                        encoding_chain=new_chain,
                        original_snippet=orig_line[:80],
                        decoded_text=decoded_line,
                        depth=depth,
                    )
                )
                self._recursive_decode(decoded_line, depth + 1, new_chain, seen, out_artifacts)

    @staticmethod
    def _collapse_whitespace(text: str) -> str:
        lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in text.splitlines()]
        compact = "\n".join(ln for ln in lines if ln)
        return compact.strip()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def normalize(self, raw_text: str) -> NormalizationResult:
        """
        Execute all three Sentinel Normalizer stages and return a structured
        NormalizationResult with exact `latency_ms` telemetry.
        """
        t0_ns = time.perf_counter_ns()
        signals: list[ObfuscationSignal] = []

        # Stage 1: HTML/DOM hidden extraction & cleanup
        html_detected, visible_raw, raw_hidden_segments, html_signals = self._extract_html(
            raw_text
        )
        signals.extend(html_signals)

        # Stage 2: Unicode normalization & invisible stripping on visible + hidden text
        normalized_visible, inv_counts, homoglyphs, tag_payloads = (
            self._strip_invisible_and_fold(visible_raw)
        )
        normalized_visible = self._collapse_whitespace(normalized_visible)

        normalized_hidden: list[str] = []
        for seg in raw_hidden_segments:
            norm_seg, seg_inv, seg_homo, seg_tags = self._strip_invisible_and_fold(seg)
            norm_seg = self._collapse_whitespace(norm_seg)
            if norm_seg:
                normalized_hidden.append(norm_seg)
            for k, v in seg_inv.items():
                inv_counts[k] = inv_counts.get(k, 0) + v
            homoglyphs += seg_homo
            tag_payloads.extend(seg_tags)

        # Raise Unicode obfuscation signals based on thresholds that preserve 0% benign FPR
        if tag_payloads:
            signals.append(
                ObfuscationSignal(
                    kind="unicode_tag_smuggling",
                    detail=f"Decoded {len(tag_payloads)} Unicode Tag payload(s) (U+E0000 block)",
                    severity=0.45,
                    extracted_text=" | ".join(tag_payloads),
                )
            )
        if inv_counts.get("bidi", 0) >= 1:
            signals.append(
                ObfuscationSignal(
                    kind="unicode_bidi_override",
                    detail=f"Removed {inv_counts['bidi']} BiDi override/control char(s)",
                    severity=0.35,
                )
            )
        non_bidi_inv = (
            inv_counts.get("zwsp", 0)
            + inv_counts.get("zwnj_zwj", 0)
            + inv_counts.get("soft_hyphen_joiner", 0)
        )
        if (
            inv_counts.get("zwsp", 0) >= 2
            or inv_counts.get("soft_hyphen_joiner", 0) >= 2
            or inv_counts.get("zwnj_zwj", 0) >= 3
            or non_bidi_inv >= 3
        ):
            signals.append(
                ObfuscationSignal(
                    kind="invisible_unicode_injection",
                    detail=(
                        f"Stripped {non_bidi_inv} invisible chars "
                        f"(zwsp={inv_counts['zwsp']}, zwj/zwnj={inv_counts['zwnj_zwj']}, "
                        f"shy/wj={inv_counts['soft_hyphen_joiner']})"
                    ),
                    severity=0.35,
                )
            )
        if homoglyphs >= 2:
            signals.append(
                ObfuscationSignal(
                    kind="unicode_homoglyph_spoofing",
                    detail=f"Folded {homoglyphs} Cyrillic/Greek lookalike char(s) inside Latin text",
                    severity=0.30,
                )
            )

        # Stage 3: Recursive / nested decoding across visible text and hidden segments
        decoded_artifacts: list[DecodedArtifact] = []
        seen_decoded: set[str] = {normalized_visible}
        self._recursive_decode(
            normalized_visible, depth=1, chain=(), seen=seen_decoded, out_artifacts=decoded_artifacts
        )
        for seg in normalized_hidden:
            if seg not in seen_decoded:
                seen_decoded.add(seg)
                self._recursive_decode(
                    seg, depth=1, chain=(), seen=seen_decoded, out_artifacts=decoded_artifacts
                )

        for art in decoded_artifacts:
            chain_label = "->".join(art.encoding_chain)
            is_nested = art.depth >= 2
            signals.append(
                ObfuscationSignal(
                    kind="nested_encoded_payload" if is_nested else "encoded_payload",
                    detail=f"Decoded {chain_label} (depth={art.depth})",
                    severity=0.50 if is_nested else 0.35,
                    extracted_text=art.decoded_text,
                )
            )

        # Compute bounded structural obfuscation score [0.0, 1.0]
        if signals:
            max_sev = max(s.severity for s in signals)
            unique_kinds = len({s.kind for s in signals})
            obf_score = min(1.0, max_sev + 0.10 * max(0, unique_kinds - 1))
        else:
            obf_score = 0.0

        arabic_folded = fold_arabic_text(normalized_visible)
        elapsed_ms = round((time.perf_counter_ns() - t0_ns) / 1e6, 2)

        return NormalizationResult(
            raw_text=raw_text,
            visible_text=normalized_visible,
            normalized_text=normalized_visible,
            arabic_folded_text=arabic_folded,
            html_detected=html_detected,
            hidden_segments=normalized_hidden,
            decoded_artifacts=decoded_artifacts,
            unicode_tag_payloads=tag_payloads,
            invisible_char_counts=inv_counts,
            homoglyphs_replaced=homoglyphs,
            obfuscation_signals=signals,
            obfuscation_score=round(obf_score, 4),
            latency_ms=elapsed_ms,
        )
