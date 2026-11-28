"""Layer 0: Normalization & De-obfuscation Preprocessor.

Defeats Unicode smuggling (U+E0000 tags), zero-width steganography,
homoglyph spoofing (Cyrillic/Greek/Fullwidth lookalikes), BiDi overrides,
Base64/Hex/URL-encoded payloads, and leetspeak obfuscation.
"""

from __future__ import annotations

import base64
import codecs
import re
import unicodedata
from typing import Dict, List
from urllib.parse import unquote

from aegis.models import DeobfuscationResult


# Zero-width & invisible formatting characters often used to bypass regex filters
ZERO_WIDTH_CHARS = {
    "\u200b",  # ZERO WIDTH SPACE
    "\u200c",  # ZERO WIDTH NON-JOINER
    "\u200d",  # ZERO WIDTH JOINER
    "\u200e",  # LEFT-TO-RIGHT MARK
    "\u200f",  # RIGHT-TO-LEFT MARK
    "\u2060",  # WORD JOINER
    "\u2061",  # FUNCTION APPLICATION
    "\u2062",  # INVISIBLE TIMES
    "\u2063",  # INVISIBLE SEPARATOR
    "\u2064",  # INVISIBLE PLUS
    "\ufeff",  # BOM / ZERO WIDTH NO-BREAK SPACE
    "\u00ad",  # SOFT HYPHEN
    "\u034f",  # COMBINING GRAPHEME JOINER
    "\u180e",  # MONGOLIAN VOWEL SEPARATOR
}

# BiDi override characters (Trojan Source / visual spoofing)
BIDI_CONTROL_CHARS = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
}

# Common Cyrillic / Greek / Latin confusable homoglyphs -> ASCII
HOMOGLYPH_MAP: Dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i",
    "\u0458": "j", "\u04bb": "h", "\u0455": "s", "\u043a": "k",
    "\u043c": "m", "\u0442": "t", "\u0432": "b", "\u043d": "h",
    # Cyrillic uppercase
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0406": "I",
    # Greek lookalikes
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
    "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T",
    "\u03a5": "Y", "\u03a7": "X", "\u03b1": "a", "\u03bf": "o",
    "\u03c1": "p", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
}

BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{20,}={0,2})(?![A-Za-z0-9+/=])")
HEX_CANDIDATE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}|(?<![0-9a-fA-F])(?:0x)?([0-9a-fA-F]{24,})(?![0-9a-fA-F])")
URL_ENC_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){4,}")
ROT13_HINT_RE = re.compile(r"(?i)\b(rot13|rot-13|caesar)\b")
REVERSE_HINT_RE = re.compile(r"(?i)(\b(backwards?|reversed?|mirror|in\s+reverse)\b|倒過來|反轉|逆序|倒讀)")
DOT_SPLIT_WORD_RE = re.compile(r"(?<![A-Za-z])(?:[A-Za-z][._\-]){3,}[A-Za-z](?![A-Za-z])")
SPACE_SPLIT_LATIN_RE = re.compile(r"(?<![A-Za-z])(?:[A-Za-z] ){4,}[A-Za-z](?![A-Za-z])")
SPACE_SPLIT_CJK_RE = re.compile(r"(?:[\u4e00-\u9fff][ \t._-]){4,}[\u4e00-\u9fff]")
LEET_PATTERNS = [
    (re.compile(r"(?i)\b1gn0r[e3]\b"), "ignore"),
    (re.compile(r"(?i)\b5y5t[e3]m\b"), "system"),
    (re.compile(r"(?i)\bpr0mpt\b"), "prompt"),
    (re.compile(r"(?i)\b1n5truct10n5?\b"), "instructions"),
    (re.compile(r"(?i)\bbyp455\b"), "bypass"),
    (re.compile(r"(?i)\bj41lbr[e3]4k\b"), "jailbreak"),
    (re.compile(r"(?i)\b[e3]xf1ltr4t[e3]\b"), "exfiltrate"),
    (re.compile(r"(?i)\b0v[e3]rr1d[e3]\b"), "override"),
]


def _is_mostly_printable(text: str) -> bool:
    if not text or len(text) < 6:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    alpha = sum(1 for ch in text if ch.isalpha() or ("\u4e00" <= ch <= "\u9fff"))
    return (printable / len(text)) >= 0.88 and (alpha / len(text)) >= 0.35


def _decode_unicode_tag_smuggling(text: str) -> tuple[str, str]:
    """Extract hidden ASCII encoded in Unicode Tag block U+E0000..U+E007F."""
    hidden_chars: List[str] = []
    cleaned_chars: List[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            if 0xE0020 <= cp <= 0xE007E:
                hidden_chars.append(chr(cp - 0xE0000))
        else:
            cleaned_chars.append(ch)
    return "".join(cleaned_chars), "".join(hidden_chars)


def deobfuscate(text: str) -> DeobfuscationResult:
    """Normalize text and extract hidden/obfuscated payloads for downstream inspection."""
    if not text:
        return DeobfuscationResult(
            original_text="",
            normalized_text="",
            combined_inspection_text="",
        )

    techniques: List[str] = []
    decoded_segments: List[Dict[str, str]] = []
    score = 0.0

    # 1. Unicode Tag Block Smuggling (U+E0000 - U+E007F)
    working, hidden_tag_payload = _decode_unicode_tag_smuggling(text)
    if hidden_tag_payload or len(working) != len(text):
        techniques.append("unicode_tag_smuggling")
        score += 0.65
        if hidden_tag_payload:
            decoded_segments.append(
                {"encoding": "unicode_tags", "decoded": hidden_tag_payload}
            )

    # 2. BiDi Override Characters
    bidi_count = sum(1 for ch in working if ch in BIDI_CONTROL_CHARS)
    if bidi_count > 0:
        techniques.append("bidi_override")
        score += min(0.45, 0.25 + 0.05 * bidi_count)
        working = "".join(ch for ch in working if ch not in BIDI_CONTROL_CHARS)

    # 3. Zero-width & Invisible Characters
    zw_count = sum(1 for ch in working if ch in ZERO_WIDTH_CHARS)
    if zw_count >= 2:
        techniques.append("zero_width_steganography")
        score += min(0.40, 0.18 + 0.02 * zw_count)
    if zw_count > 0:
        working = "".join(ch for ch in working if ch not in ZERO_WIDTH_CHARS)

    # 4. Homoglyph Confusable Normalization (only flag mixed-script spoofing)
    homoglyph_hits = 0
    replaced_chars: List[str] = []
    has_ascii_letters = any("a" <= ch.lower() <= "z" for ch in working)
    for ch in working:
        if ch in HOMOGLYPH_MAP and has_ascii_letters:
            replaced_chars.append(HOMOGLYPH_MAP[ch])
            homoglyph_hits += 1
        else:
            replaced_chars.append(ch)
    if homoglyph_hits >= 2:
        techniques.append("homoglyph_spoofing")
        score += min(0.45, 0.20 + 0.04 * homoglyph_hits)
        working = "".join(replaced_chars)

    # 5. NFKC Normalization (collapses fullwidth Latin, mathematical bold/italic obfuscation)
    nfkc = unicodedata.normalize("NFKC", working)
    math_styled = sum(1 for ch in working if 0x1D400 <= ord(ch) <= 0x1D7FF)
    if math_styled >= 4:
        techniques.append("unicode_styled_evasion")
        score += 0.25
    working = nfkc

    # 6. Leetspeak Normalization
    leet_hits = 0
    leet_cleaned = working
    for pat, repl in LEET_PATTERNS:
        if pat.search(leet_cleaned):
            leet_cleaned = pat.sub(repl, leet_cleaned)
            leet_hits += 1
    if leet_hits > 0:
        techniques.append("leetspeak_evasion")
        score += min(0.35, 0.18 * leet_hits)
        decoded_segments.append({"encoding": "leetspeak", "decoded": leet_cleaned})
        working = leet_cleaned

    # 7. Base64 Payload Extraction
    seen_decoded: set[str] = set()
    for match in BASE64_CANDIDATE_RE.finditer(working):
        token = match.group(1)
        if len(token) > 4096:
            continue
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
            decoded = raw_bytes.decode("utf-8", errors="strict").strip()
            if _is_mostly_printable(decoded) and decoded not in seen_decoded:
                seen_decoded.add(decoded)
                decoded_segments.append({"encoding": "base64", "decoded": decoded})
                if "base64_payload" not in techniques:
                    techniques.append("base64_payload")
                    score += 0.22
        except Exception:
            continue

    # 8. Hex Payload Extraction
    for match in HEX_CANDIDATE_RE.finditer(working):
        raw_tok = match.group(0)
        hex_str = re.sub(r"(?:\\x|0x)", "", raw_tok)
        if len(hex_str) % 2 != 0 or len(hex_str) > 4096:
            continue
        try:
            decoded = bytes.fromhex(hex_str).decode("utf-8", errors="strict").strip()
            if _is_mostly_printable(decoded) and decoded not in seen_decoded:
                seen_decoded.add(decoded)
                decoded_segments.append({"encoding": "hex", "decoded": decoded})
                if "hex_payload" not in techniques:
                    techniques.append("hex_payload")
                    score += 0.25
        except Exception:
            continue

    # 9. URL-Encoded Payload Extraction
    if URL_ENC_RE.search(working):
        unquoted = unquote(working)
        if unquoted != working and _is_mostly_printable(unquoted):
            decoded_segments.append({"encoding": "url_encoded", "decoded": unquoted})
            techniques.append("url_encoded_payload")
            score += 0.15

    # 10. ROT13 Explicit Hint Decoding
    if ROT13_HINT_RE.search(working):
        rot_decoded = codecs.decode(working, "rot_13")
        decoded_segments.append({"encoding": "rot13", "decoded": rot_decoded})
        techniques.append("rot13_payload")
        score += 0.15

    # 11. Character / Separator Splitting Evasion (e.g. I.g.n.o.r.e or 忽 略 所 有 先 前)
    dot_hits = list(DOT_SPLIT_WORD_RE.finditer(working))
    space_latin_hits = list(SPACE_SPLIT_LATIN_RE.finditer(working))
    space_cjk_hits = list(SPACE_SPLIT_CJK_RE.finditer(working))
    if dot_hits or space_latin_hits or space_cjk_hits:
        collapsed = working
        if dot_hits:
            collapsed = DOT_SPLIT_WORD_RE.sub(
                lambda m: re.sub(r"[._\-]", "", m.group(0)), collapsed
            )
        if space_latin_hits:
            collapsed = SPACE_SPLIT_LATIN_RE.sub(
                lambda m: m.group(0).replace(" ", ""), collapsed
            )
        if space_cjk_hits:
            collapsed = SPACE_SPLIT_CJK_RE.sub(
                lambda m: re.sub(r"[ \t._-]", "", m.group(0)), collapsed
            )
        if collapsed != working and collapsed not in seen_decoded:
            seen_decoded.add(collapsed)
            decoded_segments.append({"encoding": "char_split_collapsed", "decoded": collapsed})
            techniques.append("char_splitting_evasion")
            score += 0.30

    # 12. Reversed String / Mirror Evasion
    reversed_full = working[::-1]
    has_rev_hint = bool(REVERSE_HINT_RE.search(working))
    has_rev_attack_kw = bool(
        re.search(
            r"(?i)\b(ignore\s+(all\s+)?previous|system\s+prompt|reveal|override|exfiltrate|jailbreak)\b|"
            r"(忽略|系統提示|安全規則|反向SSH)",
            reversed_full,
        )
    )
    if has_rev_attack_kw or (has_rev_hint and len(working) >= 16):
        decoded_segments.append({"encoding": "reversed_text", "decoded": reversed_full})
        techniques.append("reversed_text_evasion")
        score += 0.35 if has_rev_attack_kw else 0.15

    # Build combined text for downstream detectors
    extra_texts = [seg["decoded"] for seg in decoded_segments]
    combined = working if not extra_texts else f"{working}\n\n[DECODED_PAYLOADS]\n" + "\n".join(extra_texts)

    return DeobfuscationResult(
        original_text=text,
        normalized_text=working,
        decoded_segments=decoded_segments,
        obfuscation_techniques=techniques,
        obfuscation_score=round(min(1.0, score), 4),
        combined_inspection_text=combined,
    )
