"""Bounded curl/wget option inspection. This never executes or allows a command.

Known argv forms get case-sensitive option/argument handling. Unknown options or
unresolved syntax require review; other shell/firewall/taint controls still apply.
Embedded interpreters retain a conservative signature fallback, not an AST claim.
"""

from __future__ import annotations

from dataclasses import dataclass
import re


@dataclass(frozen=True)
class NetworkCLIResult:
    evidence: str | None = None
    uncertain: bool = False


_MARKER = re.compile(r"(?i)\b(?:curl|wget)(?:\.exe)?\b")
_WINDOWS_PREFIX = re.compile(r"(?i)(?:[A-Z]:\\|\\\\)")
_WINDOWS_BINARY = re.compile(r"(?i)\\(?:curl|wget)(?:\.exe)?\b")
_CURL_MARKER = re.compile(r"(?i)\bcurl(?:\.exe)?\b")
_WGET_MARKER = re.compile(r"(?i)\bwget(?:\.exe)?\b")
_CURL_FALLBACK_FLAGS = re.compile(
    r"(?:\s|['\"])(?:"
    r"-[A-Za-z]*[dFT]|--(?:data(?:-ascii|-binary|-raw|-urlencode)?|form(?:-string)?|upload-file|json|"
    r"url-query)(?=[=\s'\"]|$))"
)
_WGET_FALLBACK_FLAGS = re.compile(r"(?:\s|['\"])--(?:post-data|post-file|body-data|body-file)(?=[=\s'\"]|$)")
_SEPARATORS = frozenset(";&|()\n")
_REDIRECTION = re.compile(r"^\d*([<>].*)$")
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


@dataclass(frozen=True)
class _Token:
    value: str
    operator: bool = False


def _fallback(command: str) -> str | None:
    # One marker/option scan per line and tool, without a greedy suffix search
    # repeated from every occurrence of a command name.
    for line in command.splitlines():
        for marker, flags in ((_CURL_MARKER, _CURL_FALLBACK_FLAGS), (_WGET_MARKER, _WGET_FALLBACK_FLAGS)):
            start = marker.search(line)
            if start:
                match = flags.search(line, start.end())
                if match:
                    return line[start.start():match.end()][:180]
    return None


def _tokens(command: str) -> list[_Token]:
    """POSIX lexical subset preserving whether operators were quoted/escaped.

    Does not expand variables, command substitutions, here-documents or aliases.
    Those remain unresolved and require review; this is not shell execution.
    """
    out: list[_Token] = []
    word: list[str] = []
    started = quoted = False
    quote = None
    i = 0

    def flush() -> None:
        nonlocal started, quoted
        if started:
            out.append(_Token("".join(word)))
        word.clear()
        started = quoted = False
        if len(out) > 2048:
            raise ValueError("Shell token budget exceeded")

    while i < len(command):
        char = command[i]
        if quote == "'":
            if char == "'":
                quote = None
            else:
                word.append(char)
            i += 1
            continue
        if char == "\\" and quote != "'":
            if i + 1 >= len(command):
                raise ValueError("Incomplete shell escape")
            following = command[i + 1]
            if quote == '"' and following not in '$`"\\\n':
                word.append("\\")
                i += 1
                continue
            if following != "\n":
                started = quoted = True
                word.append(following)
            i += 2
            continue
        if quote == '"':
            if char == '"':
                quote = None
            else:
                word.append(char)
            i += 1
            continue
        if char in "'\"":
            quote = char
            started = quoted = True
        elif char == "#" and not started:
            end = command.find("\n", i)
            i = len(command) if end < 0 else end
            continue
        elif char in " \t\r":
            flush()
        elif char in ";&|()<>\n":
            prefix = ""
            if char in "<>" and word and not quoted and all(c.isdigit() for c in word):
                prefix = "".join(word)
                word.clear()
                started = False
            flush()
            end = i + 1
            if char != "\n":
                while end < len(command) and command[end] in ";&|()<>":
                    end += 1
            out.append(_Token(prefix + command[i:end], operator=True))
            i = end
            continue
        else:
            started = True
            word.append(char)
        i += 1
    if quote is not None:
        raise ValueError("Incomplete shell quote")
    flush()
    return out


def _without_redirections(segment: list[_Token]) -> tuple[list[str], bool]:
    argv: list[str] = []
    uncertain = False
    index = 0
    while index < len(segment):
        token = segment[index]
        index += 1
        redirection = _REDIRECTION.fullmatch(token.value) if token.operator else None
        if redirection:
            uncertain |= redirection[1] not in {"<", ">", ">>", "<&", ">&", "<>"}
            if index >= len(segment) or segment[index].operator:
                uncertain = True
            else:
                index += 1
        else:
            argv.append(token.value)
    return argv, uncertain

_CURL_UPLOAD = frozenset({"--data", "--data-ascii", "--data-binary", "--data-raw", "--data-urlencode",
                          "--form", "--form-string", "--upload-file", "--json", "--url-query"})
_WGET_UPLOAD = frozenset({"--post-data", "--post-file", "--body-data", "--body-file"})
_CURL_VALUES = frozenset({
    "--header", "--proxy-header", "--user-agent", "--output", "--output-dir", "--dump-header", "--url",
    "--request", "--request-target", "--config", "--user", "--proxy-user", "--proxy", "--referer",
    "--cookie", "--cookie-jar", "--cert", "--key", "--cacert", "--capath", "--connect-timeout",
    "--max-time", "--retry", "--retry-delay", "--retry-max-time", "--max-redirs", "--limit-rate",
    "--range", "--resolve", "--connect-to", "--interface", "--noproxy", "--stderr", "--write-out",
    "--continue-at", "--ftp-port", "--quote", "--telnet-option", "--speed-time", "--speed-limit",
    "--time-cond", "--trace", "--trace-ascii", "--proto", "--proto-redir", "--proto-default",
})
_CURL_FLAGS = frozenset({
    "--silent", "--show-error", "--fail", "--fail-with-body", "--fail-early", "--location",
    "--head", "--include", "--verbose", "--version", "--help", "--manual", "--remote-name",
    "--remote-time", "--compressed", "--insecure", "--ipv4", "--ipv6", "--get", "--globoff",
    "--disable", "--next", "--http1.0", "--http1.1", "--http2", "--http3", "--path-as-is",
    "--progress-bar", "--no-progress-meter", "--no-buffer", "--create-dirs", "--location-trusted",
})
_WGET_VALUES = frozenset({
    "--output-document", "--output-file", "--append-output", "--directory-prefix", "--header",
    "--user-agent", "--referer", "--input-file", "--execute", "--timeout", "--tries", "--wait",
    "--limit-rate", "--method", "--user", "--password", "--http-user", "--http-password",
    "--load-cookies", "--save-cookies", "--ca-certificate", "--certificate", "--private-key",
})
_WGET_FLAGS = frozenset({"--quiet", "--verbose", "--debug", "--version", "--help", "--continue",
                         "--spider", "--recursive", "--timestamping", "--no-check-certificate",
                         "--no-verbose", "--force-html"})
_CURL_SHORT_VALUES = frozenset("AbcCDEeHhKmoPQrtuUwXxYyz")
_CURL_SHORT_FLAGS = frozenset("aBfGgIiJjLlkMnNOopqRSsVvZ012346#:") - {"o"}
_WGET_SHORT_VALUES = frozenset("oaOtPTwQleDARBUIXYi")
_WGET_SHORT_FLAGS = frozenset("qvdcNrnHkpFhVS")


def _argv(argv: list[str], binary: str) -> NetworkCLIResult:
    curl = binary == "curl"
    upload = _CURL_UPLOAD if curl else _WGET_UPLOAD
    values = _CURL_VALUES if curl else _WGET_VALUES
    flags = _CURL_FLAGS if curl else _WGET_FLAGS
    short_values = _CURL_SHORT_VALUES if curl else _WGET_SHORT_VALUES
    short_flags = _CURL_SHORT_FLAGS if curl else _WGET_SHORT_FLAGS
    uncertain = False
    i = 0
    while i < len(argv):
        token = argv[i]
        i += 1
        if token == "--":
            break
        uncertain |= "$" in token or "`" in token
        if token.startswith("--"):
            option, equals, value = token.partition("=")
            if option in upload:
                return NetworkCLIResult(f"{binary} {option}", uncertain)
            if not curl and any(name.startswith(option) for name in upload):
                # wget supports abbreviated long options. Do not treat a possible
                # upload abbreviation as a proven download: keep it for review.
                uncertain = True
            if option in values:
                if not equals:
                    if i >= len(argv):
                        uncertain = True
                        continue
                    value, i = argv[i], i + 1
                if curl and option in {"--header", "--proxy-header"} and value.startswith("@"):
                    return NetworkCLIResult(f"curl {option} @file", uncertain)
                uncertain |= not curl and option == "--execute"
                uncertain |= "$" in value or "`" in value
            elif option not in flags and not (option.startswith("--no-") and "--" + option[5:] in flags):
                uncertain = True  # never guess arity or consume a following token
            continue
        if not token.startswith("-") or token == "-":
            continue
        for offset, letter in enumerate(token[1:], start=1):
            if curl and letter in "dFT":
                return NetworkCLIResult(f"curl -{letter}", uncertain)
            if letter in short_values:
                value = token[offset + 1:]
                if not value:
                    if i >= len(argv):
                        uncertain = True
                        break
                    value, i = argv[i], i + 1
                if curl and letter == "H" and value.startswith("@"):
                    return NetworkCLIResult("curl -H @file", uncertain)
                uncertain |= not curl and letter == "e"
                uncertain |= "$" in value or "`" in value
                break
            if letter not in short_flags:
                uncertain = True
                break  # unknown arity: do not reinterpret the same token's suffix
    return NetworkCLIResult(uncertain=uncertain)


def inspect_network_cli(command: str) -> NetworkCLIResult:
    if len(command) > 65536:
        return NetworkCLIResult(uncertain=True)
    if _WINDOWS_PREFIX.search(command) and _WINDOWS_BINARY.search(command):
        # POSIX lexical rules are not cmd.exe/PowerShell. Preserve conservative signatures
        # and require review instead of stripping native unquoted backslashes.
        return NetworkCLIResult(_fallback(command), uncertain=True)
    try:
        segments: list[list[_Token]] = [[]]
        for token in _tokens(command):
            if token.operator and set(token.value) <= _SEPARATORS:
                segments.append([])
            else:
                segments[-1].append(token)
    except ValueError:
        return NetworkCLIResult(_fallback(command), uncertain=True)
    uncertain = False
    for segment in segments:
        segment, redirection_review = _without_redirections(segment)
        uncertain |= redirection_review
        start = 0
        while start < len(segment) and (_ASSIGNMENT.match(segment[start]) or segment[start] in {
                "sudo", "env", "command", "exec", "nohup"}):
            start += 1
        if start >= len(segment):
            continue
        binary = re.split(r"[/\\]", segment[start])[-1].lower().removesuffix(".exe")
        if binary in {"curl", "wget"}:
            result = _argv(segment[start + 1:], binary)
            if result.evidence:
                return result
            uncertain |= result.uncertain
        elif any(_MARKER.search(token) for token in segment):
            # An embedded interpreter or unsupported wrapper is not a proven argv.
            hit = _fallback(" ".join(segment))
            if hit:
                return NetworkCLIResult(hit, uncertain=True)
            uncertain = True
    return NetworkCLIResult(uncertain=uncertain)
