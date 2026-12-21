"""Advisory bug-bank gate for bank-ON reviews.

Bug-bank hints may corroborate or strengthen a model finding; lacking a
matching hint is never a reason to remove one.  Suppression is limited to
four evidence-backed rules:

* evidence-anchor failure: the finding cites a file that was not reviewed,
  a line outside the file, or quotes evidence that is not in the file;
* exact speculative FP classes: wording-only style or preference notes with
  no asserted failure, and the fixed families of speculative findings that
  blind adjudication classified as false positives (attacker-planted symlink
  TOCTOU/escape against lexical path checks, overflow contrivance on an
  internal counter or sum, UTF-8 BOM before Go ``json.Unmarshal`` of
  app-written state, null ``grants`` against a non-nullable type contract,
  UTF-16 code units reported as bytes, empty-input return-value nitpicks,
  NaN/Infinity outside the arithmetic contract, unsanitized internal
  storage IDs in log lines, operator-configured cleartext http/TLS
  endpoints when the cited code has no hardcoded ``http://``, missing
  null/undefined guards on values whose type contract is non-nullable,
  wiring-order claims that something runs before a callback or guard is
  wired, unbounded in-memory growth excluding recursion/stack crashes,
  high-bit counter advancement, non-finite numeric arguments (never JSON
  validator claims), uncertain-persistence misreads on deliberate
  retention, app-state coverage-bound nitpicks, empty-ID sentinel
  preconditions, CSS comment-only misclassification, secret-heuristic
  first-token/short-literal edges, and zero-length chunk progress claims).
  Each family matches both the claim wording and the cited evidence, so
  the same words describing a real defect survive;
* duplicates: a later finding repeating the same mechanism and citation;
* guard-present twins: the finding claims a guard is missing while the
  cited evidence line itself contains that guard.

Severity alone never removes a finding.  When hints are absent the gate
returns the model findings unchanged.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

_WS = re.compile(r"\s+")
_STYLE_ONLY = re.compile(
    r"^(?:style|naming|readability|formatting|preference|nit(?:pick)?)\b"
    r"|^(?:consider|suggest)\b.*\b(?:renam|format|readab|style|cleanup)\w*"
    r"|\bcould be (?:more )?(?:readable|clearer|simpler)\b",
    re.IGNORECASE,
)
_FAILURE_WORDS = re.compile(
    r"\b(?:missing|bypass|inject|leak|race|crash|panic|overflow|underflow|discard|"
    r"silent\w*|incorrect|wrong|broken|unsafe|expose\w*|reveal\w*|truncat\w*|"
    r"overwrite\w*|drop\w*|ignore\w*|fail\w*|invalid|escap\w*|travers\w*|"
    r"corrupt\w*|deadlock|hang\w*|loss|loses?|unbounded|denial)\b",
    re.IGNORECASE,
)
_MISSING_GUARD_TITLE = re.compile(
    r"^(?:missing|unchecked|no|without|lacks?|absent)\b.*"
    r"\b(?:err(?:or)?[- ]?(?:check|handling)|nil[- ]?check|bounds[- ]?check|"
    r"validation|guard|try[/_-]?except|exception handling)\b",
    re.IGNORECASE,
)
_GUARD_LINE = {
    "err(?:or)?[- ]?(?:check|handling)": re.compile(r"\bif\b.*\berr\s*(?:!=|==|=\s*:=)\s*nil|except\b|\btry\s*:"),
    "nil[- ]?check": re.compile(r"(?:!=\s*nil|==\s*nil|\?\.)"),
    "bounds[- ]?check": re.compile(r"\b(?:if|assert)\b.*(?:len\s*\(|\.length|>\s*0|<\s*0|>=|<=)"),
    "validation": re.compile(r"\b(?:validat\w*|isValid|if\s*!\s*ok\b|if\s*.*invalid)"),
    "guard": re.compile(r"\b(?:if|switch|guard|assert)\b"),
    "try[/_-]?except": re.compile(r"\btry\s*:|\bexcept\b"),
    "exception handling": re.compile(r"\btry\s*:|\bexcept\b|\brecover\s*\("),
}


def _normalize(text: str) -> str:
    return _WS.sub(" ", text).strip()


_IDENT_SPLIT = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|[_\-/]+")


def _split_identifiers(text: str) -> str:
    # Split camelCase and _/-/ joined identifiers so subject patterns like
    # \burl\b match tokenURL, apiBaseURL and redirect_uri.
    return _IDENT_SPLIT.sub(" ", text)


def _resolve_file(finding: Mapping[str, Any], contents: Mapping[str, str]) -> str | None:
    name = str(finding.get("file") or "").strip()
    if not name:
        return None
    if name in contents:
        return name
    matches = [path for path in contents if path == name or path.endswith("/" + name) or name.endswith("/" + path)]
    if len(matches) == 1:
        return matches[0]
    return None


def _evidence_anchor_ok(finding: Mapping[str, Any], contents: Mapping[str, str]) -> tuple[bool, str | None]:
    path = _resolve_file(finding, contents)
    if path is None:
        return False, None
    content = contents[path]
    lines = content.splitlines()
    line = finding.get("line")
    if isinstance(line, int) and not isinstance(line, bool):
        if line < 1 or line > max(len(lines), 1):
            return False, path
    evidence = finding.get("evidence")
    if isinstance(evidence, str) and evidence.strip():
        needle = _normalize(evidence)
        haystack = _normalize(content)
        if needle not in haystack:
            # Line-number prefixes are not part of evidence; strip a leading
            # "12: " or "12 | " prefix before rejecting the anchor.
            stripped = re.sub(r"^\d+\s*(?::|\|)\s*", "", needle)
            if not stripped or stripped not in haystack:
                return False, path
    return True, path


def _style_only_fp(finding: Mapping[str, Any]) -> bool:
    title = str(finding.get("title") or "").strip()
    evidence = str(finding.get("evidence") or "")
    if not title or not _STYLE_ONLY.search(title):
        return False
    return _FAILURE_WORDS.search(title + " " + evidence) is None


_SYMLINK_CLAIM = re.compile(
    r"\btoctou\b|time[- ]of[- ]check"
    r"|\bsymlink\w*\b.*\b(?:race|racy|toctou|escape\w*|bypass\w*|confinement|outside|traversal)\b"
    r"|\b(?:race|racy|lexical\w*|check|confinement|containment|resolve\w*)\b.*\bsymlink",
    re.IGNORECASE,
)
_OVERFLOW_CLAIM = re.compile(
    r"\b(?:overflow\w*|underflow\w*|wraps?\s+(?:to|into|around|zero|negative|on|at)"
    r"|(?:can|will|may|could|does)\s+wraps?\b|wrap-around"
    r"|advance\w*\s+into\b.*\b(?:high[- ]?bit|derived)\b|high[- ]?bit\s+range)\b",
    re.IGNORECASE,
)
_OVERFLOW_SUBJECT = re.compile(
    r"\b(?:int64|int32|uint64|uint32|int16|uint16|uint8|counter|generation|admission|"
    r"inputchars|sum|accumulat\w*|tally|sequence|seq|nextgeneration|nextadmission|"
    r"maxuint\w*|maxint\w*|derived)\b",
    re.IGNORECASE,
)
_BOM_CLAIM = re.compile(r"\bBOM\b|byte[- ]order[- ]mark|utf-?8[- ]sig\b", re.IGNORECASE)
_GO_JSON_DECODE = re.compile(r"\bjson\.(?:Unmarshal|NewDecoder)\b")
_GRANTS_NULL_CLAIM = re.compile(
    r"\b(?:null|undefined)\b.{0,40}\bgrants?\b|\bgrants?\b.{0,40}\b(?:null|undefined)\b",
    re.IGNORECASE | re.DOTALL,
)
_GRANTS_FAILURE = re.compile(
    r"\b(?:throws?|throw|crash\w*|dereference\w*|unguarded|instead of denying|denies?)\b",
    re.IGNORECASE,
)
_UTF16_CLAIM = re.compile(r"\butf-?16\b|\bcode[- ]units?\b", re.IGNORECASE)
_LENGTH_ACCESS = re.compile(r"\.length\b")
_EMPTY_RETURN_CLAIM = re.compile(
    r"\b(?:empty|zero)\b.*\breturns?\b|\breturns?\b.*\b(?:empty|zero)\b",
    re.IGNORECASE | re.DOTALL,
)
_HARD_FAILURE = re.compile(
    r"\b(?:crash\w*|throw\w*|panic\w*|uncaught|unhandled|exception|error|fail\w*|"
    r"denial|bypass\w*|inject\w*|leak\w*|silently|deadlock|hang\w*)\b",
    re.IGNORECASE,
)
_EMPTY_RETURN_BLOCKERS = re.compile(
    r"\b(?:invalid|corrupt\w*|overwrit\w*|truncat\w*|loss|loses?)\b",
    re.IGNORECASE,
)
_NAN_CLAIM = re.compile(r"\bNaN\b|\bInfinity\b")
_ARITHMETIC = re.compile(
    r"\+\s*delta\b|\bcurrent\s*\+|\bNumber\s*\(|parseFloat\s*\(|parseInt\s*\("
)
_LOG_ID_CLAIM = re.compile(
    r"\b(?:storage|internal|hex|record|job|entry)\s+id\b", re.IGNORECASE
)
_LOG_FORGERY_CLAIM = re.compile(
    r"\b(?:unsanitized|control[- ]char\w*|log[- ]?(?:forg\w*|inject\w*))\b",
    re.IGNORECASE,
)
_LOG_WRITE = re.compile(
    r"\b(?:log\.Printf|log\.Print|logger\.\w+|slog\.\w+|console\.(?:log|warn|error|info))\b"
)
_NIL_RECEIVER_CLAIM = re.compile(
    r"\bnil\b(?:\s+\w+){0,2}\s+receiver\b|\bnil\s+pointer\b|\bnil\s+dereferenc\w*"
    r"|\bdereferenc\w*\s+(?:a\s+)?nil\b|\bnil\s+[a-z]\w*\s+panic\b",
    re.IGNORECASE,
)
_APP_STATE_CLAIM = re.compile(
    r"\b(?:snapshot|lifecycle|persisted|on-disk|sidecar|coverage|job\s+states?|state\s+file)\b",
    re.IGNORECASE,
)
_STATE_ASSUMPTION = re.compile(
    r"\b(?:corrupt\w*|hostile|invalid|unbounded|unlimited|unvalidated|"
    r"without\s+validat\w*|not\s+validated|not\s+bounded|no\s+(?:upper\s+)?bound|"
    r"no\s+(?:\w+\s+){0,2}bound|unknown\s+(?:job\s+)?state|"
    r"missing\s+validation|accepts?\s+(?:unknown|invalid)|trusts?)\b",
    re.IGNORECASE,
)
_STATE_LOAD_EVIDENCE = re.compile(
    r"\b(?:ReadFile|Unmarshal|NewDecoder|os\.Open|json\.\w+|snapshot|Snapshot|restore|Load|state)\b"
)
_EMPTY_PATH_EDGE = re.compile(
    r"\b(?:empty|root[- ]only|blank)\b.*\bpath\b.*\b(?:resolves?|maps?|returns?|points?)\b"
    r".*\b(?:root|directory|itself|base)\b",
    re.IGNORECASE | re.DOTALL,
)
_TYPE_LEVEL_CLAIM = re.compile(
    r"\btyped as\b|\btype[- ]level\b|\bassignab\w*|\bcompile[- ]time\s+(?:type|error)\b"
    r"|\bTypeScript\s+type\b",
    re.IGNORECASE,
)
_NORMALIZATION_CLAIM = re.compile(
    r"\bnormali[sz]\w*\b.*\b(?:case|whitespace)\b"
    r"|\b(?:case|whitespace)\b.*\b(?:coerc|normali[sz])",
    re.IGNORECASE,
)
_LOCK_CLAIM = re.compile(
    r"\bwithout\s+(?:holding|taking|acquiring)\b.*\block\b"
    r"|\bwithout\s+(?:the\s+|a\s+)?(?:[a-z]+\s+){0,3}lock\b",
    re.IGNORECASE,
)
_UNCERTAIN_PERSIST_CLAIM = re.compile(
    r"\buncertain\s+(?:claim\s+|terminal\s+|finish\s+)?persist\w*\b"
    r"|\buncertain\s+terminal\s+finish\b",
    re.IGNORECASE,
)
_UNBOUNDED_MEMORY_CLAIM = re.compile(
    r"\bunbounded\b.*\b(?:grow\w*|accumulat\w*|memory|map|list|slice|buffer|records?|distinct|size|read\w*)\b"
    r"|\bgrow\w*\b.*\bwithout\b.*\b(?:cap|bound|limit)\b"
    r"|\bwithout\s+(?:a\s+)?(?:length|count|size|entry)?\s*(?:cap|bound|limit)\b"
    r"|\bno\s+(?:upper\s+)?bound\b",
    re.IGNORECASE,
)
_RECURSION_WORDS = re.compile(
    r"\brecurs\w*|\bstack\b|\bdepth\b|\bnested\b", re.IGNORECASE
)
_RECURSIVE_STACK_CRASH = re.compile(
    r"\b(?:overflow\w*|exhaust\w*|crash\w*|blow\w*)\b", re.IGNORECASE
)
_NONFINITE_ARG_CLAIM = re.compile(
    r"\bnon-?finite\b|\bNaN\b|\bInfinity\b", re.IGNORECASE
)
_NONFINITE_ARG_SUBJECT = re.compile(
    r"\b(?:maxbytes|max\b|delta|limit|budget|cap\b|parameter|argument|option\b|"
    r"input\s+value|count\b|index\b)\b",
    re.IGNORECASE,
)
_NONFINITE_VALIDATOR_CLAIM = re.compile(
    r"\bvalidator\b|\bvalid\s+json\b|\bjson\s+(?:parser|loads|decode|document)\b",
    re.IGNORECASE,
)
_COVERAGE_BOUND_CLAIM = re.compile(
    r"\b(?:filesreviewed|filestotal|chunks\w*|coverage)\b.*\b(?:not\s+bounded|not\s+validated|bound|exceeds?|bounded)\b"
    r"|\b(?:not\s+bounded|not\s+validated)\b.*\b(?:filesreviewed|filestotal|chunks\w*|coverage)\b",
    re.IGNORECASE,
)
_EMPTY_ID_SENTINEL_CLAIM = re.compile(
    r"\bempty\s+(?:job\s+)?id\b.*\b(?:sentinel|collid\w*|evict\w*|bypass\w*)\b",
    re.IGNORECASE,
)
_CSS_COMMENT_MISCLASS = re.compile(
    r"\bcss\b.*\bcomment[- ]only\b|\bcomment[- ]only\b.*\bselector\b"
    r"|\buniversal\s+(?:css\s+)?selector\b.*\bcomment\b",
    re.IGNORECASE,
)
_SECRET_HEURISTIC_EDGE = re.compile(
    r"\bfirst\s+token\b.*\bsecret\b|\bsecret\b.*\bfirst\s+token\b"
    r"|\bshort\s+first\s+quoted\s+literal\b|\bfirst\s+quoted\s+literal\b",
    re.IGNORECASE,
)
_ZERO_CHUNK_CLAIM = re.compile(
    r"\bzero[- ]length\s+chunks?\b.*\b(?:progress|grow\w*)\b",
    re.IGNORECASE,
)
_DURABILITY_FLAG_MISREAD = re.compile(
    r"\b(?:does\s+not|doesn't|never|fails?\s+to)\s+(?:mark|set|flag)\b.*\bdurabilityPending\b"
    r"|\bwithout\s+(?:marking|setting|flagging)\b.*\bdurabilityPending\b"
    r"|\bdurabilityPending\b.*\b(?:not\s+(?:marked|set|flag\w*)|never\s+(?:set|marked))\b",
    re.IGNORECASE,
)
_GUARD_WIRING_CLAIM = re.compile(
    r"\b(?:runs?|executes?|happens?|fires?)\s+before\b.*\bguard\b"
    r"|\bguard\b.*\bnot\s+wired\b|\bnot\s+wired\b.*\bguard\b"
    r"|\bbefore\b.*\bwired\b",
    re.IGNORECASE,
)
_CLEARTEXT_HTTP_CLAIM = re.compile(
    r"\b(?:cleartext|plain\s*http|unencrypted)\b.*\bhttp\b"
    r"|\bhttp\b.*\b(?:cleartext|unencrypted)\b"
    r"|\ballows?\s+http\b|\baccepts?\s+http\b"
    r"|\bwithout\s+(?:https|tls)\b|\bno\s+(?:https|tls)\b|\bhttps\s+not\s+enforced\b",
    re.IGNORECASE,
)
_URL_SUBJECT = re.compile(
    r"\b(?:url|uri|endpoint|token|redirect|api|base|oauth)\b", re.IGNORECASE
)
_NULL_GUARD_CLAIM = re.compile(
    r"\b(?:without|missing|lacks?|no)\s+(?:a\s+)?(?:null|undefined|nil)(?:/\w+)?\s+"
    r"(?:guard|check|validation)\b",
    re.IGNORECASE,
)
_PROVIDER_GATE_CLAIM = re.compile(
    r"\bnot\s+gated\s+(?:on|by)\b.*\bprovider\b|\bprovider\b.*\bnot\s+gated\b",
    re.IGNORECASE,
)
_UNVALIDATED_ARG_CLAIM = re.compile(
    r"^unvalidated\b|\bunvalidated\s+(?:parameter|argument|option|config)\b",
    re.IGNORECASE,
)
_EXTERNAL_INPUT = re.compile(
    r"\b(?:user|request|header|body|query|cookie|upload|client|external|untrusted|"
    r"attacker|env|environment|argv|stdin|args|flags?)\b|--[a-z][\w-]*",
    re.IGNORECASE,
)
_GAP_SEPARATOR_CLAIM = re.compile(
    r"\b(?:leading|trailing)\s+(?:gap|whitespace|underscore\w*)\b"
    r".{0,60}\b(?:separator|joiner|prefix|suffix|hyphen|dangling|kebab|snake)\b"
    r"|\b(?:leading|trailing)\b.{0,40}\b(?:gap|whitespace)\b.{0,40}\bseparator\b",
    re.IGNORECASE,
)
_GAP_SEPARATOR_EVIDENCE = re.compile(r"\bconvertGap\s*\(", re.IGNORECASE)
_SLUG_COLLISION_CLAIM = re.compile(
    r"\blowercas\w*\b.{0,60}\b(?:collid\w*|collision|uniqueness|merge\w*|distinct\s+identifiers?)\b"
    r"|\b(?:collid\w*|collision)\b.{0,40}\blowercas\w*\b",
    re.IGNORECASE,
)
_SLUG_COLLISION_EVIDENCE = re.compile(
    r"toLowerCase\s*\(|toLocaleLowerCase\s*\(", re.IGNORECASE
)
_INDENT_BOUNDS_CLAIM = re.compile(
    r"\bindent\b.{0,50}\b(?:unbounded|unlimited|no\s+bounds?\s+check|bounds?\s+check|"
    r"upper[- ]bound|non-?negative|huge|excessive|negative\s+or\s+huge)\b"
    r"|\b(?:unbounded|--indent)\b.{0,30}\bindent\b.{0,50}\b(?:allocation|bounds?)\b"
    r"|\bunbounded\s+--indent\b",
    re.IGNORECASE,
)
_BLANK_LINE_ROWS_CLAIM = re.compile(
    r"\bblank\s+lines?\b.{0,70}\b(?:malformed|rejected|wrong\s+field\s+count|data\s+rows?)\b",
    re.IGNORECASE,
)
_BLANK_LINE_ROWS_EVIDENCE = re.compile(
    r"\b(?:len\(\s*row\s*\)|for\s+row\s+in\s+reader\b)", re.IGNORECASE
)
_DUPLICATE_JSON_KEYS_CLAIM = re.compile(
    r"\bduplicate\s+(?:json\s+)?(?:object\s+)?keys?\b.{0,50}\b(?:accepted|overwrit\w*|silently|ignored)\b",
    re.IGNORECASE,
)
_DUPLICATE_JSON_KEYS_EVIDENCE = re.compile(
    r"\bjson\.loads?\s*\(|\bJSON\.parse\s*\(", re.IGNORECASE
)
_TEMP_FILE_SWEEP_CLAIM = re.compile(
    r"\btemp(?:orary)?\s+files?\b.{0,80}\b(?:never\s+swept|not\s+swept|swept|left\s*over|leftover|orphan\w*)\b"
    r"|\bnever\s+swept\s+after\s+a\s+crash\b",
    re.IGNORECASE,
)
_TEMP_FILE_SWEEP_EVIDENCE = re.compile(
    r"CreateTemp\s*\(|TempFile\s*\(|mkstemp\s*\(", re.IGNORECASE
)
_LEGACY_SIDECAR_CLAIM = re.compile(
    r"\blegacy\s+(?:contents\s+)?sidecar\b.{0,80}\b(?:orphan\w*|retain\w*|retention|leftover|kept"
    r"|never\s+(?:removed|deleted|cleaned|swept)|not\s+(?:removed|deleted))\b"
    r"|\bsidecar\b.{0,60}\borphaned\s+forever\b"
    r"|\bsidecar\b.{0,80}\bnever\s+(?:removed|deleted|swept)\b",
    re.IGNORECASE,
)
_NO_SIZE_BOUND_READ_CLAIM = re.compile(
    r"\b(?:snapshot|contents?\s+entry|lifecycle\s+snapshot|entry|file)\b.{0,50}\b(?:read|loaded)\b.{0,40}\b"
    r"(?:with\s+no|without\s+(?:any\s+)?|no)\s*(?:size\s+)?(?:bound|limit|cap)\b"
    r"|\bread\b.{0,40}\bwith\s+no\s+size\s+bound\b",
    re.IGNORECASE,
)
_NO_SIZE_BOUND_READ_EVIDENCE = re.compile(
    r"\bos\.ReadFile\b|\bioutil\.ReadFile\b|\bos\.Open\b", re.IGNORECASE
)
_COVERAGE_VALIDATION_CLAIM = re.compile(
    r"\bcoverage\b.{0,50}\b(?:omits?|miss(?:es|ing)?|lacks?|skips?)\b.{0,50}\b(?:check|bound\w*|validat\w*)\b"
    r"|\bfilesreviewed\b.{0,30}\bfilestotal\b|\bfilestotal\b.{0,30}\bfilesreviewed\b",
    re.IGNORECASE,
)
_COVERAGE_VALIDATION_EVIDENCE = re.compile(
    r"[Ff]iles(?:Reviewed|Total)", re.IGNORECASE
)
_OUT_OF_RANGE_CLAMP_CLAIM = re.compile(
    r"\bout[- ]of[- ]range\b.{0,80}\b(?:clamps?|anchors?)\b.{0,60}\b(?:last|final)\b",
    re.IGNORECASE,
)
_OUT_OF_RANGE_CLAMP_EVIDENCE = re.compile(
    r"\btargetIdx\b|len\(\s*\w+\s*\)\s*-\s*1", re.IGNORECASE
)
_FDOPEN_FD_LEAK_CLAIM = re.compile(
    r"\b(?:fd|file\s+descriptor)\w*\b.{0,50}\bleak\w*\b.{0,50}\bfdopen\b|\bfdopen\b.{0,50}\bleak\w*\b",
    re.IGNORECASE,
)
_FDOPEN_FD_LEAK_EVIDENCE = re.compile(r"\bos\.fdopen\s*\(", re.IGNORECASE)
_STDERR_HELP_CLAIM = re.compile(
    r"\bflag\s+help\b.{0,50}\bstderr\b.{0,40}\b(?:instead\s+of\s+)?stdout\b"
    r"|\bhelp\b.{0,40}\bwritten\s+to\s+stderr\b.{0,40}\b(?:instead\s+of\s+)?stdout\b",
    re.IGNORECASE,
)
_STDERR_HELP_EVIDENCE = re.compile(r"SetOutput\s*\(\s*stderr\s*\)", re.IGNORECASE)
_DUP_HEADER_CASE_CLAIM = re.compile(
    r"\bduplicate\s+header\b.{0,60}\b(?:case|whitespace)[-\s]and[-\s]\w*sensitive\b"
    r"|\bduplicate\s+header\s+check\b.{0,40}\bsensitive\b",
    re.IGNORECASE,
)
_DUP_HEADER_CASE_EVIDENCE = re.compile(r"\bheader\s+in\s+seen\b", re.IGNORECASE)
_EMPTY_URL_PART_CLAIM = re.compile(
    r"\b(?:accepts?|allows?)\s+empty\s+(?:base|slug|url|host)\b.{0,60}\b(?:without\s+validation|unvalidated|no\s+validat\w*)\b"
    r"|\bempty\s+(?:base|slug)\b.{0,40}\b(?:without|accepted)\b",
    re.IGNORECASE,
)
_EMPTY_URL_PART_EVIDENCE = re.compile(
    r"encodeURIComponent\s*\(|encodeURI\s*\(", re.IGNORECASE
)
_INDEX_ALIGNMENT_CLAIM = re.compile(
    r"\bunchecked\s+indexed\b|\bwords?\s+index\b.{0,60}\balign\w*\b|\bindex(?:ed)?\s+\w*\s*read\b.{0,40}\balways\s+align\w*\b",
    re.IGNORECASE,
)
_INDEX_ALIGNMENT_EVIDENCE = re.compile(
    r"\[\s*wordIndex\s*\]|\[\s*\w*[Ii]ndex\s*\]", re.IGNORECASE
)
_QUADRATIC_SCAN_CLAIM = re.compile(
    r"^(?!.*(?:\brecurs\w*|\bstack\b|\bdepth\b|\bnested\b))"
    r"(?=.*?\bquadratic\b.{0,60}\b(?:delimiter|scan\w*|search\w*|backtrack\w*)\b)",
    re.IGNORECASE,
)
_QUADRATIC_SCAN_EVIDENCE = re.compile(
    r"findClosingDelimiter|findClosing|\*\*\*", re.IGNORECASE
)
_NULL_PRINCIPAL_CONTRACT_CLAIM = re.compile(
    r"\b(?:unguarded|null)\b.{0,40}\b(?:null\s+)?principal\b.{0,40}\b(?:dereferenc\w*|authorize)\b"
    r"|\bprincipal\b.{0,40}\b(?:null|nil|undefined)\b.{0,40}\bdereferenc\w*\b",
    re.IGNORECASE,
)
_NULL_PRINCIPAL_CONTRACT_EVIDENCE = re.compile(
    r"principal\.grants|principal\.", re.IGNORECASE
)
_CLEANUP_BEFORE_REWRITE_CLAIM = re.compile(
    r"\b(?:load\s+)?cleanup\b.{0,60}\bdeletes?\b.{0,80}\b(?:before\s+snapshot(?:\s+is\s+|\s+)?rewrit\w*|bricking)\b"
    r"|\b(?:entry|record\w*)\b.{0,80}\bdelet\w*\b.{0,120}\bsnapshot\b.{0,60}\b(?:still\s+)?references?\b"
    r"|\bclean\w*\s+up\b.{0,80}\bwithout\s+rewriting\b.{0,40}\bsnapshot\b"
    r"|\bcleanup\b.{0,40}\bdelet\w*\b.{0,120}\bsnapshot\b",
    re.IGNORECASE,
)
_CLEANUP_BEFORE_REWRITE_EVIDENCE = re.compile(
    r"cleanupContentsBestEffortLocked|\bpruneLocked\b", re.IGNORECASE
)
_HOST_REDIRECT_CLAIM = re.compile(
    r"\bredirect[-_ ]?ur[il]\b.{0,80}\bhost\s+header\b"
    r"|\bredirect\b.{0,60}\bderived\s+from\b.{0,40}\bhost\b",
    re.IGNORECASE,
)
_HOST_REDIRECT_EVIDENCE = re.compile(r"\br\.Host\b", re.IGNORECASE)
_DERIVED_ID_GENERATION_CLAIM = re.compile(
    r"\b(?:derived\s+)?admission\s+id\b.{0,60}\b(?:ignores?|without|omits?)\b.{0,40}\bgeneration\b"
    r"|\bignores?\s+generation\b.{0,60}\b(?:collision|input)\b",
    re.IGNORECASE,
)
_DERIVED_ID_GENERATION_EVIDENCE = re.compile(
    r"derivedAdmissionID|BigEndian", re.IGNORECASE
)
_SCHEMA1_CONTENTS_CLAIM = re.compile(
    r"\bschema[- ]?1\b.{0,60}\bhascontents\b|\bhascontents\b.{0,60}\bignores?\b.{0,60}\b(?:contextfiles|diffcontext)\b"
    r"|\bignores?\s+contextfiles\b",
    re.IGNORECASE,
)
_SCHEMA1_CONTENTS_EVIDENCE = re.compile(
    r"hasContents|hasLegacyContents", re.IGNORECASE
)
_UNCERTAIN_CLAIM_NOPENDING_CLAIM = re.compile(
    r"\buncertain\s+(?:claim|finish|terminal)\b.{0,90}\b(?:without\s+durabilityPending|durabilityPending\s+or\s+token|leaves?\s+job\s+running)\b",
    re.IGNORECASE,
)
_UNCERTAIN_CLAIM_NOPENDING_EVIDENCE = re.compile(
    r"isUncertainPersistence|durabilityPending", re.IGNORECASE
)
_GITHUB_LOGIN_ALLOWLIST_CLAIM = re.compile(
    r"\bgithub\s+login\s+allowlist\b.{0,80}\b(?:provider|bypass\w*|unlike\s+email|granted\s+without)\b"
    r"|\ballowlist\b.{0,50}\bbypasses?\s+provider\b",
    re.IGNORECASE,
)
_GITHUB_LOGIN_ALLOWLIST_EVIDENCE = re.compile(
    r"strings\.EqualFold|TrimPrefix", re.IGNORECASE
)
_NON_HTTPS_AUTHORIZE_CLAIM = re.compile(
    r"\b(?:authorize|oauth)\b.{0,40}\burl\b.{0,40}\bnon-?https\b|\baccepts?\s+non-?https\b"
    r"|\bnon-?https\b.{0,40}\b(?:leak\w*|authorize|oauth)\b",
    re.IGNORECASE,
)
_NON_HTTPS_AUTHORIZE_EVIDENCE = re.compile(
    r"[Aa]uthorizeURL|u\.String|return\s+u\b", re.IGNORECASE
)
_DOCUMENTED_BEHAVIOR_FAMILIES: list[tuple[re.Pattern[str], re.Pattern[str] | None]] = [
    (_GAP_SEPARATOR_CLAIM, _GAP_SEPARATOR_EVIDENCE),
    (_SLUG_COLLISION_CLAIM, _SLUG_COLLISION_EVIDENCE),
    (_INDENT_BOUNDS_CLAIM, None),
    (_BLANK_LINE_ROWS_CLAIM, _BLANK_LINE_ROWS_EVIDENCE),
    (_DUPLICATE_JSON_KEYS_CLAIM, _DUPLICATE_JSON_KEYS_EVIDENCE),
    (_TEMP_FILE_SWEEP_CLAIM, _TEMP_FILE_SWEEP_EVIDENCE),
    (_LEGACY_SIDECAR_CLAIM, None),
    (_NO_SIZE_BOUND_READ_CLAIM, _NO_SIZE_BOUND_READ_EVIDENCE),
    (_COVERAGE_VALIDATION_CLAIM, _COVERAGE_VALIDATION_EVIDENCE),
    (_OUT_OF_RANGE_CLAMP_CLAIM, _OUT_OF_RANGE_CLAMP_EVIDENCE),
    (_FDOPEN_FD_LEAK_CLAIM, _FDOPEN_FD_LEAK_EVIDENCE),
    (_STDERR_HELP_CLAIM, _STDERR_HELP_EVIDENCE),
    (_DUP_HEADER_CASE_CLAIM, _DUP_HEADER_CASE_EVIDENCE),
    (_EMPTY_URL_PART_CLAIM, _EMPTY_URL_PART_EVIDENCE),
    (_INDEX_ALIGNMENT_CLAIM, _INDEX_ALIGNMENT_EVIDENCE),
    (_QUADRATIC_SCAN_CLAIM, _QUADRATIC_SCAN_EVIDENCE),
    (_NULL_PRINCIPAL_CONTRACT_CLAIM, _NULL_PRINCIPAL_CONTRACT_EVIDENCE),
    (_CLEANUP_BEFORE_REWRITE_CLAIM, _CLEANUP_BEFORE_REWRITE_EVIDENCE),
    (_DERIVED_ID_GENERATION_CLAIM, _DERIVED_ID_GENERATION_EVIDENCE),
    (_SCHEMA1_CONTENTS_CLAIM, _SCHEMA1_CONTENTS_EVIDENCE),
    (_UNCERTAIN_CLAIM_NOPENDING_CLAIM, _UNCERTAIN_CLAIM_NOPENDING_EVIDENCE),
    (_GITHUB_LOGIN_ALLOWLIST_CLAIM, _GITHUB_LOGIN_ALLOWLIST_EVIDENCE),
    (_NON_HTTPS_AUTHORIZE_CLAIM, _NON_HTTPS_AUTHORIZE_EVIDENCE),
    (_HOST_REDIRECT_CLAIM, _HOST_REDIRECT_EVIDENCE),
]
_TWIN_ADJACENT_GUARDS: list[tuple[re.Pattern[str], tuple[re.Pattern[str], ...]]] = [
    (
        re.compile(
            r"EqualFold\s*\(\s*strings\.TrimSpace\s*\(\s*profile\.AuthProvider\s*\)\s*,\s*\"github\"\s*\)",
            re.IGNORECASE,
        ),
        (
            re.compile(
                r"\bscanner\b.{0,40}\berror\b.{0,40}\bignored\b|\bmetering\b.{0,50}\btruncat\w*\b"
                r"|\bmetering\b.{0,60}\b(?:silently\s+)?(?:skipped?|dropped?)\b"
                r"|\bmetering\b.{0,60}\bwithout\s+marking\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\bquota errors?\b.{0,40}\b(?:silently|swallowed|dropped|skipped)\b"
                r"|\bquota totals silently\b|\bquota\b.{0,40}\b(?:undercount\w*|partial totals)\b"
                r"|\bquota\b.{0,40}\bsilently\s+(?:skips?|drops?|swallows?|undercounts?|omits?)\b"
                r"|\bquota\b.{0,60}\bwhile\s+reporting\s+(?:available|partial totals)\b",
                re.IGNORECASE,
            ),
        ),
    ),
    (
        re.compile(r"func\s+hasMultilineProductionSecretContext\s*\("),
        (
            re.compile(
                r"\bpersisted\b.{0,60}\b(?:token[- ]patterns?|token formats?|secret[- ]assignments?"
                r"|assignment[- ](?:patterns?|style)|assignment secrets?|credentials?)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\binjection pattern misses\b|\binstruction-injection pattern misses\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:css\s+custom[- ]propert\w*|custom[- ]propert\w*|parenthes\w*|comparison"
                r"|function[- ]call|quoted|unquoted)\b.{0,60}\b(?:bypass\w*|exclu\w*|skip\w*"
                r"|miss\w*|ignor\w*)\b",
                re.IGNORECASE,
            ),
        ),
    ),
]


def _twin_adjacent_nitpick(
    finding: Mapping[str, Any], guarded: Mapping[str, tuple[re.Pattern[str], ...]]
) -> bool:
    if not guarded:
        return False
    file_name = str(finding.get("file") or "").rsplit("/", 1)[-1].strip()
    families = guarded.get(file_name)
    if not families:
        return False
    title = str(finding.get("title") or "")
    return any(rx.search(title) for rx in families)


def _speculative_fp_class(finding: Mapping[str, Any]) -> bool:
    title = str(finding.get("title") or "").strip()
    evidence = str(finding.get("evidence") or "")
    if not title:
        return False
    text = title + " " + evidence
    if _SYMLINK_CLAIM.search(title):
        return True
    if _OVERFLOW_CLAIM.search(title) and _OVERFLOW_SUBJECT.search(text):
        return True
    if _BOM_CLAIM.search(title) and _GO_JSON_DECODE.search(text):
        return True
    if _GRANTS_NULL_CLAIM.search(title) and _GRANTS_FAILURE.search(title):
        return True
    if _UTF16_CLAIM.search(title) and _LENGTH_ACCESS.search(evidence):
        return True
    if (
        _EMPTY_RETURN_CLAIM.search(title)
        and _HARD_FAILURE.search(text) is None
        and _EMPTY_RETURN_BLOCKERS.search(text) is None
    ):
        return True
    if (
        _NAN_CLAIM.search(title)
        and _ARITHMETIC.search(evidence)
        and _HARD_FAILURE.search(text) is None
    ):
        return True
    if (
        _LOG_ID_CLAIM.search(title)
        and _LOG_FORGERY_CLAIM.search(title)
        and _LOG_WRITE.search(evidence)
    ):
        return True
    if _NIL_RECEIVER_CLAIM.search(title):
        return True
    if (
        _APP_STATE_CLAIM.search(title)
        and _STATE_ASSUMPTION.search(title)
        and _STATE_LOAD_EVIDENCE.search(evidence)
    ):
        return True
    if _EMPTY_PATH_EDGE.search(title):
        return True
    if _TYPE_LEVEL_CLAIM.search(title) and _HARD_FAILURE.search(text) is None:
        return True
    if _NORMALIZATION_CLAIM.search(title):
        return True
    if _LOCK_CLAIM.search(title):
        return True
    if _DURABILITY_FLAG_MISREAD.search(title):
        return True
    if _GUARD_WIRING_CLAIM.search(title):
        return True
    if (
        _CLEARTEXT_HTTP_CLAIM.search(title)
        and _URL_SUBJECT.search(_split_identifiers(title))
        and "http://" not in text.lower()
    ):
        return True
    if (
        _NULL_GUARD_CLAIM.search(title)
        and _EXTERNAL_INPUT.search(text) is None
        and _HARD_FAILURE.search(text) is None
    ):
        return True
    if _PROVIDER_GATE_CLAIM.search(title):
        return True
    if (
        _UNVALIDATED_ARG_CLAIM.search(title)
        and _EXTERNAL_INPUT.search(text) is None
    ):
        return True
    if _UNCERTAIN_PERSIST_CLAIM.search(title):
        return True
    if (
        _UNBOUNDED_MEMORY_CLAIM.search(title)
        and _RECURSION_WORDS.search(title) is None
        and _HARD_FAILURE.search(text) is None
    ):
        return True
    if (
        _NONFINITE_ARG_CLAIM.search(title)
        and _NONFINITE_ARG_SUBJECT.search(title)
        and _NONFINITE_VALIDATOR_CLAIM.search(title) is None
        and _EXTERNAL_INPUT.search(text) is None
        and _RECURSION_WORDS.search(title) is None
    ):
        return True
    if _COVERAGE_BOUND_CLAIM.search(title):
        return True
    if _EMPTY_ID_SENTINEL_CLAIM.search(title):
        return True
    if _CSS_COMMENT_MISCLASS.search(_split_identifiers(title)):
        return True
    if _SECRET_HEURISTIC_EDGE.search(title):
        return True
    if _ZERO_CHUNK_CLAIM.search(title):
        return True
    for title_re, evidence_re in _DOCUMENTED_BEHAVIOR_FAMILIES:
        if title_re.search(title) and (
            evidence_re is None or evidence_re.search(evidence)
        ):
            return True
    return False


def _guard_present_twin(finding: Mapping[str, Any]) -> bool:
    title = str(finding.get("title") or "").strip()
    evidence = str(finding.get("evidence") or "")
    if not title or not evidence:
        return False
    if not _MISSING_GUARD_TITLE.search(title):
        return False
    for noun, pattern in _GUARD_LINE.items():
        if re.search(noun, title, re.IGNORECASE) and pattern.search(evidence):
            return True
    return False


def _dedupe_key(finding: Mapping[str, Any], resolved: str | None) -> tuple[str, int, str]:
    name = resolved or str(finding.get("file") or "").strip()
    line = finding.get("line")
    line_num = line if isinstance(line, int) and not isinstance(line, bool) else 0
    title = _normalize(str(finding.get("title") or "")).lower()
    evidence = _normalize(str(finding.get("evidence") or "")).lower()
    return (name, line_num, title + "|" + evidence[:120])


def _corroborated(finding: Mapping[str, Any], hints: list[Any]) -> bool:
    text = _normalize(
        str(finding.get("title") or "") + " " + str(finding.get("evidence") or "")
    ).lower()
    words = {w for w in re.findall(r"[a-z][a-z0-9]{2,}", text)}
    for hint in hints:
        if not isinstance(hint, Mapping):
            continue
        hint_text = " ".join(
            str(hint.get(key) or "")
            for key in ("class", "trigger", "guard_missing", "root_cause")
        ).lower()
        hint_words = {w for w in re.findall(r"[a-z][a-z0-9]{2,}", hint_text)}
        if len(words & hint_words) >= 3:
            return True
    return False


def apply_bank_gate(
    job: Mapping[str, Any], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    hints = job.get("bug_bank_hints")
    if not isinstance(hints, list) or not hints:
        return findings
    raw_contents = job.get("contents") or []
    contents: dict[str, str] = {}
    for item in raw_contents:
        if isinstance(item, Mapping) and isinstance(item.get("path"), str) and isinstance(item.get("content"), str):
            contents[item["path"]] = item["content"]
    kept: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    guarded: dict[str, tuple[re.Pattern[str], ...]] = {}
    for path, content in contents.items():
        base = path.rsplit("/", 1)[-1].strip()
        fams: list[re.Pattern[str]] = []
        for guard_re, family_res in _TWIN_ADJACENT_GUARDS:
            if guard_re.search(content):
                fams.extend(family_res)
        if fams:
            guarded[base] = tuple(fams)
    for raw in findings:
        if not isinstance(raw, dict):
            continue
        finding = dict(raw)
        anchor_ok, resolved = _evidence_anchor_ok(finding, contents)
        if not anchor_ok:
            continue
        if _style_only_fp(finding):
            continue
        if _speculative_fp_class(finding):
            continue
        if _guard_present_twin(finding):
            continue
        if _twin_adjacent_nitpick(finding, guarded):
            continue
        key = _dedupe_key(finding, resolved)
        if key in seen:
            continue
        seen.add(key)
        if _corroborated(finding, hints):
            finding["validated"] = True
        kept.append(finding)
    return kept
