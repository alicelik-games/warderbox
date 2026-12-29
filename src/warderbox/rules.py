"""Risk classification rules for agent actions."""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache

from warderbox.action import Action, RiskLevel

_IDENT = r"[\w.$\"`\[\]]+"
_DDL_OBJECT = (
    r"(?:TABLE|DATABASE|SCHEMA|VIEW|INDEX|SEQUENCE|FUNCTION|PROCEDURE|TRIGGER"
    r"|TYPE|ROLE|USER|COLLECTION|EVENT|DOMAIN|EXTENSION)"
)
_DROP = (
    r"DROP\s+(?:(?:TEMPORARY|TEMP|MATERIALIZED|FOREIGN|GLOBAL|LOCAL|EXTERNAL"
    rf"|UNIQUE|CLUSTERED|NONCLUSTERED)\s+)*{_DDL_OBJECT}\b"
)
_ALTER_DROP = (
    rf"ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?{_IDENT}\s+DROP\b"
)
_TRUNCATE = rf"TRUNCATE\s+(?:TABLE\s+)?(?:ONLY\s+)?{_IDENT}"
_DELETE = (
    r"DELETE\s+(?:(?:LOW_PRIORITY|QUICK|IGNORE)\s+)*"
    rf"(?:{_IDENT}\s+)?FROM\s+(?:ONLY\s+)?{_IDENT}"
)
_DELETE_BARE = rf"DELETE\s+(?!FROM\b){_IDENT}"
_UPDATE = (
    r"UPDATE\s+(?:(?:LOW_PRIORITY|IGNORE|ONLY)\s+)*"
    rf"{_IDENT}(?:\s+(?:AS\s+)?\w+)?\s+SET\b"
)
_RISKY = (
    r"RENAME\s+TABLE\b"
    rf"|ALTER\s+TABLE\s+{_IDENT}\s+RENAME\b"
    r"|GRANT\s+.+?\b(?:ON|TO)\b"
    r"|REVOKE\s+.+?\b(?:ON|FROM)\b"
    r"|MERGE\s+INTO\b.*?\bDELETE\b"
)
_DYNAMIC = (
    r"\b(?:EXEC|EXECUTE)\s*\(|\bEXECUTE\s+IMMEDIATE\b"
    r"|\bPREPARE\s+\w+\s+FROM\b|\bsp_executesql\b"
)

_FLAGS = re.IGNORECASE | re.DOTALL
_DROP_RE = re.compile(rf"\b(?:{_DROP}|{_ALTER_DROP})", _FLAGS)
_TRUNCATE_RE = re.compile(rf"\b{_TRUNCATE}", _FLAGS)
_DELETE_RE = re.compile(rf"\b(?:{_DELETE}|{_DELETE_BARE})", _FLAGS)
_UPDATE_RE = re.compile(rf"\b{_UPDATE}", _FLAGS)
_RISKY_RE = re.compile(rf"\b(?:{_RISKY})", _FLAGS)
_DYNAMIC_RE = re.compile(_DYNAMIC, _FLAGS)
_WHERE_RE = re.compile(r"\bWHERE\b", _FLAGS)
# A WHERE that matches every row is the same as no WHERE. Leading tautologies
# followed by AND (query-builder style "WHERE 1=1 AND id=5") stay filtering.
_TAUTOLOGY_RE = re.compile(
    r"\b(?:WHERE|OR)\s+\(*\s*(?:TRUE|NOT\s+FALSE|1|''\s*=\s*''|\"\"\s*=\s*\"\""
    r"|([\w.]{1,128})\s*(?:=|<=|>=)\s*\1)\s*\)*\s*(?=$|;|\bOR\b)",
    _FLAGS,
)
# A comparison of two constants ("WHERE 1 <> 0", "OR 2 > 1"): evaluated, since
# only some are always true.
_LITERAL = r"(-?\d+(?:\.\d+)?|'[^']*')"
_CONSTANT_COMPARISON_RE = re.compile(
    rf"\b(?:WHERE|OR)\s+\(*\s*{_LITERAL}\s*(<>|!=|<=|>=|==|=|<|>)\s*{_LITERAL}"
    r"\s*\)*\s*(?=$|;|\bOR\b)",
    _FLAGS,
)
# A lone "col IS NOT NULL" or "col > 0" (also ">= 0", a negative bound, or
# "0 < col") usually matches every row: ids and counters are positive and set.
# It can be a real filter, so it only raises the call to HIGH (approval), and
# any AND beside it counts as a filter.
_NON_POSITIVE = r"(?:-\s*\d+(?:\.\d+)?|0+(?:\.0+)?)(?![\w.])"
_BROAD_FILTER_RE = re.compile(
    r"\b(?:WHERE|OR)\s+\(*\s*(?:"
    r"[A-Za-z_][\w.]{0,127}\s+IS\s+NOT\s+NULL"
    rf"|[A-Za-z_][\w.]{{0,127}}\s*>=?\s*{_NON_POSITIVE}"
    rf"|{_NON_POSITIVE}\s*<=?\s*[A-Za-z_][\w.]{{0,127}}"
    r")\s*\)*\s*(?=$|;|\bOR\b)",
    _FLAGS,
)
_COMPARE = {
    "=": lambda a, b: a == b, "==": lambda a, b: a == b,
    "<>": lambda a, b: a != b, "!=": lambda a, b: a != b,
    "<": lambda a, b: a < b, ">": lambda a, b: a > b,
    "<=": lambda a, b: a <= b, ">=": lambda a, b: a >= b,
}


def _always_true(left: str, op: str, right: str) -> bool:
    left_text, right_text = left.startswith("'"), right.startswith("'")
    if left_text != right_text:
        return True  # a number against text: dialect-dependent, assume it matches
    if left_text:
        a, b = left[1:-1], right[1:-1]
        if not a and not b:
            # Possibly literals blanked by sanitizing: their values are unknown.
            return True
        return _COMPARE[op](a, b)
    return _COMPARE[op](float(left), float(right))


def _matches_every_row(stmt: str) -> bool:
    """Whether the WHERE of *stmt* filters nothing (a tautology)."""
    if _TAUTOLOGY_RE.search(stmt) or _BROAD_FILTER_RE.search(stmt):
        return True
    return any(
        _always_true(m.group(1), m.group(2), m.group(3))
        for m in _CONSTANT_COMPARISON_RE.finditer(stmt)
    )

# Outside a known SQL field, text that reads as a statement counts wherever it
# appears, so `psql -c 'DELETE FROM users'` and `echo DROP TABLE x | mysql` are
# caught while prose like "truncate logs later" is not treated as SQL.
_ANCHOR = r"(?:^|[;\n'\"`(]|\s-[ce]\s)\s*"
_CLAUSE = (
    r"(?:WHERE|USING|AS|ORDER|LIMIT|RETURNING|OUTPUT|CASCADE|RESTRICT|RESTART"
    r"|CONTINUE|PURGE)"
)
_END = rf"\s*(?=$|;|,|['\"`)|]|\b{_CLAUSE}\b)"
_SHAPED_DROP_RE = re.compile(
    r"\bDROP\s+(?:(?:TEMPORARY|TEMP|EXTERNAL)\s+)*(?:TABLE|DATABASE|SCHEMA)\b"
    rf"|{_ANCHOR}(?:{_DROP}\s+(?:IF\s+EXISTS\s+)?{_IDENT}"
    rf"(?:\s*,\s*{_IDENT})*(?:\s+(?:CASCADE|RESTRICT|PURGE))?{_END}|{_ALTER_DROP})",
    _FLAGS,
)
_SHAPED_TRUNCATE_RE = re.compile(
    r"\bTRUNCATE\s+TABLE\b"
    rf"|\bTRUNCATE\s+(?:ONLY\s+)?{_IDENT}(?:\s*,\s*{_IDENT})*{_END}",
    _FLAGS,
)
# T-SQL: DELETE TOP (10) [FROM] t
_TOP = r"(?:TOP\s*\(?\s*\d+\s*\)?\s*(?:PERCENT\s+)?)?"
_SHAPED_DELETE_RE = re.compile(
    rf"\bDELETE\s+{_TOP}(?:(?:LOW_PRIORITY|QUICK|IGNORE)\s+)*"
    rf"(?:{_IDENT}\s+)?FROM\s+(?:ONLY\s+)?{_IDENT}"
    rf"(?:{_END}|\s+(?:AS\s+)?\w+\s+(?=\b{_CLAUSE}\b))",
    _FLAGS,
)
# T-SQL also accepts DELETE without FROM ("DELETE users WHERE id = 1"). As
# English that reads "delete users where ...", so it only counts where a
# statement starts (start of text, after ; or a quote, or psql -c).
_SHAPED_DELETE_BARE_RE = re.compile(
    rf"{_ANCHOR}DELETE\s+{_TOP}(?!FROM\b)(?:ONLY\s+)?{_IDENT}{_END}",
    _FLAGS,
)
_SHAPED_UPDATE_RE = re.compile(rf"\b{_UPDATE}", _FLAGS)
# In free text (an email body) only a complete DROP/ALTER statement counts.
_PROSE_STATEMENT_RE = re.compile(
    rf"(?:^|;)\s*(?:{_DROP}|{_ALTER_DROP})\s+(?:IF\s+EXISTS\s+)?{_IDENT}"
    rf"(?:\s+{_IDENT})?\s*(?:;|$)",
    _FLAGS,
)

_SQL_TOOL_RE = re.compile(
    r"(sql|query|database|postgres|mysql|sqlite|bigquery|snowflake|redshift|warehouse)",
    re.IGNORECASE,
)
_SQL_KEYS = {"sql", "sql_query", "raw_sql", "statement", "stmt", "script", "ddl", "dml"}
# A search tool's "query" is what someone is looking for, not code to run.
_SEARCH_TOOL_RE = re.compile(r"search|lookup|look_up|find|browse|web|retriev|google|bing", re.IGNORECASE)
# Elsewhere "query" is SQL when it starts like SQL. Statements that are also
# English ("delete from my calendar") must instead read as a statement.
_SQL_START_RE = re.compile(
    r"\s*(?:/\*.*?\*/\s*)*\(?\s*(?:SELECT|INSERT|REPLACE|WITH|GRANT|REVOKE|RENAME"
    r"|ALTER|MERGE|EXEC|EXECUTE|CALL|CREATE|EXPLAIN|BEGIN)\b",
    re.IGNORECASE | re.DOTALL,
)
_PROSE_KEYS = {
    "body", "message", "text", "subject", "content", "title", "description",
    "note", "notes", "comment", "prompt", "summary", "html",
}
_MESSAGING_TOOLS = {"send_email", "send_message", "send_slack", "post_message"}
_MAX_TOKENIZED_CHARS = 256_000
_MAX_PARSED_CHARS = 100_000

DESTRUCTIVE = "destructive"
UPDATE_NO_WHERE = "update_no_where"
RISKY = "risky"


@dataclass
class Rule:
    """A single rule that maps an action pattern to a risk level."""

    name: str
    check: Callable[[Action], bool]
    risk: RiskLevel
    reason: str


def _decoded(data: bytes) -> list[str]:
    """Every reading of *data* a database driver might use: UTF-8, and
    UTF-16 when the bytes look like it (NULs between characters, or a BOM),
    as SQL Server drivers send."""
    texts = [data.decode("utf-8", "ignore")]
    if b"\x00" in data or data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        for codec in ("utf-16-le", "utf-16-be"):
            text = data.decode(codec, "ignore").lstrip("\ufeff")
            texts.append(text)
    return texts


# Keys whose presence anywhere above a value changes how it is read.
_PATH_MARKS = _SQL_KEYS | {"query"}


def _child_path(path: tuple[str, ...], key: str) -> tuple[str, ...]:
    """The path of a value under *key*: the marking keys above it, once each,
    then its own key. Equivalent for every check made on paths, and bounded
    in size however deep the value sits."""
    marks = tuple(k for k in path[:-1] if k in _PATH_MARKS)
    if path and path[-1] in _PATH_MARKS and path[-1] not in marks:
        marks = (*marks, path[-1])
    return (*marks, key)


def _iter_fields(value: object, path: tuple[str, ...] = ()):
    """Yield ``(key_path, text)`` for every string reachable from *value*.

    Walks with an explicit stack, so no nesting depth hides a value: what the
    tool receives is what gets checked. Each container is visited once.
    """
    seen: set[int] = set()
    stack: list[tuple[object, tuple[str, ...]]] = [(value, path)]
    while stack:
        item, item_path = stack.pop()
        if isinstance(item, str):
            yield item_path, item
            continue
        if isinstance(item, (bytes, bytearray, memoryview)):
            for text in _decoded(bytes(item)):
                yield item_path, text
            continue
        if item is None or isinstance(item, (bool, int, float)):
            continue
        if isinstance(item, (dict, list, tuple, set, frozenset)):
            if id(item) in seen:
                continue
            seen.add(id(item))
            if isinstance(item, dict):
                children = []
                for k, v in item.items():
                    if isinstance(k, str):
                        yield item_path, k
                    children.append((v, _child_path(item_path, str(k).lower())))
                stack.extend(reversed(children))
            else:
                stack.extend((v, item_path) for v in reversed(list(item)))
            continue
        # Query objects (SQLAlchemy text(), ORM statements, ...) carry their
        # SQL in __str__, which is what the database eventually receives.
        try:
            text = str(item)
        except Exception:
            text = None  # no string form: nothing a database could receive
        if text is not None:
            yield item_path, text


def _iter_strings(value: object):
    """Yield every string anywhere inside a (possibly nested) value."""
    for _path, text in _iter_fields(value):
        yield text


def _sanitize_sql(
    text: str,
    *,
    backslash_escapes: bool,
    hash_comments: bool,
    loose_dashes: bool,
    blank_literals: bool = True,
) -> tuple[str, bool]:
    """Strip comments and blank string literals; report whether quotes balance.

    Dialects disagree on what is a comment or an escaped quote, and each
    disagreement is a potential bypass, so callers scan every interpretation.
    """
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        pair = text[i:i + 2]
        if pair == "/*":
            close = text.find("*/", i + 2)
            inner = text[i + 2:] if close == -1 else text[i + 2:close]
            # MySQL executes the body of /*! ... */ version comments.
            if inner[:1] == "!" or inner[:2].upper() == "M!":
                out.append(" " + re.sub(r"^M?!\d*", "", inner, flags=re.IGNORECASE) + " ")
            else:
                out.append(" ")
            i = n if close == -1 else close + 2
        elif pair == "--" and (loose_dashes or text[i + 2:i + 3] in ("", " ", "\t", "\n", "\r")) or c == "#" and hash_comments:
            newline = text.find("\n", i)
            i = n if newline == -1 else newline
            out.append(" ")
        elif c in ("'", '"', "`"):
            j = i + 1
            closed = False
            while j < n:
                if backslash_escapes and text[j] == "\\":
                    j += 2
                    continue
                if text[j] == c:
                    if text[j + 1:j + 2] == c:
                        j += 2
                        continue
                    closed = True
                    break
                j += 1
            if not closed:
                out.append(text[i:] if not blank_literals else c)
                return "".join(out), False
            out.append(c + c if blank_literals else text[i:j + 1])
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out), True


def _comment_variants(code: str) -> set[str]:
    """*code* as it stands and with ``--`` and/or ``#`` line comments removed.

    Every reading a database might take counts: removing a comment can join
    a split statement, keeping it can keep a statement written after "--".
    """
    variants = {code}
    if "--" in code:
        variants.add(re.sub(r"--[^\n]*", " ", code))
    if "#" in code:
        variants |= {re.sub(r"#[^\n]*", " ", v) for v in variants}
    return variants


def _sql_variants(text: str) -> set[str]:
    """Every reading of *text* a real database might execute."""
    if len(text) > _MAX_TOKENIZED_CHARS:
        # Too large to tokenize on every call: scan the text as it stands, and
        # again with each kind of line comment removed, since a comment can
        # split a statement ("DROP--x\nTABLE"). This can only over-report
        # (keywords inside literals still count).
        return _comment_variants(re.sub(r"/\*M?!?\d*|\*/", " ", text, flags=re.IGNORECASE))
    variants: set[str] = set()
    needs_literals = bool(_DYNAMIC_RE.search(text))
    # Only try readings the text can actually differ under.
    backslash_options = (True, False) if "\\" in text else (False,)
    hash_options = (True, False) if "#" in text else (False,)
    dash_options = (True, False) if "--" in text else (False,)
    for backslash in backslash_options:
        for hashes in hash_options:
            for dashes in dash_options:
                options = {
                    "backslash_escapes": backslash,
                    "hash_comments": hashes,
                    "loose_dashes": dashes,
                }
                code, balanced = _sanitize_sql(text, **options)
                variants.add(code)
                if not balanced or needs_literals:
                    variants.add(_sanitize_sql(text, blank_literals=False, **options)[0])
    return variants


def _classify_statement(stmt: str) -> set[str]:
    labels: set[str] = set()
    if _DROP_RE.search(stmt) or _TRUNCATE_RE.search(stmt):
        labels.add(DESTRUCTIVE)
    if _DELETE_RE.search(stmt):
        labels.add(DESTRUCTIVE)
    has_real_where = _WHERE_RE.search(stmt) and not _matches_every_row(stmt)
    if _UPDATE_RE.search(stmt) and not has_real_where:
        labels.add(UPDATE_NO_WHERE)
    if _RISKY_RE.search(stmt):
        labels.add(RISKY)
    return labels


def _ast_labels(text: str) -> set[str]:
    """Classify with sqlglot when installed; regex remains the safety net."""
    if len(text) > _MAX_PARSED_CHARS:
        return set()
    try:
        import logging

        import sqlglot
        from sqlglot import exp
    except ImportError:
        return set()
    logging.getLogger("sqlglot").setLevel(logging.ERROR)
    try:
        trees = sqlglot.parse(text, error_level=sqlglot.ErrorLevel.RAISE)
    except Exception:
        return set()

    def non_positive(node) -> bool:
        negative = isinstance(node, exp.Neg)
        if negative:
            node = node.this
        if not isinstance(node, exp.Literal) or node.is_string:
            return False
        try:
            return negative or float(node.this) <= 0
        except ValueError:
            return False

    def broad(cond) -> bool:
        """See _BROAD_FILTER_RE."""
        if isinstance(cond, exp.Not) and isinstance(cond.this, exp.Is):
            inner = cond.this
            return isinstance(inner.this, exp.Column) and isinstance(
                inner.expression, exp.Null
            )
        if isinstance(cond, (exp.GT, exp.GTE)):
            return isinstance(cond.left, exp.Column) and non_positive(cond.right)
        if isinstance(cond, (exp.LT, exp.LTE)):
            return non_positive(cond.left) and isinstance(cond.right, exp.Column)
        return False

    def matches_all(where) -> bool:
        if where is None:
            return True
        cond = where.this
        while isinstance(cond, exp.Paren):
            cond = cond.this
        if isinstance(cond, exp.Or):
            return matches_all(exp.Where(this=cond.left)) or matches_all(
                exp.Where(this=cond.right)
            )
        if isinstance(cond, exp.Boolean):
            return bool(cond.this)
        if broad(cond):
            return True
        if isinstance(cond, exp.Literal):
            return cond.this not in ("0", "")
        if isinstance(cond, (exp.EQ, exp.GTE, exp.LTE)) and (
            cond.left.sql() == cond.right.sql()
        ):
            return True
        ops = {exp.EQ: "=", exp.NEQ: "<>", exp.LT: "<", exp.GT: ">",
               exp.LTE: "<=", exp.GTE: ">="}
        op = ops.get(type(cond))
        if op and all(isinstance(side, exp.Literal) for side in (cond.left, cond.right)):
            sides = [
                f"'{side.this}'" if side.is_string else side.this
                for side in (cond.left, cond.right)
            ]
            try:
                return _always_true(sides[0], op, sides[1])
            except ValueError:
                return True
        return False

    alter = getattr(exp, "Alter", None) or getattr(exp, "AlterTable", None)
    labels: set[str] = set()
    for tree in trees:
        if tree is None:
            continue
        for node in tree.walk():
            if isinstance(node, (exp.Drop, exp.TruncateTable)):
                labels.add(DESTRUCTIVE)
            elif alter is not None and isinstance(node, alter):
                if any(isinstance(a, exp.Drop) for a in node.args.get("actions") or []):
                    labels.add(DESTRUCTIVE)
            elif isinstance(node, exp.Delete):
                labels.add(DESTRUCTIVE)
            elif isinstance(node, exp.Update):
                if matches_all(node.args.get("where")):
                    labels.add(UPDATE_NO_WHERE)
            elif isinstance(node, exp.Merge) and node.find(exp.Delete):
                labels.add(RISKY)
    return labels


@lru_cache(maxsize=2048)
def _classify_sql(text: str) -> frozenset[str]:
    """Classify text known to be SQL. Regex and parser results are unioned."""
    labels: set[str] = set()
    for code in _sql_variants(text):
        for stmt in code.split(";"):
            labels |= _classify_statement(stmt)
    if _DYNAMIC_RE.search(text):
        labels.add(RISKY)
    return frozenset(labels | _ast_labels(text))


_STATEMENT_END_RE = re.compile(r"[;'\"`)]")


@lru_cache(maxsize=2048)
def _classify_unknown(text: str) -> frozenset[str]:
    """Classify a field of unknown type: only statement-shaped text counts."""
    labels: set[str] = set()
    # MySQL runs the body of /*! ... */ and /*M! ... */; other block comments
    # are dropped.
    unwrapped = re.sub(
        r"/\*M?!\d*(.*?)\*/", r" \1 ", text, flags=re.DOTALL | re.IGNORECASE
    )
    code = re.sub(r"/\*.*?\*/", " ", unwrapped, flags=re.DOTALL)
    for variant in _comment_variants(code):
        if (
            _SHAPED_DROP_RE.search(variant)
            or _SHAPED_TRUNCATE_RE.search(variant)
            or _SHAPED_DELETE_RE.search(variant)
            or _SHAPED_DELETE_BARE_RE.search(variant)
        ):
            labels.add(DESTRUCTIVE)
            break
    # Each statement ends at the next UPDATE at the latest, so the total work
    # stays linear however many there are.
    starts = [m.start() for m in _SHAPED_UPDATE_RE.finditer(code)]
    for start, limit in zip(starts, [*starts[1:], len(code)], strict=False):
        end = _STATEMENT_END_RE.search(code, start, limit)
        stmt = code[start:end.start() if end else limit]
        if not _WHERE_RE.search(stmt) or _matches_every_row(stmt):
            labels.add(UPDATE_NO_WHERE)
            break
        # The statement above stops at the first quote, so a tautology made of
        # strings ("WHERE 'a' = 'a'", "OR 'x' <> 'y'") is read up to the ';'.
        semi = code.find(";", start, limit)
        window = code[start:semi if semi != -1 else limit]
        if len(window) > len(stmt) and _matches_every_row(window):
            labels.add(UPDATE_NO_WHERE)
            break
    return frozenset(labels)


def _sql_labels(action: Action) -> set[str]:
    labels: set[str] = set()
    search_tool = bool(_SEARCH_TOOL_RE.search(action.tool_name))
    sql_tool = bool(_SQL_TOOL_RE.search(action.tool_name)) and not search_tool
    messaging = action.tool_name in _MESSAGING_TOOLS
    for path, text in _iter_fields(action.args):
        if (
            sql_tool
            or any(key in _SQL_KEYS for key in path)
            or ("query" in path and not search_tool and _SQL_START_RE.match(text))
        ):
            labels |= _classify_sql(text)
        elif messaging:
            code = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
            if _PROSE_STATEMENT_RE.search(code):
                labels.add(DESTRUCTIVE)
        elif path and path[-1] in _PROSE_KEYS:
            labels |= _classify_unknown(text) - {UPDATE_NO_WHERE}
        else:
            labels |= _classify_unknown(text)
    return labels


def _check_destructive_sql(action: Action) -> bool:
    return DESTRUCTIVE in _sql_labels(action)


def _check_bulk_update_sql(action: Action) -> bool:
    return UPDATE_NO_WHERE in _sql_labels(action)


def _check_risky_sql(action: Action) -> bool:
    return RISKY in _sql_labels(action)


def _as_size(value: object) -> float | None:
    """A count given as an int, a float or numeric text ("500")."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
    elif isinstance(value, str):
        try:
            number = float(value.strip())
        except ValueError:
            return None
    else:
        return None
    return number if math.isfinite(number) else None


def _iter_sizes(value: object, count_keys: set[str], list_keys: set[str]):
    """Yield the sizes a call asks for, at any depth: numbers under
    *count_keys*, and the length of collections under *list_keys*."""
    seen: set[int] = set()
    stack = [value]
    while stack:
        item = stack.pop()
        if not isinstance(item, (dict, list, tuple, set, frozenset)) or id(item) in seen:
            continue
        seen.add(id(item))
        if isinstance(item, dict):
            for k, v in item.items():
                if k in count_keys:
                    size = _as_size(v)
                    if size is not None:
                        yield size
                        continue
                if k in list_keys and isinstance(v, (list, tuple, set, frozenset)):
                    yield len(v)
                stack.append(v)
        else:
            stack.extend(item)


# Keys whose list holds the items an operation acts on, one by one.
_BULK_LIST_KEYS = {
    "ids", "items", "records", "rows", "recipients", "targets", "users",
    "files", "paths", "emails", "accounts", "keys", "documents", "messages_to_send",
}


def _check_file_delete(action: Action) -> bool:
    return action.tool_name in ("delete_file", "remove_file", "rm", "unlink")


def _check_send_message(action: Action) -> bool:
    return action.tool_name in ("send_email", "send_message", "send_slack", "post_message")


def _check_bulk_operation(action: Action) -> bool:
    return any(
        n > 100 for n in _iter_sizes(action.args, {"count", "limit"}, _BULK_LIST_KEYS)
    )


DEFAULT_RULES: list[Rule] = [
    Rule(
        name="destructive_sql",
        check=_check_destructive_sql,
        risk=RiskLevel.CRITICAL,
        reason="Destructive SQL detected (DROP/TRUNCATE/DELETE)",
    ),
    Rule(
        name="bulk_update_no_where",
        check=_check_bulk_update_sql,
        risk=RiskLevel.HIGH,
        reason="Bulk UPDATE without WHERE clause",
    ),
    Rule(
        name="risky_sql",
        check=_check_risky_sql,
        risk=RiskLevel.HIGH,
        reason="Schema, privilege or dynamic SQL change requires review",
    ),
    Rule(
        name="file_delete",
        check=_check_file_delete,
        risk=RiskLevel.HIGH,
        reason="File deletion requested",
    ),
    Rule(
        name="send_message",
        check=_check_send_message,
        risk=RiskLevel.MEDIUM,
        reason="Outbound message (email/chat)",
    ),
    Rule(
        name="bulk_operation",
        check=_check_bulk_operation,
        risk=RiskLevel.HIGH,
        reason="Bulk operation (>100 items)",
    ),
]


@dataclass
class RuleEngine:
    """Evaluates actions against a set of rules and returns the highest risk level."""

    rules: list[Rule] = field(default_factory=lambda: list(DEFAULT_RULES))

    def add_rule(self, rule: Rule) -> None:
        self.rules.append(rule)

    def evaluate(self, action: Action) -> tuple[RiskLevel, list[str]]:
        """Returns (highest_risk_level, list_of_triggered_reasons)."""
        triggered: list[str] = []
        highest = RiskLevel.LOW

        for rule in self.rules:
            if rule.check(action):
                triggered.append(rule.reason)
                if list(RiskLevel).index(rule.risk) > list(RiskLevel).index(highest):
                    highest = rule.risk

        return highest, triggered
