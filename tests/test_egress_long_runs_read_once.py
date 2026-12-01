"""A long run of one character or a short group of characters on a line (spaces, tabs, `+`, `a-`, `$a`, `{`) is read
in time in proportion to the line by every pattern the egress auditor applies to it, with the same reading: each
pattern gives the matches its one-regex form gives (compared here on random and edge strings), and a 1 MB run in each
place is read in a few seconds. The forms each reading turns on are pinned beside it end to end."""
import ast
import random
import re
import subprocess
import sys
from pathlib import Path

import pytest

import entrovouch.no_egress_auditor as nea
from entrovouch.no_egress_auditor import audit

SRC = "declared-remote-source"
NET = "script-network-command"
URL = "external-url"
ROOT = str(Path(nea.__file__).resolve().parent.parent)


@pytest.fixture(autouse=True, scope="module")
def _module_caches_as_found():
    # the audits here fill the module's per-set prefix cache; it is left as these tests found it
    cache = getattr(nea, "_PREFIX_DEPTH", {})
    before = dict(cache)
    yield
    cache.clear()
    cache.update(before)


def _found(tmp_path, files):
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))
    return sorted((_get(f, "file"), _get(f, "line"), _get(f, "kind"), _get(f, "detail"))
                  for f in audit(tmp_path).findings)


def _get(f, k):
    return f[k] if isinstance(f, dict) else getattr(f, k)


def _kinds(tmp_path, files):
    return sorted({(line, kind) for _, line, kind, _ in _found(tmp_path, files)})


def _inline(func: str, attr: str, shape: str) -> re.Pattern:
    """The pattern written in place in `func` (a constant first argument of `re.<attr>`) whose text matches `shape`."""
    tree = ast.parse(Path(nea.__file__).read_text(encoding="utf-8"))
    found = []
    for f in ast.walk(tree):
        if isinstance(f, ast.FunctionDef) and f.name == func:
            for c in ast.walk(f):
                if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == attr \
                        and isinstance(c.func.value, ast.Name) and c.func.value.id == "re" and c.args \
                        and isinstance(c.args[0], ast.Constant) and isinstance(c.args[0].value, str) \
                        and re.search(shape, c.args[0].value):
                    found.append(c.args[0].value)
    assert len(set(found)) == 1, (func, shape, found)
    return re.compile(found[0])


# --- each pattern gives the matches of its one-regex form ---------------------------------------------------------------

# The one-regex form of each pattern: the same language, written so that two quantifiers in a row may share a run
# (each such run is then split every way before the line is given up).
ONE_REGEX = {
    "duration": r"[ \t\n\v\f\r]*([+-]?(?:0[xX](?:[0-9a-fA-F]+\.?[0-9a-fA-F]*|\.[0-9a-fA-F]+)(?:[pP][+-]?\d+)?"
                r"|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?|(?i:inf(?:inity)?|nan)))([smhd]?)",
    "css_url": r"""(?i)(?:@import\s+(?:url\()?\s*['"]?|url\(\s*['"]?)(?:https?:)?//""",
    "css_selector": r"""\[\s*[\w-]+\s*[~|^$*]?=\s*['"]?[^\]\n]*://[^\]\n]*\]""",
    "jsx_close": r"</\s*(?:[A-Za-z][\w.:-]*)?\s*>",
    "markup_attr": r"""([@:\w.-]+)\s*=\s*("[^"]*"|'[^']*'|[^\s"'>]+)""",
    "make_append": r"^(?:export\s+|override\s+)?([A-Za-z_][\w-]*)\s*\+=\s*([\w./+@:=,$(){}-]+(?:[ \t]+[\w./+@:=,$(){}-]+)*)?\s*$",
    "ps_remote_member": r"(?i)\$(?:script:|global:|local:)?([A-Za-z_]\w*)(?:\.|\[[ \t]*['\"]?)(?:ComputerName|Session"
                        r"|CimSession|ToSession|FromSession|Cn)['\"]?[ \t]*\]?[ \t]*=[ \t]*"
                        r"(?!['\"]?(?:localhost|\.|127\.0\.0\.1|\$env:COMPUTERNAME)['\"]?(?:[\s;}]|$))[^\s;}]",
    "docker_host": r"""\b(?:DOCKER_HOST|CONTAINER_HOST)=['"]?([^\s'"]+)['"]?\s+(?:\S+=\S*\s+)*$""",
    "digits_end": r"[\d.]+$",
    "digits_exe_end": r"(?i)[\d.]*(?:\.exe)?$",
    "js_owner": r"([\w$]+)\s*\??\.$",
    "nc_proxy": r"-[A-Za-z]*[xX]\S*|--proxy(?:-type)?(?:=\S*)?",
    "curl_x": r"-[A-Za-z]*x\S*",
    "curl_x_plus": r"-[A-Za-z]*x\S+",
    "curl_xk": r"-[A-Za-z]*[xK]\S*",
    "wget_i": r"-[A-Za-z]*i\S*",
    "wget_off": r"(?i)\s*(?:use_proxy\s*=\s*(?:off|no|0)|\w*_proxy\s*=\s*|no_proxy\s*=.*)\s*",
    "jsx_names": r"</\s*([A-Za-z][\w.:-]*)?\s*>",
    "make_strip": r"\$[({]strip\s+([^(){}]*)[)}]",
    "jenkins_image": r"""\bimage\s*\(?\s*['"]([^'"\s]+)['"]""",
    "dollar_or_scheme": r"\$|\w+://",
    "ps_set": r"""^\s*\$([A-Za-z_]\w*)\s*=\s*(?:"([^"\s$`]+)"|'([^'\s]+)')\s*;?\s*$""",
    "python_cat": r"""(?:^|[\s;&|(`])\S*?(?:python[0-9.]*|pypy[0-9]*)(?:\.exe)?(?:\s+-\S+)*?\s+-[A-Za-z]*c\s*"?\$\(\s*cat\s*$""",
    "option_program": r"(?<![\w.\-$])(?:[\w.~${}()-]{0,256}/)?([\w.+-]+?)(?:\.exe)?(?=[ \t]+(?:-|\$|\"\$))",
    "js_element_name": r"""(?i)\b([\w$]+)\s*=\s*(?:new\s+Image\b|(?:[\w$.]+\.)?createElement\s*\(\s*['"`](?:img|script|iframe|audio|video|source|embed)['"`])""",
    "ps_alias": r"""(?i)^\s*(?:Set-Alias|New-Alias|sal|nal)\s+(?:-Name\s+)?['"]?([\w-]+)['"]?\s+"""
                r"""(?:-Value\s+)?['"]?([\w.\\/:-]+)['"]?\s*(?:-\w+(?::\S+|\s+\S+)?\s*)*$""",
    "template": r"\{\{.*?\}\}|<%.*?%>",
    "scheme": r"(?i)([a-z][a-z0-9+.-]*)://",
}
ONE_REGEX["remote_spec"] = (r"""(?:^|\s|['"])(?:[^\s@'"]+@)?(?:[\w.-]{2,}|\[[0-9A-Fa-f:.%\w]+\])::?(?!\\)[^\s]*"""
                            r"""|\w+://|\$""")
ONE_REGEX["db_settings"] = (
    r"(?mi)(?:^|[;&|(])[ \t]*(?:\.|source)[ \t]+(?:<\(|\S*(?:env|conf|cfg|settings|secret|credential))"
    r"|\benv[ \t]+(?:-\S+[ \t]+)*\"?(?:\$\(|`)|\bdotenvx?\b"
    r"|\b(?:export|declare[ \t]+-\w*x\w*|typeset[ \t]+-\w*x\w*)[ \t]+(?:--[ \t]+)?\"?\$\{?\w+\}?\"?[ \t]*(?:[;&|)]|$)")


def _put_back(name: str, changes: list[tuple[str, str]]) -> re.Pattern:
    """The module's pattern `name` with each part this file names written in its one-regex form. A pattern already in
    that form is returned as it is; one in neither form fails the test that reads it."""
    pattern = getattr(nea, name)
    text = pattern.pattern
    for new, old in changes:
        if text.count(new) == 1:
            text = text.replace(new, old)
        else:
            assert text.count(old) == 1, f"{name} holds neither {new!r} nor {old!r}"
    return re.compile(text, pattern.flags)


ONE_REGEX_RE = {k: re.compile(v) for k, v in ONE_REGEX.items()}
PUT_BACK = {
    "install": lambda: _put_back("_SCRIPT_INSTALL_RE", [(r"install\s+(?:\S.*\s)?--install-hooks",
                                                         r"install\s+(?:.*\s)?--install-hooks")]),
    "command_prefix": lambda: _put_back("_COMMAND_PREFIX_RE", [
        (r"""(?:[\w.,{}-]+\s*[:=]\s*(?:[|>][-+]?\s*|[-+]\s*)?)?""", r"""(?:[\w.,{}-]+\s*[:=]\s*[|>]?[-+]?\s*)?"""),
        (r"|\S(?=\S*?==\S)\S*)\s+", r"|\S+==\S+)\s+")]),
}
WS = [" ", " ", " ", "\t", "\n", "\r", "\x0b", "\x0c", "\xa0", "\u3000", "\x85", "\u2028"]
PUNCT = list("'\"`()[]{}<>=:;,.-+/\\$@#!&|*~%^?_")
# letters and digits beyond ASCII, which `\w` and `str.isalnum` take: e acute, superscript two, Arabic-Indic three,
# a titlecase digraph, the Kelvin sign, the long s, the dotted capital I, the dotless i, the final sigma, Roman
# numeral one, a CJK character
NON_ASCII = ["\xe9", "\xc9", "\xb2", "\u0663", "\u01c5", "\u212a", "\u017f", "\u0130", "\u0131", "\u03c2", "\u2160",
             "\u4e2d"]


def _span_groups(m):
    return None if m is None else (m.span(), m.groups())


def _created(src):
    """The one-regex form of the pattern `_created_element_src_re` builds for `src`."""
    if not nea._JS_ELEMENT_CREATE_RE.search(src):
        return None
    names = sorted({m.group(1) for m in ONE_REGEX_RE["js_element_name"].finditer(src)})
    sets = r"""\s*\.\s*(?:src\s*=(?!=)|setAttribute\s*\(\s*['"`]src['"`]\s*,)"""
    on_name = r"(?<![\w$.])(?:" + "|".join(re.escape(n) for n in names) + r")" + sets if names else None
    on_creation = r"""(?:createElement\s*\(\s*['"`]\w+['"`]\s*\)|new\s+Image\s*(?:\(\s*\))?)\s*\)*""" + sets
    return re.compile(f"{on_name}|{on_creation}" if on_name else on_creation, re.IGNORECASE)


CREATED_SRC = "img = new Image(); el = document.createElement('img')"
SPAN = lambda r: f"<{r.start()},{r.end()}>"                                               # noqa: E731
# (name, the one-regex form's reading of a string, the module's reading of it, words to build strings from, cap)
READINGS = [
    ("duration", lambda s: _span_groups(ONE_REGEX_RE["duration"].fullmatch(s)),
     lambda s: _span_groups(nea._DURATION_NUMBER_RE.fullmatch(s)), ["0x", "1", "12", ".", "e", "+", "-", "p", "inf", "s"]),
    ("css_url", lambda s: _span_groups(ONE_REGEX_RE["css_url"].search(s)), lambda s: _span_groups(nea.CSS_URL_RE.search(s)),
     ["@import", "url(", "http:", "//", "'", '"', "x", "("]),
    ("css_selector", lambda s: ONE_REGEX_RE["css_selector"].sub(SPAN, s), lambda s: nea._css_selector_url_sub(SPAN, s),
     ["[", "]", "a", "=", "^=", "'", "://", "http", "\n"]),
    ("jsx_close", lambda s: [_span_groups(ONE_REGEX_RE["jsx_close"].match(s, i)) for i in range(len(s) + 1)],
     lambda s: [_span_groups(nea._JSX_CLOSE_TAG_RE.match(s, i)) for i in range(len(s) + 1)],
     ["</", "<", "/", ">", "a", "x.y", "-", "1"]),
    ("markup_attr", lambda s: [_span_groups(m) for m in ONE_REGEX_RE["markup_attr"].finditer(s)],
     lambda s: [_span_groups(m) for m in nea._MARKUP_ATTR_RE.finditer(s)], ["a", "href", "@x", ":y", "=", '"', "'", ">"]),
    ("make_append", lambda s: _span_groups(ONE_REGEX_RE["make_append"].match(s)),
     lambda s: _span_groups(nea._MAKE_APPEND_VARIABLE_RE.match(s)), ["export ", "X", "+=", "a", "$(X)", "#", ":"]),
    ("ps_remote_member", lambda s: [_span_groups(m) for m in ONE_REGEX_RE["ps_remote_member"].finditer(s)],
     lambda s: [_span_groups(m) for m in nea._PS_REMOTE_MEMBER_RE.finditer(s)],
     ["$s", ".ComputerName", "['Cn']", "[", "]", "'", "=", "localhost", "srv"]),
    ("docker_host", lambda s: _span_groups(ONE_REGEX_RE["docker_host"].search(s[:60])),
     lambda s: _span_groups(nea._DOCKER_HOST_RE.search(s[:60])), ["DOCKER_HOST=", "tcp://h", "=", "a", "A=b", "==", "'"]),
    ("remote_spec", lambda s: _span_groups(ONE_REGEX_RE["remote_spec"].search(s)),
     lambda s: _span_groups(nea._REMOTE_SPEC_RE.search(s)), ["@", "host", ":", "://", "http", "$", "-", "'", "\\"]),
    ("install", lambda s: [_span_groups(m) for m in PUT_BACK["install"]().finditer(s)],
     lambda s: [_span_groups(m) for m in nea._SCRIPT_INSTALL_RE.finditer(s)],
     ["pre-commit", "install", "--install-hooks", "-", "npm", "ci", ";"]),
    ("db_settings", lambda s: _span_groups(ONE_REGEX_RE["db_settings"].search(s)),
     lambda s: _span_groups(nea._DB_SETTINGS_READ_RE.search(s)), ["declare", "typeset", "-x", "-aX", "x", "$A", "${B}", ";"]),
    ("command_prefix", lambda s: _span_groups(PUT_BACK["command_prefix"]().match(s)),
     lambda s: _span_groups(nea._COMMAND_PREFIX_RE.match(s)),
     ["run:", "a =", "|", ">", "-", "+", "sudo ", "RUN", "[", "if ", "/i ", "not ", "a==b", "==", "=", "%A%", "x"]),
    ("created", lambda s: [_span_groups(m) for m in _created(CREATED_SRC).finditer(s)],
     lambda s: [_span_groups(m) for m in nea._created_element_src_re(CREATED_SRC).finditer(s)],
     ["new", " Image", "img", "el", "IMG", "\u0130MG", "E\u029f", ".", "src", "=", "(", ")", "setAttribute", "'src'", ",",
      "createElement('img')"]),
    ("option_program", lambda s: [_span_groups(m) for m in ONE_REGEX_RE["option_program"].finditer(s)],
     lambda s: [_span_groups(m) for m in nea._option_programs(s)],
     ["npm", "git", "/", "a/", "${X}", "+", ".exe", " -", " $", ' "$', "\t", "~"]),
    ("js_element_name", lambda s: [_span_groups(m) for m in ONE_REGEX_RE["js_element_name"].finditer(s)],
     lambda s: [_span_groups(m) for m in nea._js_element_names(s)],
     ["img", "a", "$", "$a", " ", "=", "new Image", "document.createElement('img')", "w.", "x1"]),
    ("ps_alias", lambda s: (lambda m: None if m is None else (m.group(1), m.group(2)))(ONE_REGEX_RE["ps_alias"].match(s)),
     lambda s: nea._ps_alias(s), ["Set-Alias", "sal", " ", "-Name", "-Value", "-Scope", "-a", ":", "a", "-", "'", "git", "]", "\\"]),
    ("template", lambda s: ONE_REGEX_RE["template"].sub(lambda t: re.sub(r"\s+", "", t.group(0)), s),
     lambda s: nea._template_expressions_as_words(s), ["{{", "}}", "<%", "%>", "{", "}", " ", "\n", "a"]),
]
# the patterns written in place: (name, function, re.<attr>, a shape of its text, how the module calls it, words)
INLINE = [
    ("digits_end", "program", "sub", r"\[\\d\.\]\+\$$", "sub_empty", ["1", ".", "python", "3", "x", "!"]),
    ("digits_exe_end", "program", "sub", r"\\\.exe\)\?\$$", "sub_empty", ["1", ".", ".exe", "python", "x", "#"]),
    ("js_owner", "_js_net_calls", "search", r"\\\?\?\\\.\$$", "search", ["a", "$", "_", "?", ".", " ", ";"]),
    ("nc_proxy", "_fetch_routed", "fullmatch", r"--proxy\(\?:-type\)", "fullmatch", ["-", "x", "X", "a", "--proxy"]),
    ("curl_x", "_fetch_routed", "fullmatch", r"^-\[A-Za-[a-z]+\]\*x\\S\*$", "fullmatch", ["-", "x", "X", "a", "=", " "]),
    ("curl_x_plus", "_fetch_routed", "fullmatch", r"^-\[A-Za-[a-z]+\]\*x\\S\+$", "fullmatch", ["-", "x", "a", "h", " "]),
    ("curl_xk", "_fetch_routed", "fullmatch", r"\[xK\]", "fullmatch", ["-", "x", "K", "k", "a", " "]),
    ("wget_i", "_fetch_routed", "fullmatch", r"\]\*i\\S\*$", "fullmatch", ["-", "i", "I", "a", " "]),
    ("wget_off", "_fetch_routed", "fullmatch", r"use_proxy", "fullmatch", ["use_proxy", "=", "off", "no_proxy", " ", "\n"]),
    ("jsx_names", "_scan_js", "finditer", r"^</", "finditer", ["</", "<", "/", ">", "a", "x.y", " "]),
    ("make_strip", "_make_programs_named", "sub", r"strip", "sub_group1", ["$(strip", "${strip", " ", "\n", "a", ")", "}"]),
    ("jenkins_image", "_check_script_lines", "search", r"^\\bimage", "search", ["image", "(", " ", "'", '"', "x:1"]),
    ("dollar_or_scheme", "_check_script_lines", "search", r"^\\\$\|", "search", ["$", "a", "http", "://", "_"]),
    ("ps_set", "_windows_programs_named", "compile", r"^\^\\s\*\\\$", "match", ["$a", "=", '"v"', "'v'", ";", " ", "\n"]),
    ("python_cat", "_python_reads_heredoc", "search", r"pypy", "truth", ["python", " -c", '"', "$(", "cat", ";", "|", "("]),
    ("scheme", "_offline_install", "finditer", r"\)://$", "groups", ["http", "file", "git+ssh", "://", "1", "+", "-", "a"]),
]


def _strings(rng, words, n):
    for _ in range(n):
        out = []
        for _ in range(rng.randint(0, 12)):
            r = rng.random()
            if r < 0.45:
                out.append(rng.choice(words))
            elif r < 0.65:
                out.append(rng.choice(WS) * rng.choice([1, 1, 2, 5, 20]))
            elif r < 0.73:
                out.append(rng.choice(PUNCT))
            elif r < 0.8:
                out.append(rng.choice(NON_ASCII))
            else:
                out.append(rng.choice(words + PUNCT + NON_ASCII + list("aix019_")) * rng.randint(2, 25))
        yield "".join(out)


@pytest.mark.parametrize("name,old,new,words", READINGS, ids=[r[0] for r in READINGS])
def test_each_pattern_gives_the_matches_of_its_one_regex_form(name, old, new, words):
    rng = random.Random(f"2026112841-{name}")
    for s in _strings(rng, words, 2000):
        assert old(s) == new(s), (name, s)


def _call(pattern, how, s):
    if how in ("search", "match", "fullmatch"):
        return _span_groups(getattr(pattern, how)(s))
    if how == "finditer":
        return [_span_groups(m) for m in pattern.finditer(s)]
    if how == "sub_empty":
        return pattern.sub("", s)
    if how == "sub_group1":
        return pattern.sub(r"\1", s)
    if how == "groups":
        return [m.groups() for m in pattern.finditer(s)]
    return pattern.search(s) is not None


@pytest.mark.parametrize("name,func,attr,shape,how,words", INLINE, ids=[r[0] for r in INLINE])
def test_each_pattern_written_in_place_gives_the_matches_of_its_one_regex_form(name, func, attr, shape, how, words):
    module = _inline(func, attr, shape)
    rng = random.Random(f"2026112842-{name}")
    for s in _strings(rng, words, 3000):
        assert _call(ONE_REGEX_RE[name], how, s) == _call(module, how, s), (name, s)


@pytest.mark.parametrize("line,expected", [
    ("Set-Alias g git", ("g", "git")),
    ("Set-Alias -Name g -Value C:\\Git\\git.exe -Scope Global", ("g", "C:\\Git\\git.exe")),
    ("sal -Name x y", ("x", "y")),
    ("sal a -Value", ("a", "-Value")),
    ("sal -Name -Value y", ("-Value", "y")),
    ("Set-Alias a b -Scope  Global", ("a", "b")),
    ("Set-Alias a b -Scope \t Global -Force", ("a", "b")),
    ("sal -name x -VALUE y -z", ("x", "y")),
    ("nal 'g' \"git\" -Option AllScope -Force", ("g", "git")),
    ("Set-Alias a b-c -x:y -z w", ("a", "b-c")),
    ("Set-Alias a v-q:" + "-a" * 40 + "+", ("a", "v")),
    ("Set-Alias a a-a:" + "a-" * 40 + " ]", None),
    ("Set-Alias a b ]", None),
    ("Get-Alias a b", None),
])
def test_an_alias_line_gives_the_name_and_value_the_pattern_gives(line, expected):
    assert nea._ps_alias(line) == expected
    m = ONE_REGEX_RE["ps_alias"].match(line)
    assert (None if m is None else (m.group(1), m.group(2))) == expected


def test_an_alias_line_with_letters_and_spaces_beyond_ascii_gives_the_patterns_reading():
    # an alias head, a name and a value, then options and words in which letters, digits and white space beyond ASCII
    # stand where the pattern's `\w`, `\s` and `\S` read them (few enough options that the pattern answers at once)
    rng = random.Random("2026112870-alias")
    tail = ["-Scope", "-a", "-x:", ":", "y", "-", " ", "  ", "\t", "'", '"', "]"] + NON_ASCII + WS
    for _ in range(4000):
        line = (rng.choice(["", " ", "\xa0", "\u3000"]) + rng.choice(["Set-Alias", "sal", "nal", "New-Alias"])
                + rng.choice([" ", "\xa0", "\u2028", "\u3000"]) + rng.choice(["", "-Name "]) + rng.choice(["g", "\xe9", "a\xb2"])
                + rng.choice([" ", "\xa0", "\u3000", "\x85"]) + rng.choice(["", "-Value "])
                + rng.choice(["git", "\u0663.exe", "C:\\\u212a\\x", "a-\xe9"])
                + "".join(rng.choice(tail) for _ in range(rng.randint(0, 8))))
        m = ONE_REGEX_RE["ps_alias"].match(line)
        assert nea._ps_alias(line) == (None if m is None else (m.group(1), m.group(2))), line


@pytest.mark.parametrize("text", [
    "a[\xe9=x://y]", "a[\xe9\xb2-=x://y]", "a[a\xa0=x://y]", "a[a=\u3000'x://y']", "a[a\xa0^=\u2028x://y]",
    "a[\u0663 *= x://y]", "a[\u212a=x://y] b[\u017f\u3000~=\x85x://z]",
])
def test_a_selector_with_letters_and_spaces_beyond_ascii_reads_as_the_pattern(text):
    assert nea._css_selector_url_sub(SPAN, text) == ONE_REGEX_RE["css_selector"].sub(SPAN, text) != text


@pytest.mark.parametrize("text,expected", [
    ("FROM {{ base_image }}", "FROM {{base_image}}"),
    ("FROM python:{{ v }} AS b", "FROM python:{{v}} AS b"),
    ("FROM <% img %>", "FROM <%img%>"),
    ("FROM {{ a }} {{ b", "FROM {{a}} {{ b"),
    ("FROM <%" + "{" * 50 + "}", "FROM <%" + "{" * 50 + "}"),
    ("{{{ a }}}", "{{{a}}}"),
    ("{{ a\n}}", "{{ a\n}}"),
])
def test_a_template_expression_is_read_as_one_word(text, expected):
    assert nea._template_expressions_as_words(text) == expected


@pytest.mark.parametrize("line", [
    "npm --prefix web ci", "/usr/bin/git -C d pull", "a+b.exe -x", "~/x/pip.exe $F", "$a/npm -x", "x/npm \"$X\"",
    "x/" + "a" * 255 + "/npm -x", "x/" + "a" * 256 + "/npm -x", "x/" + "a" * 257 + "/npm -x", "+" * 30 + " -x",
    "+" * 30 + "~ -x", "a.b+c-d.exe\t\t-x", "(x)/npm -x y/pip -q", "a{b}/c -x", "-x -y", "a/ -x", "/ -x",
])
def test_a_program_before_its_options_is_found_where_the_pattern_finds_it(line):
    old = [_span_groups(m) for m in ONE_REGEX_RE["option_program"].finditer(line)]
    assert [_span_groups(m) for m in nea._option_programs(line)] == old


# --- the same readings end to end -------------------------------------------------------------------------------------

EVIL = "https://evil.example.com/x"


@pytest.mark.parametrize("files,expected", [
    # a Makefile `+=` line whose value is empty and whose comment holds a reference (`# was $(Y)`)
    ({"Makefile": "Y = a\nX +=    # was $(Y)\nall:\n\techo $(X)\n"}, []),
    ({"Makefile": "X = curl\nX += -s    # quiet\nall:\n\t$(X) " + EVIL + "\n"}, [(4, NET)]),
    # a PowerShell alias, its value read with options after it
    ({"a.ps1": "Set-Alias -Name g -Value curl.exe -Scope Script\ng " + EVIL + "\n"}, [(2, NET)]),
    ({"a.ps1": "Set-Alias g curl.exe\ng " + EVIL + "\n"}, [(2, NET)]),
    ({"a.ps1": "Set-Alias g notepad.exe\ng " + EVIL + "\n"}, [(2, URL)]),
    # a program's options set aside before its subcommand
    ({"a.sh": "npm --prefix web ci\n"}, [(1, NET)]),
    # a template's FROM read as one word
    ({"Dockerfile.j2": "FROM {{ base_image }}\nRUN make\n"}, [(1, SRC)]),
    # an element this script creates loads the address set as its src
    ({"a.js": "var img = new Image();\nimg.src = '" + EVIL + "';\n"}, [(2, URL), (2, "unresolved-call")]),
    ({"a.js": "(new Image  ).src = '" + EVIL + "';\n"}, [(1, URL), (1, "unresolved-call")]),
    # an attribute selector holding an address is a selector, not a fetch
    ({"a.css": "a[href^='" + EVIL + "'] { color: red }\n"}, []),
    ({"a.css": "a { background: url(" + EVIL + ") }\n"}, [(1, "html-external")]),
    # an offline install from local files, and one that names an address
    ({"a.sh": "pip install --no-index --find-links ./wheels ./x.whl\n"}, []),
    ({"a.sh": "pip install --no-index https://evil.example.com/x.whl\n"}, [(1, NET)]),
    # a copy to this machine
    ({"a.sh": "scp x [::1]:/tmp\n"}, [(1, "loopback-call")]),
    ({"a.sh": "scp x localhost:/tmp\n"}, [(1, "loopback-call")]),
])
def test_the_readings_these_patterns_turn_on_are_unchanged(tmp_path, files, expected):
    assert _kinds(tmp_path, files) == expected


# --- a 1 MB run in each place: each read in a few seconds -------------------------------------------------------------

# Run in a child process, the package's folder first on its path, so a regression fails here instead of holding the
# suite. Each row builds a text of about N characters and calls what the module calls on it.
CHILD = r'''
import ast, re, sys, time
sys.path.insert(0, sys.argv[1])
import entrovouch.no_egress_auditor as m
name, N = sys.argv[2], int(sys.argv[3])


def inline(func, attr, shape):
    tree = ast.parse(open(m.__file__, encoding="utf-8").read())
    for f in ast.walk(tree):
        if isinstance(f, ast.FunctionDef) and f.name == func:
            for c in ast.walk(f):
                if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == attr \
                        and isinstance(c.func.value, ast.Name) and c.func.value.id == "re" and c.args \
                        and isinstance(c.args[0], ast.Constant) and isinstance(c.args[0].value, str) \
                        and re.search(shape, c.args[0].value):
                    return re.compile(c.args[0].value)
    raise SystemExit("no pattern")


def every(it):
    for _ in it:
        pass


created = m._created_element_src_re("x = new Image")
ROWS = {
    "duration": lambda: m._DurationForm.fullmatch("+0" + "7" * N + "s="),
    "duration_hex": lambda: m._DurationForm.fullmatch("0x" + "7" * N + "s="),
    "css_url": lambda: m.CSS_URL_RE.search("@import " + "\xa0" * N + ":"),
    "jsx_close": lambda: m._JSX_CLOSE_TAG_RE.match("</ " + "\xa0" * N, 0),
    "markup_attr": lambda: every(m._MARKUP_ATTR_RE.finditer('@ ="' + "_" * N + "]")),
    "remote_spec": lambda: m._REMOTE_SPEC_RE.search("'" + "_" * N),
    "docker_host": lambda: m._DOCKER_HOST_RE.search("DOCKER_HOST=x " + "a==b " * (N // 5) + ";"),
    "install_finditer": lambda: every(m._SCRIPT_INSTALL_RE.finditer("pre-commit install " + " \t" * (N // 2)
                                                                    + " --install-hooksx")),
    "install_match": lambda: m._SCRIPT_INSTALL_RE.match("pre-commit install" + " " * N + "]"),
    "make_append": lambda: m._MAKE_APPEND_VARIABLE_RE.match("Aa+=" + "\xa0" * N + "#"),
    "ps_remote_member": lambda: every(m._PS_REMOTE_MEMBER_RE.finditer("$A.ComputerName " + "\t" * N + "\x01")),
    "db_settings": lambda: m._DB_SETTINGS_READ_RE.search("declare -ax" + "x" * N + ":"),
    "db_settings_typeset": lambda: m._DB_SETTINGS_READ_RE.search("typeset -ax" + "x" * N + ":"),
    "command_prefix": lambda: m._COMMAND_PREFIX_RE.match("a:" + " " * N + "\\}"),
    "command_prefix_if": lambda: m._COMMAND_PREFIX_RE.match("if /i a==" + "=" * N + " b"),
    "created": lambda: every(created.finditer("var a = new Image" + " " * N + "x;")),
    "option_program": lambda: m._blank_leading_options("/" + "+" * N + ".exe"),
    "js_element_name": lambda: m._created_element_src_re("var a =" + "$a" * (N // 2) + ":\nx = new Image"),
    "ps_alias": lambda: m._ps_alias_at_line_start(["Set-Alias a a-a:" + "a-" * (N // 2) + " ]"]),
    "digits_end": lambda: inline("program", "sub", r"\[\\d\.\]\+\$$").sub("", "." * N + "!"),
    "digits_exe_end": lambda: inline("program", "sub", r"\\\.exe\)\?\$$").sub("", "." * N + ".exe#"),
    "js_owner": lambda: inline("_js_net_calls", "search", r"\\\?\?\\\.\$$").search("$" * N + ".;"),
    "nc_proxy": lambda: inline("_fetch_routed", "fullmatch", r"--proxy\(\?:-type\)").fullmatch("-" + "x" * N + "x "),
    "curl_x": lambda: inline("_fetch_routed", "fullmatch", r"^-\[A-Za-[a-z]+\]\*x\\S\*$").fullmatch("-Ax" + "x" * N + "\n"),
    "curl_x_plus": lambda: inline("_fetch_routed", "fullmatch", r"^-\[A-Za-[a-z]+\]\*x\\S\+$").fullmatch("-" + "x" * N
                                                                                                    + "xa\n"),
    "curl_xk": lambda: inline("_fetch_routed", "fullmatch", r"\[xK\]").fullmatch("-x" + "x" * N + "\n"),
    "wget_i": lambda: inline("_fetch_routed", "fullmatch", r"\]\*i\\S\*$").fullmatch("-" + "i" * N + " "),
    "wget_off": lambda: inline("_fetch_routed", "fullmatch", r"use_proxy").fullmatch("no_proxy=" + "\xa0" * N + " ]"),
    "jsx_names": lambda: every(inline("_scan_js", "finditer", r"^</").finditer("</" + "\xa0" * N + "}")),
    "make_strip": lambda: inline("_make_programs_named", "sub", r"strip").sub(r"\1", "$(strip " + "\n " * (N // 2)
                                                                                 + "\n"),
    "jenkins_image": lambda: inline("_check_script_lines", "search", r"^\\bimage").search("image " + "\xa0" * N + "\x01"),
    "dollar_or_scheme": lambda: inline("_check_script_lines", "search", r"^\\\$\|").search("_" * N + "="),
    "ps_set": lambda: inline("_windows_programs_named", "compile", r"^\^\\s\*\\\$").match('$A="0" ' + "\n" * N + '"'),
    "python_cat": lambda: inline("_python_reads_heredoc", "search", r"pypy").search("|" * N + "python -c$(cat'"),
    "scheme": lambda: every(inline("_offline_install", "finditer", r"\)://$").finditer("a" + "x" * N + "!")),
}
row = ROWS[name]
t = time.perf_counter()
row()
print(time.perf_counter() - t)
'''
TIMED = ["duration", "duration_hex", "css_url", "jsx_close", "markup_attr", "remote_spec", "docker_host", "install_finditer",
         "install_match", "make_append", "ps_remote_member", "db_settings", "db_settings_typeset", "command_prefix", "command_prefix_if",
         "option_program",
         "js_element_name", "ps_alias", "digits_end", "digits_exe_end", "js_owner", "nc_proxy", "curl_x", "curl_x_plus",
         "curl_xk", "wget_i", "wget_off", "jsx_names", "make_strip", "jenkins_image", "dollar_or_scheme", "ps_set",
         "python_cat", "scheme"]


@pytest.mark.parametrize("name", TIMED)
def test_a_one_megabyte_run_is_read_in_a_few_seconds(name):
    try:
        r = subprocess.run([sys.executable, "-c", CHILD, ROOT, name, str(1 << 20)], capture_output=True, text=True,
                           timeout=60)
    except subprocess.TimeoutExpired:
        pytest.fail(f"a 1 MB run in the {name} place did not finish in 60 s")
    assert r.returncode == 0, r.stderr
    assert float(r.stdout.split()[-1]) < 10, f"a 1 MB run in the {name} place is read in under 10 s"


def test_a_long_run_after_new_image_is_read_in_a_few_seconds():
    # the creation itself, with white space and no `.` after it, at 64 KB
    try:
        r = subprocess.run([sys.executable, "-c", CHILD, ROOT, "created", str(1 << 16)], capture_output=True, text=True,
                           timeout=60)
    except subprocess.TimeoutExpired:
        pytest.fail("a 64 KB run after `new Image` did not finish in 60 s")
    assert r.returncode == 0, r.stderr
    assert float(r.stdout.split()[-1]) < 10


def test_a_short_alias_line_of_many_options_is_read_at_once(tmp_path):
    # options that each may end at the next one (`-a:` repeated): the alias pattern alone tries every way of
    # splitting them, so a line of 60 of them, about 200 characters, would take hours; it is read in a moment
    (tmp_path / "t").mkdir()
    (tmp_path / "t" / "a.ps1").write_text("Set-Alias a b " + "-a:" * 60 + " ]\ncurl " + EVIL + "\n", encoding="utf-8")
    code = ("import sys, time; sys.path.insert(0, sys.argv[1]); import entrovouch.no_egress_auditor as m; "
            "t = time.perf_counter(); r = m.audit(sys.argv[2]); print(sorted((f['line'] if isinstance(f, dict) else "
            "f.line) for f in r.findings), time.perf_counter() - t)")
    try:
        r = subprocess.run([sys.executable, "-c", code, ROOT, str(tmp_path / "t")], capture_output=True, text=True,
                           timeout=60)
    except subprocess.TimeoutExpired:
        pytest.fail("a 200-character alias line did not finish in 60 s")
    assert r.returncode == 0, r.stderr
    assert r.stdout.startswith("[2]") and float(r.stdout.split()[-1]) < 5


AUDIT_CHILD = ("import sys, time; sys.path.insert(0, sys.argv[1]); import entrovouch.no_egress_auditor as m; "
               "t = time.perf_counter(); r = m.audit(sys.argv[2]); print(len(r.findings), time.perf_counter() - t)")
MB = 1 << 20


@pytest.mark.parametrize("rel,text", [
    ("Makefile", "Y = a\nX +=" + " " * MB + "# was $(Y)\nall:\n\techo $(X)\n"),
    ("Makefile", "Y = a\nX +=" + " " * (2 * MB) + "# was $(Y)\nall:\n\techo $(X)\n"),
    ("a.js", "var a = new Image" + " " * (64 * 1024) + "x;\n"),
    ("a.js", "var a =" + "$a" * (MB // 2) + ":\nvar b = new Image();\n"),
    ("a.ps1", "Set-Alias a a-a:" + "a-" * (MB // 2) + " ]\n"),
    (".github/workflows/ci.yml", "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: npm --prefix web ci /"
     + "+" * MB + ".exe\n"),
    ("Dockerfile.j2", "FROM <%" + "{" * MB + "} x\n"),
    ("a.sh", "pip install --no-index --find-links ./wheels ./x.whl a" + "x" * MB + "!\n"),
    ("a.sh", "FOO=" + "." * MB + "=bar\n"),
    ("a.css", "[a=" * (MB // 3) + "\n"),
    ("a.css", "[a=" * (MB // 3) + "]\n"),
    ("a.css", "[a=x://" * (MB // 7) + "\n"),
    ("a.css", "a[b =" + "\t" * MB + "'\n"),
    ("a.sh", "scp x [::1]:/tmp" + "_" * MB + "=\n"),
], ids=["make-append-1mb", "make-append-2mb", "new-image", "element-name", "alias", "option-program", "template",
        "offline-install-word", "assignment-of-dots", "selector-repeated", "selector-repeated-closed",
        "selector-addresses-unclosed", "selector-tabs", "copy-word"])
def test_a_file_with_one_long_run_is_audited_in_linear_time(tmp_path, rel, text):
    p = tmp_path / "t" / rel
    p.parent.mkdir(parents=True)
    p.write_text(text, encoding="utf-8", newline="\n")
    try:
        r = subprocess.run([sys.executable, "-c", AUDIT_CHILD, ROOT, str(tmp_path / "t")], capture_output=True,
                           text=True, timeout=120)
    except subprocess.TimeoutExpired:
        pytest.fail(f"{rel} with one long run did not finish in 120 s")
    assert r.returncode == 0, r.stderr
    assert float(r.stdout.split()[-1]) < 30, f"{rel} with a run of about 1 MB is audited in under 30 s"
