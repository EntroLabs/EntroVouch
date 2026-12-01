"""Commands in Jenkinsfiles, shell scripts, batch files and PowerShell: a `/` in Groovy divides after a name, a number,
a string or a closer and opens a slashy string where Groovy's lexer starts one, a process substitution runs its
commands, a line of many program names is read in linear time, and the readings of quoted commands, substitutions,
dollar-slashy strings and PowerShell hashtables each have a row. A `${ }` inside a GString or a slashy string is code
with its own strings, Groovy beside a step and a second step in the same quotes are read, and a `<( )` inside a quoted
string that is not a command is text. Every reading is pinned with the neighbour that must stay as it is; a stated
limit is a strict xfail beside the reading that holds."""
import time

import pytest

from entrovouch.no_egress_auditor import audit
from _speed import SLOW

U = "https://evil.example.com/x"
L = "http://localhost/"
GL = "git " + "ls-remote origin"     # a command that reaches the network; spelled in two parts like the others here
J = "Jenkinsfile"
NET = "script-network-command"


def _kinds(tmp_path, name, text):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode("utf-8"))
    get = lambda f, k: f[k] if isinstance(f, dict) else getattr(f, k)   # noqa: E731
    return sorted((get(f, "line"), get(f, "kind")) for f in audit(tmp_path).findings)


# --- Groovy: a `/` after a name, a number, a string or a closer is division, not the start of a string ---------------

@pytest.mark.parametrize("text", [
    f"node {{\n  def kb = sizes.collect {{ it / 1024 }}; sh 'curl -o /tmp/f {U}'\n}}\n",
    f"node {{\n  x = 1; y / 2; sh 'curl -o /tmp/f {U}'\n}}\n",
    f"node {{\n  def kb = sizes.collect {{ it / 1024 }}; sh \"curl -o $D/f {U}\"\n}}\n",
    f"node {{\n  def t = list.sum {{ it.size / 2 }}; sh 'tar xf /tmp/a.tgz'; sh 'wget {U}'\n}}\n",
    f"node {{\n  total / 2; sh 'curl -o /tmp/f {U}'\n}}\n",
    f"node {{\n  def h = {{ n -> n / 2 }}; sh 'curl -o /tmp/f {U}'\n}}\n",
    f"node {{\n  def t = a / b / c; sh 'curl {U}'\n}}\n",
    f"node {{\n  x = 1; 2 / 3; sh 'curl -o /tmp/f {U}'\n}}\n",
    f"node {{\n  returned / 2; sh 'curl -o /tmp/f {U}'\n}}\n",
    f"node {{\n  def h = i++ / 2; sh 'curl -o /tmp/f {U}'\n}}\n",
    f"node {{\n  def h = i-- / 2; sh 'curl -o /tmp/f {U}'\n}}\n",
    f"node {{\n  def n = (a + b) / 2; sh 'curl -o /tmp/f {U}'\n}}\n",
    f"node {{\n  def n = m[0] / 2; sh 'curl -o /tmp/f {U}'\n}}\n",
    f"node {{\n  def n = s.sum {{ it }} / 2; sh 'curl -o /tmp/f {U}'\n}}\n",
    f"node {{\n  def n = '10' / 2; sh 'curl -o /tmp/f {U}'\n}}\n",
    f"node {{\n  def n = /a/ / 2; sh 'curl -o /tmp/f {U}'\n}}\n",
], ids=["closure", "after-semicolon", "gstring", "closure-member-then-two-steps", "statement-start", "closure-arrow",
        "chain", "number-at-statement-start", "name-that-begins-with-a-keyword", "postfix-increment",
        "postfix-decrement", "parenthesis", "bracket", "brace", "string", "pattern"])
def test_a_step_after_a_division_on_its_line_is_read(tmp_path, text):
    assert _kinds(tmp_path, J, text) == [(2, NET)]


@pytest.mark.parametrize("text", [
    f"node {{\n  def n = (total\n      / count); sh 'curl -o /tmp/f {U}'\n}}\n",
    f"node {{\n  def n = [total\n      / count, 1]; sh 'curl -o /tmp/f {U}'\n}}\n",
    f"node {{\n  def n = f(1,\n      total\n\n      / count); sh 'curl -o /tmp/f {U}'\n}}\n",
], ids=["parentheses", "brackets", "blank-line-between"])
def test_a_division_that_starts_a_line_inside_brackets_is_read_as_one(tmp_path, text):
    assert _kinds(tmp_path, J, text) == [(text.count("\n", 0, text.index("sh '")) + 1, NET)]


@pytest.mark.parametrize("text", [
    f"node {{\n  def kb = sizes.collect {{ it / 1024 }} // sh 'curl {U}'\n}}\n",
    f"node {{\n  def kb = sizes.collect {{ it / 1024 }} // it's KB\n  sh 'echo ok'\n}}\n",
    f"node {{\n  y / 2 /* sh 'curl {U}' */\n}}\n",
], ids=["commented-step", "apostrophe-in-comment", "block-comment"])
def test_a_comment_after_a_division_holds_no_step(tmp_path, text):
    assert _kinds(tmp_path, J, text) == []


@pytest.mark.parametrize("text", [
    f"node {{\n  def m = [$/ a /* b /$]\n  sh 'curl {U}'\n}}\n",
    f"node {{\n  def m = [1, [$/ a /* b /$]]\n  sh 'curl {U}'\n}}\n",
    f"node {{\n  if (a && $/x/* /$) {{ y = 1 }}\n  sh 'curl {U}'\n}}\n",
    f"node {{\n  if (a & $/x/* /$) {{ y = 1 }}\n  sh 'curl {U}'\n}}\n",
    f"node {{\n  if (env.BRANCH_NAME ==~ /release-.*$/) {{ echo 'r' }}\n  sh \"curl -o $DIR/$F {U}\"\n}}\n",
], ids=["after-bracket", "nested-bracket", "after-and", "after-ampersand", "pattern-ending-in-dollar"])
def test_a_dollar_slashy_string_after_a_bracket_or_ampersand_holds_no_comment(tmp_path, text):
    assert _kinds(tmp_path, J, text) == [(3, NET)]


@pytest.mark.parametrize("text, line", [
    (f"node {{\n  def r = /a\\/*b/\n  sh 'curl {U}'\n  def z = 1 // */\n}}\n", 3),
    (f"node {{\n  if (x ==~ /a\\/*/) {{ sh 'curl {U}' }}\n}}\n", 2),
    (f"node {{\n  if (x ==~ /it's/) {{ sh 'curl {U}' }}\n}}\n", 2),
    (f"node {{\n  def r = /a - $/\n  sh \"echo $A/$B /* x\"\n  sh 'curl {U}'\n  sh 'echo */'\n}}\n", 4),
    (f"node {{\n  if (x ==~ /it's/) {{ echo 'y' }}\n  sh 'curl {U}'\n}}\n", 3),
    (f"node {{\n  if (x ==~ /a*/) {{ sh 'curl {U}' }}\n}}\n", 2),
    (f"node {{\n  if (x =~/a\\/*b/) {{ y = 1 }}\n  sh 'curl {U}'\n  // */\n}}\n", 3),
    (f"def f() {{\n  return /a\\/*b/\n}}\nnode {{ sh 'curl {U}' }}\n// */\n", 4),
    (f"switch (v) {{\n  case /a\\/*b/: echo 'x'; break\n}}\nnode {{ sh 'curl {U}' }}\n// */\n", 4),
    (f"node {{\n  assert /a\\/*b/.matcher(v).matches()\n  sh 'curl {U}'\n  // */\n}}\n", 3),
    (f"node {{\n  def m = [/a\\/*b/, /c/]\n  sh 'curl {U}'\n  // */\n}}\n", 3),
    (f"node {{\n  def kb = sizes.collect {{ it / 1024 }}; def r = /it's/; sh 'curl {U}'\n}}\n", 2),
    (f"node {{\n  def r = /a\\/ /*b/\n  sh 'curl {U}'\n  // */\n}}\n", 3),
    (f"node {{\n  if (v in /a\\/*b/) {{ y = 1 }}\n  sh 'curl {U}'\n  // */\n}}\n", 3),
    (f"node {{\n  if (c) return /a\\/*b/\n  sh 'curl {U}'\n  // */\n}}\n", 3),
    (f"node {{\n  def r = a+/a\\/*b/\n  sh 'curl {U}'\n  // */\n}}\n", 3),
    (f"node {{\n  def r = a + -/a\\/*b/\n  sh 'curl {U}'\n  // */\n}}\n", 3),
    (f"node {{\n  y\n  /a\\/*b/\n  sh 'curl {U}'\n  // */\n}}\n", 4),
    (f"node {{\n  f(a)\n  y\n  /a\\/*b/\n  sh 'curl {U}'\n  // */\n}}\n", 5),
    (f"node {{\n  f(1, {{\n    y\n    /a\\/*b/\n    sh 'curl {U}'\n    // */\n  }})\n}}\n", 5),
], ids=["comment-opener-in-pattern", "comment-opener-then-step", "quote-in-pattern", "operator-before-dollar",
        "quote-in-pattern-step-on-next-line", "star-in-pattern", "find-operator-without-space", "after-return",
        "after-case", "after-assert", "list-of-patterns", "division-then-pattern", "escaped-slash-then-opener",
        "after-in", "return-after-a-condition", "operator-without-space", "unary-minus", "start-of-a-line",
        "start-of-a-line-after-closed-parentheses", "start-of-a-line-in-a-closure-in-parentheses"])
def test_the_text_of_a_slashy_string_where_a_value_starts_holds_no_comment_or_quote(tmp_path, text, line):
    assert _kinds(tmp_path, J, text) == [(line, NET)]


@pytest.mark.parametrize("text", [
    f"node {{\n  def x = /* sh 'curl {U}' */ 1\n}}\n",
    f"node {{\n  def x = // sh 'curl {U}'\n    1\n}}\n",
    f"node {{\n  def r = /a\\/b/ // sh 'curl {U}'\n}}\n",
    f"node {{\n  def r = /a\n  // sh 'curl {U}' /\n}}\n",
], ids=["block-comment-after-equals", "line-comment-after-equals", "comment-after-a-pattern",
        "opener-not-closed-on-its-line"])
def test_a_comment_where_a_value_starts_is_a_comment(tmp_path, text):
    assert _kinds(tmp_path, J, text) == []


@pytest.mark.parametrize("head, unit", [
    ("", "  def r = /a b\n"),
    ("  x = ", "/a/ + /b\\/c/ + "),
    ("  x = /", "\\/ = "),
    ("  def n = (a\n", "\n"),
], ids=["an-opener-not-closed-on-each-line", "many-patterns-on-one-line", "escaped-slashes-after-an-open-pattern",
        "blank-lines-in-parentheses"])
def test_slashy_strings_are_read_in_linear_time(tmp_path, head, unit):
    text = f"node {{\n  sh 'curl {U}'\n" + head + unit * (1_000_000 // len(unit)) + "\n  / 2)\n  // */\n}\n"
    t0 = time.process_time()
    found = _kinds(tmp_path, J, text)
    assert time.process_time() - t0 < 15 * SLOW, "about 1 MB of slashy strings takes under 15 s"
    assert found == [(2, NET)]


# --- a process substitution runs its commands ------------------------------------------------------------------------

@pytest.mark.parametrize("name, text, kinds", [
    ("a.sh", f"cat <(curl -sf {L} && {GL})\n", [(1, "loopback-call"), (1, NET)]),
    ("a.sh", f"tee >(curl -sf {L} && {GL}) < f\n", [(1, "loopback-call"), (1, NET)]),
    ("a.sh", f"sh -c 'cat <(curl -sf {L} && {GL})'\n", [(1, "loopback-call"), (1, NET)]),
    ("Makefile", f"t:\n\tcat <(curl -sf {L} && {GL})\n", [(2, "loopback-call"), (2, NET)]),
    ("a.sh", f"cat <(curl -sf {L} && echo done)\n", [(1, "loopback-call")]),
    ("a.sh", f"echo '<(curl -sf {L} && {GL})'\n", [(1, "script-network-word")]),
    ("a.ps1", f"cmd /c <(curl -sf {L} && {GL})\n", [(1, "loopback-call")]),
], ids=["input", "output", "inside-quoted-command", "makefile-recipe", "nothing-leaves", "printed", "powershell"])
def test_a_command_after_a_loopback_call_inside_a_process_substitution_is_read(tmp_path, name, text, kinds):
    assert _kinds(tmp_path, name, text) == kinds


def test_eight_levels_of_substitution_are_read_and_a_ninth_is_not(tmp_path):
    inner = f"$(curl -sf {L} && {GL})"
    assert _kinds(tmp_path / "8", "a.sh", "x=" + "$(echo " * 7 + inner + ")" * 7 + "\n") == [
        (1, "loopback-call"), (1, NET)]
    assert _kinds(tmp_path / "9", "a.sh", "x=" + "$(echo " * 8 + inner + ")" * 8 + "\n") == [(1, "loopback-call")]


# --- the commands after a loopback call inside a substitution or a quoted command ------------------------------------

@pytest.mark.parametrize("name, text, kinds", [
    ("a.sh", f"x=$(curl -sf {L} && echo `echo )`; {GL})\n", [(1, "loopback-call"), (1, NET)]),
    ("a.sh", f"sh -c 'x=$(curl -sf {L} && echo `echo )`; {GL})'\n", [(1, "loopback-call"), (1, NET)]),
    ("a.bat", f"echo ` & cmd /c \"curl -sf {L} & echo ` & {GL}\"\n", [(1, "loopback-call"), (1, NET)]),
    ("a.bat", f"echo a`b & cmd /c \"curl -sf {L} & echo c`d & {GL}\"\n", [(1, "loopback-call"), (1, NET)]),
    ("a.sh", "sh -c \"echo " + "\\\"" * 40 + f" && curl -sf {L} && {GL}\"\n", [(1, "loopback-call"), (1, NET)]),
    ("a.sh", "sh -c \"echo " + "\\$x " * 30 + f"&& curl -sf {L} && {GL}\"\n", [(1, "loopback-call"), (1, NET)]),
    ("a.sh", "sh -c \"echo " + "\\\"" * 40 + f" && curl -sf {L} && echo ok\"\n", [(1, "loopback-call")]),
], ids=["backquote-in-substitution", "backquote-in-substitution-in-quotes", "batch-backquote",
        "batch-backquotes-in-words", "escaped-quotes-before", "escaped-dollars-before",
        "escaped-quotes-nothing-leaves"])
def test_the_command_after_a_loopback_call_is_found_past_backquotes_and_escapes(tmp_path, name, text, kinds):
    assert _kinds(tmp_path, name, text) == kinds


# --- PowerShell: the forms of a hashtable that sets a remote parameter ----------------------------------------------

@pytest.mark.parametrize("text", [
    "$p += @{ ComputerName = 'srv01' }\nGet-Service @p\n",
    "$p = [ordered]@{ ComputerName = 'srv01' }\nGet-Service @p\n",
    "$script:p = @{ ComputerName = 'srv01' }\nGet-Service @p\n",
    "$global:p = @{ Session = $s }\nGet-Service @p\n",
], ids=["append", "ordered", "script-scope", "global-scope"])
def test_a_splat_of_each_form_of_a_remote_hashtable_is_unresolved(tmp_path, text):
    assert _kinds(tmp_path, "a.ps1", text) == [(2, "unresolved-call")]


@pytest.mark.parametrize("name, text, kinds", [
    pytest.param("a.ps1", "$p = @{ ComputerName = 'srv01' }\n$q = $p\nGet-Service @q\n", [(3, "unresolved-call")],
                 marks=pytest.mark.xfail(strict=True, reason="a hashtable copied to another variable is not read")),
    pytest.param("a.ps1", "function Get-P { return @{ ComputerName = 'srv01' } }\n$p = Get-P\nGet-Service @p\n",
                 [(3, "unresolved-call")],
                 marks=pytest.mark.xfail(strict=True, reason="a hashtable a function returns is not read")),
    pytest.param("a.ps1", "$h = @'\n$p = @{ ComputerName = 'srv01' }\n'@\n$p = @{ Name = 'x' }\nGet-Service @p\n", [],
                 marks=pytest.mark.xfail(strict=True, reason="a key inside a here-string is read")),
    pytest.param("a.sh", "pwsh -c \"icm -cn:srv01 { 1 }\"\n", [(1, NET)],
                 marks=pytest.mark.xfail(strict=True, reason="outside PowerShell files the colon form needs a word "
                                                             "written as a cmdlet")),
    ("a.sh", "pwsh -c \"Invoke-Command -ComputerName:srv01 { 1 }\"\n", [(1, NET)]),
    ("a.sh", "my-tool -comp:1 && run-tests -from:x\n", []),
    ("a.ps1", "$p = @{ ComputerName = 'localhost' }\nGet-Service @p\n", []),
], ids=["copied", "returned-by-a-function", "key-in-a-here-string", "alias-colon-form-in-a-shell-script",
        "cmdlet-colon-form-in-a-shell-script", "program-options-in-a-shell-script", "this-machine"])
def test_the_stated_hashtable_and_colon_form_limits(tmp_path, name, text, kinds):
    assert _kinds(tmp_path, name, text) == kinds


# --- a line of many program names is read in linear time -------------------------------------------------------------

@pytest.mark.parametrize("text, kinds", [
    ("foo curl x ; " * 80_000 + "\n", [(1, "script-network-word")]),
    ("sh -c \"curl -s http://localhost:8080/health ; " + "foo curl x ; " * 80_000 + "\"\n",
     [(1, "loopback-call"), (1, "script-network-word")]),
], ids=["top-level", "after-a-loopback-call-in-a-quoted-command"])
def test_a_line_of_many_program_names_is_read_in_linear_time(tmp_path, text, kinds):
    t0 = time.process_time()
    found = _kinds(tmp_path, "a.sh", text)
    assert time.process_time() - t0 < 15 * SLOW, "about 1 MiB of names on one line takes under 15 s"
    assert found == kinds


# --- Groovy: a `${ }` inside a slashy string or a GString is code with its own strings and braces --------------------

@pytest.mark.parametrize("text, kinds", [
    (f"node {{\n  if (p ==~ /${{env.X.replace('/', '-')}}-.*/) {{ sh 'curl -o /tmp/f {U}' }}\n}}\n", [(2, NET)]),
    (f"node {{\n  def r = /${{a / 2}}\\/*b/\n  sh 'curl {U}'\n  // */\n}}\n", [(3, NET)]),
    (f"node {{\n  def ok = v ==~ /${{a.join('/')}}/ ; sh 'curl -o /tmp/f {U}'\n}}\n", [(2, NET)]),
    (f"node {{\n  def r = /${{m.collect {{ it.n }}.join('/')}}\\/*x/\n  sh 'curl {U}'\n  // */\n}}\n", [(3, NET)]),
    (f"node {{\n  def r = /${{x.replace(\"/\", '-')}}\\/*y/\n  sh 'curl {U}'\n  // */\n}}\n", [(3, NET)]),
    (f"node {{\n  if (p ==~ /${{env.X.replace('/', '-')}}-.*/) {{ x = 1 }} // sh 'curl {U}'\n}}\n", []),
    (f"node {{\n  def r = /${{a('/')}}\n  // sh 'curl {U}'\n}}\n", []),
    (f"node {{\n  if (p ==~ /${{env.X}}-.*/) {{ sh 'curl -o /tmp/f {U}' }}\n}}\n", [(2, NET)]),
], ids=["quoted-slash", "division", "join", "closure-in-it", "double-quoted-slash", "comment-after",
        "opener-not-closed-on-its-line", "no-slash-in-it"])
def test_a_slash_inside_an_interpolation_of_a_slashy_string_ends_nothing(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


@pytest.mark.parametrize("text, kinds", [
    (f"node {{\n  withEnv([\"URL=${{params.U ?: \"https://u.example.com\"}}\"]) {{ sh 'curl $URL' }}\n}}\n", [(2, NET)]),
    (f"node {{\n  echo \"mirror: ${{params.M ?: \"https://m.example.com\"}}\"; sh 'curl -o /tmp/f {U}'\n}}\n",
     [(2, NET)]),
    (f"node {{\n  def u = \"${{params.M ?: \"https://m.example.com\"}}/x\"\n  sh \"curl $u\"\n}}\n",
     [(2, "external-url"), (3, NET)]),
    (f"node {{\n  def u = \"${{a ?: \"${{b ?: \"{{\"}}\"}}\"; // sh 'curl {U}'\n}}\n", []),
    (f"node {{\n  def u = \"${{a ?: '\"'}}\" // sh 'curl {U}'\n}}\n", []),
    (f"node {{\n  def u = \"${{a ?: \"\\\"}}\"}}\" // sh 'curl {U}'\n}}\n", []),
    (f"node {{\n  echo \"${{a ?: \"x\"}}\" // sh \"curl {U}\"\n}}\n", []),
    (f"node {{\n  echo '${{' // sh 'curl {U}'\n}}\n", []),
    (f"node {{\n  def s = \"${{a\n  // sh 'curl {U}'\n}}\n", []),
    (f"node {{\n  def e = \"\\${{x}} // y\"; sh 'curl -o /tmp/f {U}'\n}}\n", [(2, NET)]),
    (f"node {{\n  def s = \"${{m.collect {{ it }}.join(\"//\")}}\"; sh 'curl -o /tmp/f {U}'\n}}\n", [(2, NET)]),
], ids=["elvis-default-then-step", "echo-then-step", "address-row-of-the-line", "gstring-inside-it",
        "single-quoted-quote-inside-it", "escaped-quote-inside-it", "comment-after", "single-quotes-hold-none",
        "not-closed-on-its-line", "escaped-dollar", "closure-then-a-string"])
def test_a_gstring_interpolation_holding_a_string_in_the_same_quotes_is_one_string(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


@pytest.mark.parametrize("text, kinds", [
    ("node {\n  sh 'x'" + " " * 1_000_000 + "y'\n}\n", []),
    ("node {\n  sh 'x'" + " " * 1_000_000 + ";y'\n}\n", []),
    ("node {\n  sh 'x'; sh" + " " * 1_000_000 + "y'\n}\n", []),
    ("node {\n  sh" + " " * 1_000_000 + "y\n}\n", []),
    ("node {\n  git /*" + " " * 1_000_000 + "*/ x\n}\n", []),
    ("node {\n" + "  sh 'make'; sh 'wget x'\n  checkout scm; sh 'make'\n" * 20_000 + "}\n",
     [(n, "script-network-word" if n % 2 == 0 else NET) for n in range(2, 40_002)]),
    ("node {\n  " + "sh \"${a ?: \"b\"} \"; " * 50_000 + "\n}\n", []),
    ("node {\n  " + "sh \"${ " * 150_000 + "\n}\n", []),
    ("node {\n  x = 1; " + "sh '''make'''; " * 60_000 + "\n}\n", []),
    ("node {\n  x = 1; " + "sh ''' " * 150_000 + "\n}\n", []),
    ("node {\n" + "  x = 1; sh \"cd ${d ?: \"/tmp\"} && wget x\"; sh '''wget y'''\n" * 20_000 + "}\n",
     [(n, NET) for n in range(2, 20_002)]),
], ids=["spaces-after-a-quote", "spaces-before-a-semicolon", "spaces-after-a-step-name", "spaces-after-the-first-name",
        "spaces-after-git", "two-steps-and-groovy-per-line", "gstring-steps-with-quotes-inside-interpolations",
        "gstring-steps-not-closed", "triple-quoted-steps", "triple-quoted-steps-not-closed",
        "gstring-and-triple-quoted-steps-per-line"])
def test_jenkins_step_lines_are_read_in_linear_time(tmp_path, text, kinds):
    t0 = time.process_time()
    found = _kinds(tmp_path, J, text)
    assert time.process_time() - t0 < 15 * SLOW, "about 1 MB of a Jenkinsfile takes under 15 s"
    assert found == kinds


def test_interpolations_in_slashy_strings_not_closed_are_read_in_linear_time(tmp_path):
    text = f"node {{\n  sh 'curl {U}'\n  x = /" + "${[/]} " * (1_000_000 // 7) + "\n  // */\n}\n"
    t0 = time.process_time()
    found = _kinds(tmp_path, J, text)
    assert time.process_time() - t0 < 15 * SLOW, "about 1 MB of interpolations after an open slashy string takes under 15 s"
    assert found == [(2, NET)]


# --- Groovy: the keywords a value or a statement follows open a slashy string -----------------------------------------

@pytest.mark.parametrize("text, kinds", [
    (f"node {{\n  def r = switch (x) {{ case 'a': yield /a\\/*b/; default: yield /c/ }}\n  sh 'curl {U}'\n  // */\n}}\n",
     [(3, NET)]),
    (f"node {{\n  throw /a\\/*b/\n  sh 'curl {U}'\n  // */\n}}\n", [(3, NET)]),
    (f"node {{\n  if (c) {{ r = 1 }} else /[a-z]+\\/\\*/.matcher(v); sh \"curl -o $D/f {U}\"\n}}\n", [(2, NET)]),
    (f"node {{\n  if (c) r = 1 else /a\\/*b/.matcher(v)\n  sh 'curl {U}'\n  // */\n}}\n", [(3, NET)]),
    (f"node {{\n  do /a\\/*b/.matcher(v).find() while (false)\n  sh 'curl {U}'\n  // */\n}}\n", [(3, NET)]),
    (f"node {{\n  def v = undo / 2; sh 'curl -o /tmp/f {U}'\n}}\n", [(2, NET)]),
    (f"node {{\n  def v = rethrow / 2; sh 'curl -o /tmp/f {U}'\n}}\n", [(2, NET)]),
    (f"node {{\n  def v = this / 2; sh 'curl -o /tmp/f {U}'\n}}\n", [(2, NET)]),
], ids=["yield", "throw", "else-after-a-block", "else", "do", "name-ending-in-do", "name-ending-in-throw", "this"])
def test_a_slashy_string_after_yield_throw_else_or_do_holds_no_comment(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


# --- Groovy that reaches the network, written on a line with a step ---------------------------------------------------

@pytest.mark.parametrize("text, kinds", [
    ("node {\n  checkout scm; sh 'make'\n}\n", [(2, NET)]),
    ("pipeline { agent any; stages { stage('b') { steps { checkout scm; sh 'make' } } } }\n", [(1, NET)]),
    ("node {\n  sh 'make'; checkout scm\n}\n", [(2, NET)]),
    (f"node {{\n  git url: '{U}', branch: 'main'; sh 'make'\n}}\n", [(2, NET)]),
    (f"node {{\n  httpRequest url: '{U}'; sh 'make'\n}}\n", [(2, NET)]),
    (f"node {{\n  def t = new URL('{U}').text; sh 'make'\n}}\n", [(2, NET)]),
    (f"stage('x') {{ steps {{ sh 'make'; httpRequest '{U}' }} }}\n", [(1, NET)]),
    ("node {\n  echo \"use httpRequest here\"; checkout scm\n}\n", [(2, NET)]),
    ("node {\n  def s = 'it\\'s'; checkout scm; sh 'make'\n}\n", [(2, NET)]),
    ("node {\n  echo \"${new URL('https://e.example.com/x').text}\"; sh 'make'\n}\n", [(2, NET)]),
    ("node {\n  sh 'make'; echo 'checkout scm'\n}\n", []),
    ("node {\n  assert /x\"y/.matcher(v); sh 'ls'; echo \"use httpRequest here\"\n}\n", []),
    ("node {\n  def r = / checkout scm/; sh 'make'\n}\n", []),
    ("node {\n  def r = $/ checkout scm /$; sh 'make'\n}\n", []),
    ("node {\n  sh \"echo ${new URL('https://e.example.com/x').text}\"\n}\n", [(2, "external-url"), (2, NET)]),
], ids=["checkout-then-step", "declarative-steps", "step-then-checkout", "git-step", "http-request", "url-read",
        "http-request-after-a-step", "after-a-mention-in-a-string", "after-an-escaped-quote",
        "in-an-interpolation", "named-in-a-string", "named-after-a-quote-in-a-slashy-string", "in-a-slashy-string",
        "in-a-dollar-slashy-string", "in-the-step-string"])
def test_groovy_that_reaches_the_network_beside_a_step_is_read(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


# --- a line that starts with a step and ends with a quote is read as one string, the Groovy on it kept --------------

_ONE_STRING = "a line that starts with a step and ends with its quote is read as one step's string"


@pytest.mark.parametrize("text, kinds", [
    (f"node {{\n  sh 'make'; docker.image('node:20').pull(); sh 'ls'\n}}\n", [(2, "declared-remote-source")]),
    (f"node {{\n  sh 'make'; docker.image('node:20').inside('-u 0') {{ }}; sh 'ls'\n}}\n",
     [(2, "declared-remote-source")]),
    (f"node {{\n  sh 'make'; def u = '{U}'; sh 'ls'\n}}\n", [(2, "external-url")]),
    (f"node {{\n  sh 'make'; sh 'ls'; def u = '{U}'\n}}\n", [(2, "external-url")]),
    (f"node {{\n  sh 'make'; writeFile file: 'a', text: '{U}'; sh 'ls'\n}}\n", [(2, "external-url")]),
    ("node {\n  sh 'make'; echo 'see https://example.com/doc'; sh 'ls'\n}\n", [(2, "external-url")]),
    (f"node {{\n  sh 'make'; sh 'wget {U}'\n}}\n", [(2, "script-network-word")]),
    (f"node {{\n  sh 'make'; x = 1; sh 'wget {U}'\n}}\n", [(2, "script-network-word")]),
    pytest.param(f"node {{\n  sh 'make'; sh 'wget {U}'\n}}\n", [(2, NET)],
                 marks=pytest.mark.xfail(strict=True, reason=_ONE_STRING)),
    pytest.param(f"node {{\n  sh(script: 'make'); sh(script: 'wget {U}')\n}}\n", [(2, NET)],
                 marks=pytest.mark.xfail(strict=True, reason=_ONE_STRING)),
    (f"node {{\n  sh \"echo 'x'\"; powershell 'Invoke-WebRequest {U}'; def g = \"${{m.get(\"k\", \"https://k.example.com\")}}\"\n}}\n",
     [(2, "script-network-word")]),
    ("node {\n  sh 'make'; git url: 'https://example.com/r.git'\n}\n", [(2, "external-url"), (2, NET)]),
    ("node {\n  sh 'make'; sh 'echo wget'\n}\n", []),
    (f"node {{\n  sh 'make'; // sh 'wget {U}'\n}}\n", []),
    (f"node {{\n  sh 'make'; echo 'then: sh \"curl {U}\"'\n}}\n", [(2, "external-url")]),
    (f"node {{\n  sh \"cp $S/$D\" + \" // x\"; sh 'curl {U}'\n}}\n", [(2, NET)]),
    (f"node {{\n  sh 'make' // sh 'curl {U}'\n}}\n", []),
], ids=["image-between-steps", "image-block-between-steps", "address-between-steps", "address-after-steps",
        "address-in-an-argument-between-steps", "printed-address-between-steps", "two-steps-one-string",
        "groovy-between-one-string", "two-steps-limit", "parentheses-limit", "a-gstring-at-the-end",
        "one-step-then-groovy", "printed", "commented", "printed-step-after-a-step",
        "a-comment-opener-in-a-string-after-the-first-step", "a-comment-after-the-step"])
def test_a_line_that_starts_with_a_step_and_ends_with_a_quote_is_one_string(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


# --- a step's GString goes on past a quote inside its `${ }`; a one-line triple-quoted step is a command -------------

@pytest.mark.parametrize("text, kinds", [
    (f"stage('b') {{ steps {{ sh \"cd ${{env.D ?: \"/tmp\"}} && wget {U}\" }} }}\n", [(1, NET)]),
    (f"node {{\n  def o = sh(script: \"cd ${{env.D ?: \"/tmp\"}} && wget {U}\", returnStdout: true)\n}}\n", [(2, NET)]),
    (f"node {{\n  sh(script: \"cd ${{env.D ?: \"/tmp\"}} && wget {U}\", label: 'get')\n}}\n", [(2, NET)]),
    (f"node {{\n  sh label: 'get', script: \"cd ${{env.D ?: \"/tmp\"}} && wget {U}\"\n}}\n", [(2, NET)]),
    (f"node {{\n  sh \"echo ${{a ?: \"b\"}} && curl -o /tmp/f {U}\"; sh 'ls'\n}}\n", [(2, NET)]),
    (f"node {{\n  sh 'ls' + x; sh \"echo ${{a ?: \"b\"}} && curl -o /tmp/f {U}\"\n}}\n", [(2, NET)]),
    (f"node {{\n  sh \"echo ${{a ?: \"b\"}} && curl -o /tmp/f {U}\"\n}}\n", [(2, NET)]),
    (f"stage('b') {{ steps {{ sh \"cd ${{env.D ?: '/tmp'}} && wget {U}\" }} }}\n", [(1, NET)]),
    (f"stage('b') {{ steps {{ sh \"echo ${{a ?: \"b\"}} wget\" }} }}\n", []),
    (f"stage('b') {{ steps {{ sh \"echo ${{a ?: \"b\" && wget {U}\" }} }}\n", [(1, "external-url")]),
    (f"stage('b') {{ steps {{ sh \"echo ${{a ?: \"b\"}} \\\" && wget {U}\" }} }}\n", [(1, NET)]),
    (f"stage('b') {{ steps {{ sh \"echo ${{x}}\\\\\"; sh \"wget {U}\" }} }}\n", [(1, NET)]),
], ids=["in-braces", "with-return-stdout", "with-a-label-after", "after-a-label", "beside-a-step-after-it",
        "beside-a-step-before-it", "alone-on-its-line", "single-quotes-inside", "printed-after-the-interpolation",
        "interpolation-not-closed", "an-escaped-quote-after-the-interpolation",
        "an-escaped-backslash-before-the-closing-quote"])
def test_a_quote_inside_an_interpolation_of_a_step_string_ends_nothing(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


@pytest.mark.parametrize("text, kinds", [
    (f"node {{\n  sh \"\"\"wget {U}\"\"\"\n}}\n", [(2, NET)]),
    (f"node {{\n  sh '''wget {U}'''\n}}\n", [(2, NET)]),
    (f"node {{\n  sh(script: \"\"\"wget {U}\"\"\")\n}}\n", [(2, NET)]),
    (f"node {{\n  steps {{ sh \"\"\"wget {U}\"\"\" }}\n}}\n", [(2, NET)]),
    (f"node {{\n  sh 'make' + x; sh \"\"\"wget {U}\"\"\"\n}}\n", [(2, NET)]),
    (f"node {{\n  sh \"\"\"wget {U}\"\"\"; sh 'make'\n}}\n", [(2, NET)]),
    (f"node {{\n  sh \"\"\"echo ${{x}} && wget {U}\"\"\"\n}}\n", [(2, NET)]),
    (f"node {{\n  def o = sh(returnStdout: true, script: \"\"\"wget {U}\"\"\").trim()\n}}\n", [(2, NET)]),
    (f"node {{\n  bat '''curl -o C:/tmp/f {U}'''\n}}\n", [(2, NET)]),
    ("node {\n  sh '''echo wget'''\n}\n", []),
    (f"node {{\n  sh '''echo sh 'wget {U}' '''\n}}\n", [(2, "external-url")]),
    (f"node {{\n  sh '''\n    wget {U}\n  '''\n}}\n", [(3, NET)]),
    (f"node {{\n  sh \"\"\"\n    make\n  \"\"\"\n  sh 'wget {U}'\n}}\n", [(5, NET)]),
    (f"node {{\n  // sh '''wget {U}'''\n}}\n", []),
    (f"node {{\n  echo '''wget {U}'''\n}}\n", [(2, "external-url")]),
], ids=["double", "single", "script-key", "in-braces", "after-a-step", "before-a-step", "with-an-interpolation",
        "return-stdout", "batch", "printed", "a-step-written-inside-it", "body-on-later-lines", "body-then-a-step",
        "commented", "not-a-step"])
def test_a_one_line_triple_quoted_step_is_a_command(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


# --- Groovy: a `${ }` inside a dollar-slashy string is code; a string inside a `${ }` is text ------------------------

@pytest.mark.parametrize("text, kinds", [
    (f"node {{\n  def x = $/${{ x.replace('/$', '') }}/$; sh 'curl -o /tmp/f {U}'\n}}\n", [(2, NET)]),
    (f"node {{\n  def x = $/${{ m['/$'] }}/$; sh 'curl -o /tmp/f {U}'\n}}\n", [(2, NET)]),
    (f"node {{\n  def x = $/${{ m['/$'] }}/$; sh 'ls build/*'\n  sh 'curl -o /tmp/f {U}'\n  sh 'make'\n}}\n", [(3, NET)]),
    (f"node {{\n  def x = $/${{ m[\"/$\"] }}/$; sh 'curl -o /tmp/f {U}'\n}}\n", [(2, NET)]),
    (f"node {{\n  def x = $/a${{ b }}c/$; sh 'curl -o /tmp/f {U}'\n}}\n", [(2, NET)]),
    (f"node {{\n  def x = $/${{ a }}/$ // sh 'curl -o /tmp/f {U}'\n}}\n", []),
    ("node {\n  def x = $/${ m['checkout scm'] }/$; sh 'make'\n}\n", []),
    ("node {\n  def x = $/${ checkout scm }/$\n}\n", [(2, NET)]),
], ids=["replace-with-a-quoted-end", "key-with-a-quoted-end", "a-comment-opener-in-a-later-step", "double-quoted-end",
        "text-around-it", "comment-after", "a-call-named-in-a-string-inside-it",
        "a-call-inside-it"])
def test_an_interpolation_of_a_dollar_slashy_string_is_code(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


@pytest.mark.parametrize("text, kinds", [
    ("node {\n  echo \"${params.MSG ?: 'run checkout scm first'}\"\n}\n", []),
    ("node {\n  sh 'make'; echo \"${params.MSG ?: 'run checkout scm first'}\"\n}\n", []),
    ("node {\n  sh 'make'; echo \"${x ?: \"use httpRequest here\"}\"\n}\n", []),
    ("node {\n  def r = /${ m ?: 'run checkout scm' }/; sh 'make'\n}\n", []),
    ("node {\n  def r = $/${ m ?: 'run checkout scm' }/$; sh 'make'\n}\n", []),
    ("node {\n  echo \"${a ?: \"run checkout scm ${b}\"}\"\n}\n", []),
    ("node {\n  echo \"${a ?: \"${b} run checkout scm\"}\"\n}\n", []),
    ("node {\n  echo \"${a ?: \"${ checkout scm } x\"}\"\n}\n", [(2, NET)]),
    ("node {\n  echo \"${a ?: \"${b ?: 'checkout scm'}\"}\"\n}\n", []),
    ("node {\n  echo \"${a ?: \"x\"} ${b ?: 'checkout scm'}\"\n}\n", []),
    ("node {\n  echo \"${v ==~ /it's/}\"; checkout scm\n}\n", [(2, NET)]),
    ("node {\n  sh 'make'; echo \"${new URL('https://e.example.com/x').text}\"\n}\n", [(2, NET)]),
    ("node {\n  echo \"${a ?: \"x\"} ${httpRequest('https://e.example.com/x')}\"; sh 'make'\n}\n", [(2, NET)]),
    ("node {\n  echo \"${a ?: \"${b}\"} ${checkout scm}\"; sh 'make'\n}\n", [(2, NET)]),
    ("node {\n  echo \"${ \"a\" + checkout(scm) }\"; sh 'make'\n}\n", [(2, NET)]),
], ids=["named-in-a-string-inside-it", "beside-a-step", "in-double-quotes-inside-it", "in-a-slashy-interpolation",
        "in-a-dollar-slashy-interpolation", "before-an-interpolation-of-a-string-inside-it",
        "after-an-interpolation-of-a-string-inside-it", "a-call-in-an-interpolation-of-a-string-inside-it",
        "in-a-gstring-inside-it", "in-the-second-interpolation", "a-string-not-closed-on-its-line-is-left-as-code",
        "a-read-inside-it",
        "a-call-after-a-string-inside-it", "a-call-after-a-nested-gstring", "a-call-after-a-string-in-the-same-one"])
def test_a_string_inside_an_interpolation_is_text_and_its_code_is_code(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


# --- stated limits of the Jenkins reading, each beside the reading that holds ----------------------------------------

@pytest.mark.parametrize("text, kinds", [
    ("node {\n  def httpRequest = null; sh 'make'\n}\n", [(2, NET)]),
    ("node {\n  def httpRequest = null\n}\n", [(2, NET)]),
    ("def checkout(String b) { sh \"git checkout ${b}\" }\nnode { checkout('main') }\n", [(1, NET), (2, NET)]),
    (f"node {{\n  echo 'then: sh \"curl {U}\"'\n}}\n", [(2, NET)]),
    ("node {\n  def checkout_dir = 'a'; sh 'make'\n}\n", []),
    (f"node {{\n  echo 'then: curl {U}'\n}}\n", [(2, "external-url")]),
], ids=["a-variable-named-like-a-call-beside-a-step", "a-variable-named-like-a-call",
        "a-definition-named-like-a-call", "a-step-written-inside-a-string", "a-longer-name", "a-printed-command"])
def test_the_stated_jenkins_limits_read_as_stated(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


# --- a `<( )` inside a quoted string that is not a command is text; a second substitution after a loopback call ------

@pytest.mark.parametrize("text, kinds", [
    (f"sh -c \"echo \\\"<(curl -sf {L} && {GL})\\\"\"\n", [(1, "loopback-call")]),
    (f"sh -c \"cat <(curl -sf {L} && {GL})\"\n", [(1, "loopback-call"), (1, NET)]),
    (f"x=\"$(cat <(curl -sf {L} && {GL}))\"\n", [(1, "loopback-call"), (1, NET)]),
    (f"sh -c \"echo \\\"$(curl -sf {L} && {GL})\\\"\"\n", [(1, "loopback-call"), (1, NET)]),
    pytest.param(f"x=\"$(echo \"<(curl -sf {L} && {GL})\")\"\n", [(1, "loopback-call")],
                 marks=pytest.mark.xfail(strict=True, reason="a `<( )` in double quotes inside a `$( )` that stands "
                                                             "in double quotes itself is read as one")),
    pytest.param(f"diff $(curl -sf {L}a) $(curl -sf {L}b && {GL})\n", [(1, "loopback-call"), (1, NET)],
                 marks=pytest.mark.xfail(strict=True, reason="the second substitution of a command is not read after "
                                                             "a loopback call in the first")),
    (f"x=$(curl -sf {L}a); y=$(curl -sf {L}b && {GL})\n", [(1, "loopback-call"), (1, NET)]),
], ids=["printed-in-double-quotes", "in-a-quoted-command", "in-a-substitution-in-double-quotes",
        "substitution-in-double-quotes", "in-double-quotes-in-a-substitution-in-double-quotes",
        "second-substitution", "two-commands"])
def test_a_process_substitution_in_printed_double_quotes_is_text(tmp_path, text, kinds):
    assert _kinds(tmp_path, "a.sh", text) == kinds


# --- rule halves of the slashy and program-name readings, each with a row --------------------------------------------

@pytest.mark.parametrize("name, text, kinds", [
    (J, f"node {{\n  def kb = bytes_in / 1024; sh 'curl -o /tmp/f {U}'\n}}\n", [(2, NET)]),
    (J, f"node {{\n  def n = $/a/$ / 2; sh 'curl -o /tmp/f {U}'\n}}\n", [(2, NET)]),
    (J, f"node {{\n  def n = a /* c */ / 2; sh 'curl -o /tmp/f {U}'\n}}\n", [(2, NET)]),
    ("a.sh", "foo curl x ; bar wget y\n", [(1, "script-network-word")]),
], ids=["underscore-in-a-name", "dollar-in-a-name", "comment-before-a-division", "one-mention-row-per-line"])
def test_each_word_and_comment_rule_of_the_reading_holds(tmp_path, name, text, kinds):
    assert _kinds(tmp_path, name, text) == kinds


# --- rule halves of the Groovy code reading and the interpolation reader, each with a row ----------------------------

@pytest.mark.parametrize("text, kinds", [
    ("node {\n  echo \"use httpRequest here\"; sh 'make'\n}\n", []),
    ("node {\n  echo \"use httpRequest here\"\n}\n", []),
    ("node {\n  echo 'use httpRequest here'\n}\n", []),
    ("node {\n  def s = '''\n  it's checkout scm\n", []),
    ("node {\n  sh 'make'; echo \"use httpRequest here\n}\n", []),
    ("node {\n  sh 'make'; sh 'ls'; checkout scm; def s = $/y/$\n}\n", [(2, NET)]),
    (f"node {{\n  echo \"${{ \"a\\\n  // sh 'curl -o f {U}'\n}}\n", []),
    (f"node {{\n  echo \"${{ 'it\\'s' }}\" // sh 'curl -o f {U}'\n}}\n", []),
    ("node {\n  sh 'echo \\\" new URL(u).text'\n}\n", [(2, NET)]),
    ("node {\n  sh '* checkout scm'\n}\n", []),
    (f"node {{\n  def x = a \\/ b /* sh 'curl -o f {U}'\n  sh 'curl -o f {U}'\n  // */\n}}\n", []),
    (f"node {{\n  def x = \"${{a ?: 'b'}}\"\n  sh 'curl -o f {U}'\n}}\n", [(3, NET)]),
    ("node {\n  def u = \"${params.M ?: \"https://m.example.com\"}/x\"; echo \"${x ?: \"use httpRequest here\"}\"\n}\n",
     [(2, "external-url")]),
    ("node {\n  def u = \"${params.M ?: \"https://m.example.com\"}/x\"; checkout scm\n}\n",
     [(2, "external-url"), (2, NET)]),
    ("node {\n  def s = '''\n  then run checkout scm\n  '''\n}\n", []),
    ("node {\n  writeFile file: 'a', text: \"\"\"\n  def t = new URL(u).text\n  \"\"\"\n}\n", []),
    ("node {\n  sh 'make'; echo \"use httpRequest here\"\n}\n", []),
    ("node {\n  sh \"make\"; echo 'use httpRequest here'; sh \"ls\"\n}\n", []),
    ("node {\n  sh 'make'; httpRequest 'https://e.example.com/x'\n}\n", [(2, "external-url"), (2, NET)]),
    ("node {\n  def r = /a \\/* x\n  checkout scm\n  b/\n}\n", []),
], ids=["named-in-a-string-in-a-file-with-no-slash", "named-in-double-quotes-on-its-own-line",
        "named-in-single-quotes-on-its-own-line", "named-in-a-string-open-at-the-end-of-the-file",
        "named-in-a-one-line-string-left-open", "a-call-after-steps-before-a-dollar-slashy-string",
        "an-escape-before-a-line-end-inside-an-interpolation", "an-escaped-quote-inside-an-interpolation",
        "a-read-after-an-escaped-quote-in-a-step", "a-step-whose-text-starts-with-a-star",
        "a-backslash-before-a-slash-outside-a-string", "a-step-after-an-interpolation-closed-on-its-line",
        "named-in-a-string-inside-an-interpolation-after-a-gstring", "a-call-after-a-gstring",
        "named-on-a-line-inside-a-multi-line-string", "a-read-on-a-line-inside-a-multi-line-gstring",
        "named-in-double-quotes-beside-a-step", "named-in-single-quotes-between-steps", "a-call-beside-a-step",
        "a-call-on-a-line-inside-a-slashy-string-over-lines"])
def test_each_rule_of_the_groovy_code_reading_holds(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


# --- an assignment's double quotes are text the shell stores --------------------------------------------------------

@pytest.mark.parametrize("text, kinds", [
    (f"sh -c \"x=\\\"<(curl -sf {L} && {GL})\\\"; echo $x\"\n", [(1, "loopback-call")]),
    (f"sh -c 'x=\"<(curl -sf {L} && {GL})\"; echo $x'\n", [(1, "loopback-call")]),
    (f"x=\"$(curl -sf {L}) && {GL}\"\n", [(1, "loopback-call")]),
    (f"sh -c \"x=\\\"$(curl -sf {L} && {GL})\\\"; echo $x\"\n", [(1, "loopback-call"), (1, NET)]),
    (f"x=\"$(cat <(curl -sf {L} && {GL}))\"\n", [(1, "loopback-call"), (1, NET)]),
    (f"sh -c \"x=1; cat <(curl -sf {L} && {GL})\"\n", [(1, "loopback-call"), (1, NET)]),
    (f"sh -c \"x=\\\"a\\\" cat <(curl -sf {L} && {GL})\"\n", [(1, "loopback-call"), (1, NET)]),
    (f"x=1 sh -c \"curl -sf {L} && {GL}\"\n", [(1, "loopback-call"), (1, NET)]),
    (f"sh -c \"x=\\\"1\\\" sh -c 'curl -sf {L} && {GL}'\"\n", [(1, "loopback-call"), (1, NET)]),
    (f"sh -c \"a.x=\\\"<(curl -sf {L} && {GL})\\\"\"\n", [(1, "loopback-call")]),
    (f"{{ x=\"<(curl -sf {L} && {GL})\"; }}\n", [(1, "loopback-call")]),
], ids=["process-substitution-in-a-quoted-command", "in-a-single-quoted-command", "text-after-a-substitution",
        "a-substitution-in-it", "a-process-substitution-inside-a-substitution-in-it", "after-an-assignment",
        "an-assignment-then-a-command", "an-assignment-before-a-quoted-command", "the-same-one-level-down",
        "a-name-glued-to-a-longer-word", "in-a-group"])
def test_the_double_quotes_of_an_assignment_hold_no_command(tmp_path, text, kinds):
    assert _kinds(tmp_path, "a.sh", text) == kinds
