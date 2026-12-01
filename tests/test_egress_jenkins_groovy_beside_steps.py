"""Jenkinsfile lines read as their steps' strings keep the Groovy beside the steps: an image pulled there and an
address written there are read as on a line with no step. A `${ }` in a triple-double-quoted or dollar-slashy string
goes on over lines to its `}`, as code with its own strings. The step-anywhere search goes on after a one-line
triple-quoted step, and a step string ends at a quote after an escaped backslash. A PowerShell string assigned to a
variable adds no commands of its own. Every reading is pinned with the neighbour that must stay as it is."""
import time

import pytest

from entrovouch.no_egress_auditor import audit
from _speed import SLOW

U = "https://evil.example.com/x"
U2 = "https://other.example.com/y"
L = "http://localhost/"
GL = "git " + "ls-remote origin"     # commands that reach the network, spelled in two parts like the other files
GP = "git " + "pull"
J = "Jenkinsfile"
NET = "script-network-command"
IMG = "declared-remote-source"
URL = "external-url"
BS = "\\"


def _kinds(tmp_path, name, text):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode("utf-8"))
    get = lambda f, k: f[k] if isinstance(f, dict) else getattr(f, k)   # noqa: E731
    return sorted((get(f, "line"), get(f, "kind")) for f in audit(tmp_path).findings)


def node(*body):
    return "node {\n" + "\n".join("  " + b for b in body) + "\n}\n"


# --- the Groovy beside a one-line triple-quoted step ------------------------------------------------------------------

@pytest.mark.parametrize("text, kinds", [
    (node("docker.image('node:20').inside { sh '''make''' }"), [(2, IMG)]),
    (node('docker.image(\'node:20\').inside { sh """make""" }'), [(2, IMG)]),
    (node("docker.image('node:20').pull(); sh '''make'''"), [(2, IMG)]),
    (node("sh '''make'''; docker.image('node:20').pull()"), [(2, IMG)]),
    (node(f"def u = '{U}'; sh '''make'''"), [(2, URL)]),
    (node(f"sh '''make'''; def u = '{U}'"), [(2, URL)]),
    (node(f"withEnv(['U={U}']) {{ sh '''make''' }}"), [(2, URL)]),
    (node(f"echo \"see {U} then run sh '''make'''\""), [(2, URL)]),
    (node(f"git url: '{U}'; sh '''make'''"), [(2, NET)]),
    (node(f"sh '''curl -o /tmp/f {U}'''; def v = '{U2}'"), [(2, NET)]),
    (node("echo \"docker.image('node:20').pull()\"; sh '''make'''"), []),
    (node(f"sh '''make''' // {U}"), []),
    (node("stage('b') { sh '''make''' }"), []),
], ids=["image-block", "image-block-double-quotes", "image-pulled-before", "image-pulled-after", "address-before",
        "address-after", "address-in-an-argument", "address-in-a-string-holding-a-step", "call-beside-it",
        "address-beside-a-network-step", "image-named-in-a-string", "address-in-a-comment", "no-groovy-beside-it"])
def test_the_groovy_beside_a_one_line_triple_quoted_step_is_read(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


# --- the Groovy beside a one-quoted step ----------------------------------------------------------------------------

@pytest.mark.parametrize("text, kinds", [
    (node("docker.image('node:20').inside { sh 'make' }"), [(2, IMG)]),
    (node("docker.image('postgres:16').withRun('-e X=y') { c -> sh 'make' }"), [(2, IMG)]),
    (node('docker.image("node:20").inside { sh "make" }'), [(2, IMG)]),
    (node("docker.image('node:20').inside { sh 'npm ci' }"), [(2, IMG), (2, NET)]),
    ("pipeline {\n  agent any\n  stages { stage('b') { steps { script { docker.image('node:20').inside { sh 'make' } }"
     " } } }\n}\n", [(3, IMG)]),
    (node(f"def u = '{U}'; sh 'make'; sh 'ls'"), [(2, URL)]),
    (node(f"withEnv(['U={U}']) {{ sh 'make' }}"), [(2, URL)]),
    (node(f"steps {{ sh 'curl -sf {L}'; echo '{U}' }}"), [(2, URL), (2, "loopback-call")]),
    (node(f"steps {{ sh 'curl -o /tmp/f {U}'; echo '{U2}' }}"), [(2, NET)]),
    (node("echo \"docker.image('node:20').pull()\"; sh 'make'"), []),
    (node(f"docker.image('node:20').inside {{ sh 'make' }} // {U}"), [(2, IMG)]),
    (node("docker.image('node:20').inside {", "sh 'make'", "}"), [(2, IMG)]),
], ids=["image-block", "with-run", "double-quotes", "image-and-a-network-step", "declarative-script-block",
        "address-before-two-steps", "address-in-an-argument", "address-beside-a-loopback-call",
        "address-beside-a-network-step", "image-named-in-a-string", "address-in-a-comment", "block-over-lines"])
def test_the_groovy_beside_a_one_quoted_step_is_read(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


# --- a `${ }` that goes on over lines of a multi-line string --------------------------------------------------------

@pytest.mark.parametrize("text, kinds", [
    (node('def v = """${', f"  new URL('{U}').text", '}"""'), [(3, URL), (3, NET)]),
    (node("writeFile file: 'v', text: \"\"\"", "${", f"  new URL('{U}').text", "}", '"""'), [(4, URL), (4, NET)]),
    (node('echo """${', "  checkout scm", '}"""'), [(3, NET)]),
    (node("def v = $/${", "  checkout scm", "}/$"), [(3, NET)]),
    (node('def v = """${', "  a", '}"""', "checkout scm"), [(5, NET)]),
    (node('def v = """${', "  a", '}"""', "echo 'use httpRequest here'"), []),
    (node('def v = """${ a }', "then run checkout scm", '"""'), []),
    (node("def s = '''", "then run checkout scm", "'''"), []),
    (node('def v = """${', "  a }", 'then run checkout scm"""'), []),
    (node("def v = $/${", "  a }", "then run checkout scm/$"), []),
    (node('def v = """${', "  p ?: 'run checkout scm'", '}"""'), []),
    (node('def v = """${', '  p ?: "run checkout scm', '}"""'), []),
    (node('def v = """' + BS + '${', "  checkout scm", '"""'), []),
    (node("def v = '''${", "  checkout scm", "'''"), []),
    (node('def v = """${', "  a", '"""', "checkout scm"), [(5, NET)]),
    (node('def v = """${', "  checkout scm"), [(3, NET)]),
], ids=["a-read-on-a-middle-line", "in-a-written-file", "a-checkout", "dollar-slashy", "a-call-after-the-string",
        "a-string-after-the-string", "an-interpolation-closed-on-its-line", "a-string-with-no-interpolation",
        "the-text-after-the-close", "the-text-after-the-close-dollar-slashy", "a-string-inside-it",
        "a-string-inside-it-left-open", "an-escaped-interpolation", "no-interpolation-in-triple-single-quotes",
        "the-string-closed-before-the-interpolation", "never-closed"])
def test_an_interpolation_over_lines_of_a_multi_line_string_is_code(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


# --- the step-anywhere search after a triple-quoted step, and a backslash before a closing quote ----------------------

@pytest.mark.parametrize("text, kinds", [
    (node(f"steps {{ sh \"\"\"echo sh 'a\"\"\"; sh 'wget {U}' }}"), [(2, NET)]),
    (node(f"steps {{ sh '''echo sh \"a'''; sh \"wget {U}\" }}"), [(2, NET)]),
    (node(f"steps {{ sh \"\"\"cd x && sh 'run.sh'\"\"\"; sh 'wget {U}' }}"), [(2, NET)]),
    (node(f"steps {{ sh \"\"\"echo sh 'wget {U}'\"\"\" }}"), [(2, URL)]),
    (node(f"steps {{ bat 'copy a C:{BS}{BS}out{BS}{BS}'; bat 'curl -o C:/t/f {U}' }}"), [(2, NET)]),
    (node(f"steps {{ bat \"copy a C:{BS}{BS}out{BS}{BS}\"; bat \"curl -o C:/t/f {U}\" }}"), [(2, NET)]),
    (node(f"steps {{ bat 'echo it{BS}'s'; bat 'curl -o C:/t/f {U}' }}"), [(2, NET)]),
    (node(f"steps {{ sh 'echo {BS}' wget {U}' }}"), [(2, URL)]),
    (node(f"steps {{ bat 'copy a C:{BS}{BS}out{BS}{BS}' }}"), []),
], ids=["a-lone-quote-after-a-step-name-inside-it", "the-same-in-the-other-quotes", "a-balanced-step-inside-it",
        "a-step-written-inside-it", "an-escaped-backslash-before-the-quote", "the-same-in-double-quotes",
        "an-escaped-quote", "an-escaped-quote-before-a-command-word", "one-step"])
def test_each_step_string_on_a_line_ends_where_groovy_ends_it(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


# --- a PowerShell string assigned to a variable -----------------------------------------------------------------------

@pytest.mark.parametrize("name, text, kinds", [
    ("a.ps1", f'$x = "curl -sf {L} && {GP}"\n', [(1, "loopback-call")]),
    ("a.ps1", f"$env:X = 'curl -sf {L} && {GP}'\n", [(1, "loopback-call")]),
    ("a.ps1", f'$x += "curl -sf {L} && {GP}"\n', [(1, "loopback-call")]),
    ("a.ps1", f'$x = "$(curl -sf {L} && {GP})"\n', [(1, "loopback-call"), (1, NET)]),
    ("a.ps1", f'pwsh -Command "curl -sf {L} && {GP}"\n', [(1, "loopback-call"), (1, NET)]),
    ("a.ps1", f'$x = $(curl -sf {L} && {GP})\n', [(1, "loopback-call"), (1, NET)]),
    ("a.sh", f'x="curl -sf {L} && {GP}"\n', [(1, "script-network-word")]),
], ids=["double-quotes", "a-scoped-variable-in-single-quotes", "a-compound-assignment", "a-subexpression-in-the-string",
         "a-command-handed-to-pwsh", "a-subexpression",
        "posix-assignment"])
def test_a_powershell_string_assigned_to_a_variable_adds_no_commands(tmp_path, name, text, kinds):
    assert _kinds(tmp_path, name, text) == kinds


# --- rule halves that change a reading, each with a row ---------------------------------------------------------------

@pytest.mark.parametrize("name, text, kinds", [
    (J, node(f"steps {{ sh '''make''' ; sh '''wget {U}''' }}"), [(2, NET)]),
    (J, node(f"steps {{ sh 'wget {U}'; sh '''make''' }}"), [(2, NET)]),
    (J, node(f"steps {{ sh '''make''';sh 'wget {U}' }}"), [(2, NET)]),
    (J, node("def s = $/run checkout scm ${x}/$"), []),
    (J, node('echo "run checkout scm ${x}"'), []),
    ("a.sh", f'sh -c "x1=\\"<(curl -sf {L} && {GL})\\"; echo $x1"\n', [(1, "loopback-call")]),
    ("a.sh", f'sh -c "long_name_of_a_value=\\"<(curl -sf {L} && {GL})\\""\n', [(1, "loopback-call")]),
    (J, node(f"steps {{ sh 'make # {U}'; sh 'ls' }}"), []),
    (J, node(f"sh 'make # {U}'"), []),
    (J, node("echo a " + BS, f"  b; def u = '{U}'; sh '''make'''"), [(2, URL)]),
    (J, node('def v = """${', "  a", '"""', 'def s = """', "then run checkout scm", '"""'), []),
    (J, node("def v = $/${", '  m["/$"] }', "then run checkout scm/$"), []),
    (J, node('def v = """${', '  p ?: "a', "  checkout scm", '}"""'), [(4, NET)]),
], ids=["two-triple-quoted-steps", "a-quoted-step-before-a-triple-quoted-one", "a-step-right-after-a-triple-quoted-one",
        "text-before-a-dollar-slashy-interpolation", "text-before-a-gstring-interpolation",
        "an-assigned-name-ending-in-a-digit", "a-long-assigned-name", "the-steps-are-not-read-as-beside-them",
        "a-one-string-line-has-nothing-beside-it", "an-address-at-its-command-s-line",
        "the-string-ends-at-its-own-closer", "a-closer-inside-a-string-of-the-code-ends-nothing",
        "a-string-left-open-ends-with-its-line"])
def test_each_rule_half_of_the_step_and_assignment_readings_holds(tmp_path, name, text, kinds):
    assert _kinds(tmp_path, name, text) == kinds


# --- timing --------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name, text, kinds", [
    (J, "node {\n  x = 1; " + "docker.image('n').inside { sh 'make' }; " * 25_000 + "\n}\n", [(2, IMG)]),
    (J, "node {\n" + f"  def u = '{U}'; sh '''make'''\n" * 20_000 + "}\n", [(n, URL) for n in range(2, 20_002)]),
    (J, "node {\n" + '  def v = """${\n    new URL(u).text\n  }"""\n' * 20_000 + "}\n",
     [(n, NET) for n in range(3, 60_002, 3)]),
    (J, 'node {\n  def v = """${\n' + "  checkout scm x\n" * 60_000 + '"""\n}\n', [(n, NET) for n in range(3, 60_003)]),
    (J, "node {\n  x = 1; " + "sh \"\"\"echo sh 'a\"\"\"; sh 'b'; " * 30_000 + "\n}\n", []),
    (J, "node {\n  x = 1; sh 'a" + BS * 1_000_000 + "'\n}\n", []),
    ("a.ps1", f'$x = "curl -sf {L} && {GP}"\n' * 20_000, [(n, "loopback-call") for n in range(1, 20_001)]),
], ids=["images-beside-steps-on-a-line", "addresses-beside-triple-quoted-steps", "interpolations-over-lines",
        "an-interpolation-left-open-over-a-long-string", "triple-quoted-steps-holding-a-step-name",
        "a-run-of-backslashes-in-a-step", "powershell-assignments"])
def test_the_readings_of_this_file_are_linear(tmp_path, name, text, kinds):
    t0 = time.process_time()
    found = _kinds(tmp_path, name, text)
    assert time.process_time() - t0 < 15 * SLOW, "about 1 MB takes under 15 s"
    assert found == kinds
