# What is read, and how

The detailed reading rules of `no_egress_auditor`. Each rule
is a statement of scope: what the auditor reads, how it reads it, and where it stops. `CLEAN` still means nothing
came to our attention; nothing here turns the analyser into a proof.

## JavaScript, TypeScript and markup

In JavaScript and TypeScript a quote straight after a letter (`Don't` in JSX text) opens no
string unless the word is one a string may follow (`from"https"` in minified code), a `'` or `"` string
ends on its line, a backquote may be JSX text or open a template (`sql` and a space before a backquote), and either
misreading would hide the code up to the next one: in a file with a closing or a self-closing tag anywhere in it the
file is read as plain JavaScript and as JSX, and what any reading keeps as code is checked. The JSX reading follows
the elements: a tag where an expression may start (`return <p>`, `=> <li>`, `(<div`, inside an attribute's braces)
opens an element whose text, up to its closing tag, is text whatever it holds (an apostrophe, a backquote, `/*`),
apart from its `{...}` expressions and the tags inside them; outside the elements it follows, a backquote after a
plain word and a space or straight after a tag's `>` is text. An element has text only where the file closes it
somewhere (`</Name>`), so a type parameter list (`const pick: <T>(xs: T[]) => T`) is not taken for one, and a bare
`<Name>` straight before `(` is read both as an element and as type parameters. The code the JSX reading finds is
kept, and where it finds none the plain reading's code is used. Because the plain JavaScript reading also runs, the
words of JSX text are read as code too: `<p>Don't fetch(u) here</p>` is reported as a call. A `fetch` method called on
any object is `unresolved-call`, the file's own object literal included: whether the method is still the file's own at
the call needs scope and data-flow analysis this reader does not do. Outside JSX every
backquote opens a template; a backquote or `/*` never closed opens nothing, and neither does `/*` straight after
a name (`src/*`): the code after it is still read. A regular expression is recognised by what precedes it, the `)` of an `if`, `while` or `for` condition included. This
is a heuristic, not an ECMAScript parser. An import in a page's or component's `<script>` (an attribute may hold `<` and `>`), an Astro component's
front matter or an MDX file's top-level `import` is read as the same import in a `.js` file. Deno's `npm:x`
names the npm package `x`; a `jsr:` package is listed in `unlisted_js_imports`. A line break between a call's name
and its `(` (`fetch` then `(url)` on the next line) and a Unicode escape in a name (`fetch`) are read as
JavaScript reads them in a JavaScript or TypeScript file; in a page's or component's inline script they are not. In
a Vue, Svelte or Astro component `//` begins a comment only in its `<script>` and `<style>` blocks and an Astro
component's front matter; in the template it is text (`<p>Docs // API</p>`). A call through a name bound to
`child_process` whose first character is `$` (`$cp.exec('curl ...')` after `const $cp = require('child_process')`)
is not read as a call: the import is still `subprocess-shell`, and an address in the call is `external-url`.

**A template is read as the file it renders.** Its template extensions (`.j2`, `.jinja`, `.jinja2`, `.njk`, `.hbs`,
`.ejs`, `.twig`, `.erb`) are taken off and the name left chooses the reader, as it would for that file:
`deploy.sh.j2` is read as a shell script, `Dockerfile.j2` as a Dockerfile, `x.py.j2` as Python, `x.js.ejs` as
JavaScript, `ci.yml.j2` under `.github/workflows/` as a pipeline, `page.html.j2` as a page, and a first line naming
an interpreter is read from the template. A template of a type this tool has no reader for (`nginx.conf.j2`,
`requirements.txt.j2`, `environment.yml.j2`) is counted as not read under that type's extension, as `nginx.conf` is;
a package file rendered from a template is not read by the manifest readers. The template's tags are read as the
rendered file's text; Python they leave unparseable (`{% if x %}`) is `unparseable-source`. A template whose name
gives no other type and has no interpreter line (`base.j2`, `crontab.j2`) is read as a page: text outside its tags
and template expressions is taken as displayed text, so a command written there is not reported.

## Scripts, build files and Python

- **Scripts and build files are read for commands, not parsed.** Shell, PowerShell and
  batch scripts, Dockerfiles, Makefiles, `tox.ini` and pipeline definitions (GitHub Actions workflows and
  `action.yml`, GitLab (with the files a `.gitlab-ci.yml` or `.gitlab-ci.yaml` includes by path, and the files
  those include, the `include:` and `local:` keys written without quotes), Azure Pipelines (`azure-pipelines*.yml`, with the template files it names),
  Bitbucket, CircleCI, Jenkins, Travis, Drone, AppVeyor, Buildkite,
  Cloud Build, CodeBuild, Cirrus, Woodpecker, Codemagic, Bitrise) are checked
  line by line for download tools, package installers (PowerShell's `Install-Module` and `Save-Module`
  among them; and, where a command starts, the package managers, build tools and fetchers of other ecosystems:
  a bare `yarn`, `bun`, `pnpm dlx`, `poetry`, `pipenv`, `pdm`, `conda env create`, `bundle`, `composer`, `go mod
  download`, `python -m build` (not with `-n`), `cargo`, `mvn` and `gradle` (not with `-o`/`--offline`), `dotnet restore`, `terraform init`, `nix`,
  `rustup`, `nvm`, `pyenv`, `rclone`, `s3cmd`, `skopeo`, `ping`, `whois`, `nmap` and others; a build tool is reported
  as downloading what is not already on the machine) and remote git commands, `git lfs pull` among
  them (`script-network-command`), where a command starts: at the start of a line or after `&&`, `;`, `&`,
  `|` or `$(`, behind a key such as `run:`, a Dockerfile `RUN`, a wrapper such as `sudo -u deploy`,
  `busybox`, `env`, Windows `start /b`, PowerShell's `Start-Process` (read as PowerShell binds its parameters:
  `-FilePath` or the first positional is the program, `-ArgumentList` or the second its words) or `Invoke-Expression` (the string it runs), or a launcher such as `python -m`, `docker exec` or
  `git submodule foreach`. A command that opens an address on another machine in the default browser
  (`Start-Process "https://..."`, cmd's `start "" https://...`, `xdg-open`, `open`, the same in an argv list) reaches
  the network. A Dockerfile instruction in exec form (`RUN ["pip", "install", "requests"]`) is read as the command
  its words make.
  Each command of a line is judged on its own, and so is each command inside a quoted command, a command substitution
  or a process substitution, at every level of them that holds it, down to eight levels inside one another (`sh -c
  "curl -sf http://localhost:8080/health && npm install"`, `ok=$(curl -sf http://localhost:8080/health && git
  ls-remote origin)`, `sh -c 'STATUS=$(curl -s http://localhost:8080/health) && kubectl apply -f k.yaml'`, `x=$(echo
  $(curl -sf http://localhost/ && git ls-remote origin))`, `cat <(curl -sf http://localhost/ && git ls-remote
  origin)`); in a ninth level or deeper the commands after one are not read. In a command that holds two
  substitutions, the commands of the second are not read after a loopback call in the first (`diff $(curl -sf
  http://localhost/a) $(curl -sf http://localhost/b && git ls-remote origin)` is `loopback-call`). A `<( )` inside a
  quoted string that is not a command is text, as bash prints it (`sh -c "echo \"<(curl -sf http://localhost/ && git
  ls-remote origin)\""` is `loopback-call`), and so is one in the value of an assignment (`sh -c "x=\"<(curl -sf
  http://localhost/ && git ls-remote origin)\"; echo $x"` is `loopback-call`), except one in double quotes inside a
  `$( )` that stands in double quotes itself (`x="$(echo "<(curl ...)")"`), which is read as a process substitution.
  One that asks a program about itself, installs offline or reaches only this machine (`curl --version && curl ... |
  sh`), or that only names a program (`hash curl && curl ... | sh`), does not speak for the commands after it. A `)`
  or a quote inside a quoted word within `$( )` closes nothing, and inside a double-quoted command `\"`, `\$` and `\\`
  are read as the command run sees them (`sh -c "echo \$(curl ... && git pull)"`). A quoted string that is not itself
  a command (`echo "$(curl -sf http://localhost/); git pull"`, the value of an assignment `x="$(curl -sf
  http://localhost/) && git pull"`) adds no commands of its own; a substitution inside it still runs (`x="$(curl -sf
  http://localhost/ && git pull)"` is a network command). In a PowerShell script a string assigned to a variable
  (`$x = "..."`, `$env:X = '...'`, `$x += "..."`) adds no commands of its own either; the first command in it is still
  read as one, so `$x = "curl -sf http://localhost/ && git pull"` is `loopback-call`, and a string given to a
  hashtable key (`@{ a = "..." }`) is read as a command line. A program inside a substitution ends where the
  substitution ends, inside a single-quoted command too (`sh -c 'until [ "$(curl -s
  http://localhost:8080/health)" = ok ]; do sleep 1; done; echo ready'` is `loopback-call`). A line is reported once,
  for the first of its commands that reaches the network (`scp a host:/b && ssh host deploy` is reported for
  `scp`). A database client's host set in front of it
  inside a quoted command (`sh -c "cd x && PGHOST=db.example.com psql"`) is not read. An offline flag
  after `--`, or after the program a launcher runs (`npx some-cli --offline`, `go run ./cmd/x -mod=vendor`,
  `uv run python app.py --offline`), or after the quote that closes a command written in quotes
  (`bash -c 'yarn install' --offline`), is not the inner program's and does not make it offline. A program named by a
  variable with a default (`${CURL:-curl}`, `${GIT:-/usr/bin/git}`) is read as that default. A program may be
  named by a path
  (`/usr/bin/curl`), with `.exe` or `.cmd` (`git.exe pull`, `npm.cmd ci`), or in quotes as PowerShell's `&` and
  cmd run it (`& "C:\Program Files\Git\bin\git.exe" pull`); a Makefile recipe's `-`, `@` and `+` prefixes are set aside,
  and a program's own options and variables may stand before its subcommand (`git -C dir pull`, `npm --prefix web
  ci`, `terraform -chdir=infra init`, `pip $PIPFLAGS install x`). In a shell, PowerShell or batch script, a Makefile
  recipe, a `tox` command, a Jenkinsfile `sh`, `bat` or `powershell` step (its string or a line of its `'''` or
  `"""` body) and a Dockerfile here-document body, a quoted string where a command starts that ends in a name after a slash is read the
  same way, as a program named by its path, so an address written that way (`'https://host/ci/x.yml'`, `"see
  https://host/x"`) is not reported. A pipeline line that holds only such a string is read the same way: a quoted
  YAML value on the line after its key (`x:` then `'https://...'`) is not reported, except where the CI fetch
  reading takes it (an `include:` and its entries), and neither are the quoted entries of an `include:` flow list
  written over several lines. Dockerfile instructions are read in
  any case and after `ONBUILD`, a `HEALTHCHECK` command is a command, an `ADD` whose
  source is an address is a download too, and `FROM` an image, `COPY --from=` an image or a `RUN --mount` from an
  image (not an earlier stage's name, not `scratch`) and the build frontend a `# syntax=` directive names are fetches
  the Dockerfile declares (`declared-remote-source`). A `RUN` whose last `--network=` flag is `--network=none` runs
  with no network: its commands, and the here-documents it runs, are not reported as reaching the network, and an
  image it mounts is still a declared source; a here-document it writes to a file is read as any other (`RUN
  --network=none cat > /x.sh <<EOF`), since that file runs later. A here-document it runs with no terminator line
  ends, for this reading, at the next line that starts an instruction, so a later `RUN curl ...` is reported. Cloud, cluster, container and database clients (`aws`, `gcloud`,
  `gsutil`, `az`, `kubectl`, `helm`, `docker`, `podman`, `docker-compose`, `psql`, `mysql`, `pg_dump`, `mysqldump`, `mongodump`, `redis-cli`, `openssl`, `hg`, `svn`,
  `socat` and others) are judged with their arguments by the rules an argv list in Python is judged by
  (`docker logs`, `kubectl config`, `kubectl version --client`, `helm template ./chart` and `svn status` act on
  this machine, and any svn subcommand given a repository address reaches it; `docker run`,
  `build` and `compose` are reported as pulling an image when it is not already here (one built on this machine
  is, and nothing is with `--pull never` among docker's own options, before the image); a docker command after `DOCKER_HOST=` naming another machine talks to that machine; a database client
  given no host, a host on this machine or a socket directory is `loopback-call` (every host the command names
  counts: a later connection string or `--host` naming another machine decides; `ssh`, `scp` and `rsync` to this
  machine are not, when a jump host, a proxy command, a `HostName` option, a configuration file (`-F`) or port
  forwarding (`-L`, `-R`, `-W`, `-D`) may send traffic elsewhere), unless the file sets the host in
  the environment (`PGHOST`, `MYSQL_HOST`), loads a settings file into it (`. ./prod.env`, `set -a; . env`,
  `eval "$(cat prod.env)"`, `source <(grep -v '^#' prod.env)`, `env $(cat prod.env) psql`, `export "$line"` in a
  loop, `dotenv -f prod.env run -- psql`), or the command names a service file or an options file, which may name
  any host; `nc -l`, a socat that only listens and `python -m http.server` are `inbound-listener`; `git clone` of a path here and `git
  submodule status` reach nothing). PowerShell's .NET clients (`System.Net.WebClient` and its `.DownloadFile(`,
  `HttpClient`, a socket, a WebSocket) and its mail, remoting and lookup cmdlets (`Send-MailMessage`,
  `Invoke-Command -ComputerName`, `Test-NetConnection`, `Resolve-DnsName`) are commands, as is a UNC path
  (`\\server\share`) in a PowerShell or batch line or a machine given to Windows' remote administration tools
  (`psexec \\server`, `psexec @list.txt`, `net view \\server`, `sc \\server query`, `tasklist /s server`), any cmdlet given
  another computer (`-ComputerName`, `-Session`, `-ToSession`), `winrs -r:`, `mstsc /v:`, `wmic /node:` and the
  `/server:` tools, and in Python a UNC path given to a call that opens, copies or
  lists it (`open(r"\\fs01\x")`, `shutil.copy`, `Path(...).read_text()`, a path built from one with `/`, `os.path.join`, `+` or an f-string), or one
  written with forward slashes (`//fs01/share/x`), which is reported as reaching another machine on Windows only
  (through `smbclient`, on every system); `-EncodedCommand` text, wherever it stands among the options,
  is decoded and read. Bash's `/dev/tcp` is a connection. An install with `--no-index` or `--offline` that names no
  address (no `--find-links https://...`, no `git+...`, no wheel's URL) and no share on another machine, or with
  `--no-deps` naming only local files, reaches nothing and is not reported. One that names a share (`--find-links
  //fs01/wheels`, `-r file://fs01/r.txt`, `\\fs01\wheels`) is a network command, in every file: on Windows pip reads
  the share from that machine, and in a Linux image or shell, where `//fs01/wheels` is the local folder
  `/fs01/wheels`, the line is still reported. In a Makefile, `$(shell ...)` and a `!=` assignment run their command
  when make reads the file. Deploy and publish commands (`vercel`, `netlify deploy`, `firebase` (its deploy and
  login), `fly deploy`, `sam deploy`, `cdk deploy`, `serverless deploy`, `heroku`, `hatch publish`, `flit publish`)
  and `ansible-playbook` are commands too, as are `uv run`, `hatch run` and `pixi run`, which make the environment
  first. **The programs are a list.** A program it does not name (an in-house deploy script, a tool newer than this
  build) gives no finding
  and, on a script line, unlike an unknown import, which `unlisted_imports` names, is not named in the report (a
  program started from Python is named in `unlisted_programs`). The same program named elsewhere on a line, where a command
  could take it as an argument (`mytool curl x`, `--downloader wget x`), is
  `script-network-word`: reported, with a claim that stops at the name. A name in text the line
  only prints (`echo`, `printf`), a value written after `=` or `,`, and a download tool's name
  with nothing after it (a word in a list of packages) are not reported. Python handed to an interpreter
  where a command starts, as `python -c "..."` (any quoting, `$'...'` and `$"..."` included; `py -3 -c` too),
  as a here-string (`python3 <<< '...'`) or as a here-document given to an interpreter with no script or with
  `-` or `/dev/stdin` as its script (`python3 - "$URL" <<EOF`, `uv run --with x python - <<EOF`,
  `docker exec -i app python - <<EOF`, `<<EOF python3`, a Dockerfile's `RUN python3 <<EOF` or `RUN <<EOF` whose
  body starts with a Python shebang, `python3 -c "$(cat <<EOF ...)"`, a second here-document on the same line,
  one inside a pipeline's block (`run: |`) or a recipe, read at the margin the block strips; the delimiter in any
  quoting, `<<\EOF`, `<<'EOF'` or `<<"E"OF`; a body with no terminator, which in a script the shell reads to the
  end of the file or of the body around it, checked as Python there while its lines stay command lines, so text
  taken for an opener cannot hide what follows; the interpreter's output sent elsewhere,
  `python3 - <<EOF > out.json`),
  piped in by `echo` or `printf`, or written to a `.py` file by a here-document (`cat > x.py <<EOF`, `tee x.py`,
  a Dockerfile's `COPY <<EOF /app/x.py`), with the interpreter named by a path (quoted or not), as `pythonw` or
  `ipython`, or by a variable (`$PYTHON`, `"${PYTHON:-python3}"`, make's `$(PYTHON)`), or in a Dockerfile's exec
  form (`RUN ["python", "-c", "..."]`), is checked as Python, quotes undone the
  way the shell undoes them; a command the shell runs inside it first (`$(...)`, a backquote, make's
  `$(shell ...)`) is also read as a command, and when it does not parse as Python the line is read as a script
  line. In a pipeline file a here-document ends inside its own step's block. A body read by a loop that runs each
  line (`while read c; do $c; done <<EOF`), or kept in a variable and run later (`CMD=$(cat <<EOF)`, then
  `$CMD`), is read as text. A GitHub Actions step whose shell is Python (`shell: python`, `python3 -u {0}`, or a workflow's or job's
  `defaults: run: shell:`) runs its `run:` as Python, and it is read as Python. Code handed to an action as an
  input (the JavaScript of `actions/github-script`'s `script:`) is not read; only its addresses are. Neither is
  Python held in another file's strings (a `package.json` script, a task runner's table in `pyproject.toml`, a
  PowerShell here-string piped to Python, a Makefile `SHELL` set to Python). A justfile recipe whose body starts
  with a Python shebang is read as Python. A Compose file (`compose.yaml` or
  `docker-compose.yml`) is read too, and an `image:` its service does not build here is a declared source. A
  here-document handed to `su`, `chroot` or a shell named by a variable (`$SHELL`, `${SHELL:-sh}`, `$BASH`, `$0`)
  is read as commands. A body written to a file is read as text unless the file is a script, a build recipe or a
  pipeline file (`> run.sh`, `> Dockerfile.prod`, `>> tox.ini`, a Dockerfile's `COPY <<EOF /entry.sh`) or has no
  extension (a well-known text file such as `/etc/motd` or `LICENSE` excepted). In a Jenkinsfile (`Jenkinsfile`,
  `Jenkinsfile.*`, `*.jenkinsfile`) each `sh`, `bat`, `powershell` or `pwsh` step's string is a command, one in triple
  quotes closed on its line too (`sh """wget ..."""`), and a double-quoted one goes on past a quote inside its `${ }`
  (`steps { sh "cd ${env.D ?: "/tmp"} && wget ..." }`). A line that starts with a step written `sh '...'`, `sh
  "..."`, `sh('...')` or `sh script: '...'` and ends with a quote, or with a quote and `)`, is read as that one step's
  string with the Groovy on the line, so a second step on it (`sh 'make'; sh 'wget ...'`, `sh 'make'; sh '''wget
  ...'''`) is read as text of the first and is `script-network-word`; a first step written with `label:` or
  `returnStdout:` before its string, or in triple quotes, does not make a line one string. On any other line each
  step's string is read to the quote that closes it as Groovy reads the string (`steps { sh 'make'; sh 'wget ...' }`,
  and `steps { bat 'copy a C:\\out\\'; bat 'curl ...' }` is two steps), and a step name and a quote inside a
  triple-quoted step's string (`sh """echo sh 'a"""`) are text of that string. The Groovy beside the steps on such a
  line is read as on a line with no step: an image pulled there is `declared-remote-source`
  (`docker.image('node:20').inside { sh 'make' }`), and an address written there is `external-url` (`def u =
  'https://...'; sh '''make'''`) where the line has no finding but a loopback call. The `httpRequest` step, a checkout
  (`checkout scm`, the `git` step) and a Groovy read of an address (`new URL(u).text`, `.toURL().openStream()`) are
  commands, written on a line of their own, on a line with a step (`checkout scm; sh 'make'`) or inside a `${ }` that
  goes on over lines (`def v = """${`, then `new URL(u).text`, then `}"""`); one named inside a string (`echo "use
  httpRequest"`, `echo "${params.MSG ?: 'run checkout scm first'}"`, a line inside a `'''` or `"""` string that goes
  on over several lines, outside a `${ }` there) is not. A step whose own command text names one (`sh 'echo checkout
  scm'`), a function named `checkout` or `httpRequest` (`def checkout(String b)`) and a variable named `httpRequest`
  (`def httpRequest = null`) are reported as one. A step written inside another Groovy string (`echo 'then run: sh
  "curl ..."'`) is read as a step; one written inside a step's own string is that string's text
  (`sh '''echo sh 'wget ...' '''` runs `echo`). A `docker { image '...' }` agent is an image the job runs in
  (`declared-remote-source`); written on one line together with the steps that follow it, the image is not reported. A
  line continues with the file's own character: `\` in a POSIX shell and a Dockerfile (or what its `# escape=`
  directive names), `^` in cmd, a backquote in PowerShell; `powershell -Command` and `cmd /c` run what
  follows.
  What a pipeline's CI service fetches from elsewhere and runs is a declared source (`declared-remote-source`),
  reported at its line with the reference as written. In a GitHub Actions workflow or an `action.yml`: a step's or a
  job's `uses: owner/repo@ref` (`uses: actions/checkout@v4`, `uses: owner/repo/path@ref`, a reusable workflow `uses:
  org/repo/.github/workflows/release.yml@v2`), pinned to a commit or to a tag alike, the key quoted or not
  (`"uses":`), the reference on the key's line or alone on the next line, and the step's `uses:` read the same when
  the step's first key is `- with:` or `- env:`; a `uses: docker://` image; a job's `container:` image and its
  `services:` images. In a GitLab pipeline: `image:` and `services:`, and an `include:` (the key quoted or not, or a
  `trigger:`'s `include:`) of another project (`project:`, with its `ref:` and `file:`), a component
  (`component:`), a template (`template:`) or an address (`remote:`, or the address as the entry itself, `include:
  'https://...'`), each value on its key's line or alone on the next line, an address reported once, as the
  include. An `image:`, `container:` or `services:` key is read quoted or not (`'image':`), with an image on its
  line, alone on the next line (after `image:` or `container:`, with a block scalar's indicator such as `>-` on the
  key's line or not), as the `image:`, or else the `name:`, of a flow mapping on its line (`image: {name:
  alpine:3.19}`, `container: {image: node:20}`), or as the services of a flow list on its line (`services:
  [postgres:16, redis:7]`, one finding naming each image) or of entries written as flow mappings (`- {name:
  postgres:16, alias: db}`, `db: {image: postgres:16}`); a `#` after the key's colon starts a comment, not an image.
  A services entry is an image when it names a tag or a registry path (`postgres:16`, `registry.example.com/r/redis`,
  `localhost:5000/pg:16`, `$CI_REGISTRY/pg:16`, `postgres:$PG_VERSION`) or is written with `name:`. Under a key
  that hands its value on (such as `variables:`, `with:`, `env:`, `inputs:`, `matrix:` or `secrets:`), an `image:`,
  the `name:` below it and a services entry are values, not images. Such a key is known by its spelling wherever it
  stands: a job, step, executor, pipeline or service named like one (`jobs: matrix:` in a GitHub Actions or CircleCI
  file, a service container named `secrets:`) is read as such a key, so the `uses:`, `image:`, `container:` and
  services entries under it are not reported; only at the top of a GitLab file is such a key, other than
  `variables:` and `include:`, read as a job. In a Jenkinsfile: a `docker { image '...' }` agent, an image
  `docker.image('...')` pulls, and a shared
  library (`@Library('lib@1.0') _`, `@Library(['a', 'b@main']) _` on one line or over several, `library
  'lib@1.0'`, `library identifier: 'lib@main', retriever: ...`, with named arguments such as `changelog: false`
  before `identifier:`, and the arguments on the first five lines with text after `library(`). A step's `uses: ./path`, a job's `uses:
  ./.github/workflows/x.yml`, GitLab's `include: local:`, an include by path and `trigger: include: artifact:` name
  the repository's or the pipeline's own files and are not reported. Not reported: a `uses:` written inside a flow
  mapping (`- {uses: actions/checkout@v4}`), with no `@ref`, with a YAML anchor, alias or tag before its value (`uses: &a
  actions/checkout@v4`, `uses: *a`, `uses: !!str actions/checkout@v4`), or written as a block scalar (`uses: >-` then the reference on the next line); a
  `docker://` image alone on the line after its `uses:` key; an `image:`, `container:` or `services:` value written
  as a flow mapping or a flow list that goes on over several lines (`image: {name: alpine:3.19,` with the rest on
  the next line), or with the value of its `name:` alone on the line after `name:`; an `image:` or `container:` key
  written inside a flow mapping that is not its own value (`docker: [{image: cimg/base}]`, `- {image: cimg/base}`, a
  job written as a flow mapping, `services: {db: {image: postgres:16}}`); a value written as `key: value` in a GitLab
  job named `with:` (its `image:` on its line, the `name:` below it, `services: [postgres:16]`), which is read as an
  action's input (its services list items and an image alone on the line after `image:` are read); a job's `container:` naming, with no
  tag, a word that a `- container:` list item anywhere in the file also names (an Azure container resource, or an
  entry of a matrix's `include:`), which is read as a reference to that resource; a services entry that is a bare name
  (`- postgres`, `services: [docker]`); a GitLab include entry written as an alias (`- *inc`); a CI variable named
  `include` (`variables: include: 'https://...'`), which is a variable, not an include, and whose address is
  `external-url`; a `library` step whose `identifier:` follows an argument with parentheses (`library(retriever:
  modernSCM(...), identifier: 'lib@1')`); a shared library the Jenkins configuration loads implicitly (nothing in
  the file names it); a library's own Groovy (a `.groovy` file named as a Jenkinsfile, `Jenkinsfile.groovy` or
  `Jenkinsfile.prod.groovy`, is read as a Jenkinsfile; `vars/*.groovy`, `Jenkinsfile-prod.groovy` and every other
  `.groovy` file are not read); CircleCI orbs (`orbs:`); Bitbucket pipes (`pipe:`); and Azure Pipelines templates
  and tasks taken from another repository or the marketplace (`resources: repositories:`, `template: x.yml@repo`,
  `task:`). No shell is parsed. A variable is
  read only where it names a program: one with a default written in place (`${CURL:-curl}`); one a shell, batch or
  PowerShell script sets to one word, or a Dockerfile's `ENV` or `ARG` sets once (a later assignment outside a
  conditional replaces an earlier one); and a Makefile variable the file sets (`=`, `:=`, `?=` when unset, `+=`,
  `define`, a value naming its own old one, conditional branches read once per value). A command whose program is
  a variable the file does not resolve, run with a subcommand that fetches (`$(INSTALLER) install`, `"$VCS" pull`),
  is `unresolved-call`: which program runs is not shown. Any other variable is left as written.
  A database client after settings for its own command (`PGHOST=db psql`, `env A=1 psql`) is read as the client run
  bare, and a host set that way counts as set in the file. `curl`, `wget` and `nc` are `loopback-call` only when every
  address they name is on this machine and nothing can send them elsewhere: a proxy option (`-x`, `--proxy`,
  `--socks5`, `--socks5-hostname`, `--preproxy`, wget's `-e` with a proxy setting, nc's `-x` or `-X`), a `*_proxy=`
  setting in front of the command, `--resolve` or `--connect-to`, a file of options or addresses (`-K`, `--config`,
  wget's `-i`), or another target beside the address makes the line a network command. A command held whole in one
  item of an argv list (`["CMD-SHELL", "curl -x proxy:3128 -f http://localhost/"]`, `["sh", "-c", "curl ..."]`) is
  read as a shell reads that item, the list's later items as further words of it, and each command in the item on its
  own (`["CMD-SHELL", "curl -f http://localhost/ || git pull"]` is a network command); an item of one word (`["CMD",
  "curl", "-f", "http://localhost/"]`) is the program and the later items are its words. A YAML `''` inside a
  single-quoted item (`'curl -H ''Host: x'' -x proxy:3128 ...'`) ends the item's words there. A quoted command joined
  to what follows its closing quote (`sh -c 'curl -s http://localhost/ '"$OPTS"`) is read with the words the shell
  joins to it; an address so joined (`sh -c 'curl -s http://localhost'.evil.example.com/`) is not put together, and a
  join across a backslash and a line break or with a backquoted command is not read, so such a line stays
  `loopback-call`. More than 4,000 characters before a program on one line, its enclosing quotes are not worked out. A
  proxy set elsewhere in the file (`export https_proxy=...`) or in a configuration file curl reads by default
  (`.curlrc`) is not followed. A `file://` address naming a host other than this machine is a read from that host. A
  program name the shell spells with quotes or backslashes where a command starts (`c\url`, `cu''rl`, `'git' pull`) is
  read as the name the shell runs. `timeout` takes a whole or decimal duration with an optional unit (`timeout 10`,
  `timeout 2.5`,
  `timeout .5m`); a hexadecimal or exponent duration on a script line (`timeout 0x5`, `timeout 1e1`) is not read as
  one. `eval` runs its words as a command line (`eval "git pull"`); a variable set on the same line before it is used
  (`CURL=curl; $CURL ...`) is not resolved, and the program's name there is `script-network-word`. The command of a
  batch file's `for /f ... in ('command') do ...` (a backquoted one with `usebackq`) is read as a command, as is the
  body after `do`. A PowerShell parameter that sends a cmdlet to another computer is read written as any prefix
  PowerShell binds it by (`-Comp`, `-ComputerN`, `-Sess`, `-ToSes`, `-FromSess`, `-CimSes`, and `-Cn`), with its value
  after a space or a colon (`-ComputerName:srv01`, `-ComputerName: srv01`); a prefix several of a cmdlet's parameters
  share is an error in PowerShell, and such a line is reported. Prefixes shorter than these (`-C`, `-Co`, `-S`) are
  not read. In a PowerShell script any hyphenated word is read as a cmdlet's name. In another file the colon form is
  read only after a word written as a cmdlet is (`Invoke-Command`, capitalised): `pwsh -c "Invoke-Command
  -ComputerName:srv01 { 1 }"` in a shell script is read, an alias or a lower-case name given the colon form there
  (`pwsh -c "icm -cn:srv01 { 1 }"`) is not, and `run-tests -from:x` is not a cmdlet. The parameter is read however far
  along the cmdlet's command it stands, up to the next `;`, `|` or line end, a `;` or `|` inside a quoted argument
  included (`Invoke-Command -ArgumentList "a;b" -ComputerName srv01` is not read); after a script block that closes at
  the start of a later line (`Invoke-Command -ScriptBlock {`, then `} -ComputerName srv01`) it is read as a parameter
  of the first cmdlet of the pipeline stage that opened the block, inside the parentheses that hold it (`Write-Output
  (Invoke-Command -ScriptBlock {` opens the block of `Invoke-Command`). A `{` inside a here-string in the block is
  counted as a brace, and a closing brace followed by a backtick and the parameter on the next line is not read. A
  computer given as `localhost`, `.`, `127.0.0.1` or `$env:COMPUTERNAME` is this machine; one quoted (`'localhost'`)
  is read as another. PowerShell's built-in aliases of the cmdlets that take such a parameter (`icm`, `gwmi`, `gsv`,
  `gps`, `gcim`, `icim`, `iwmi`, `rwmi`, `swmi`, `nsn`, `etsn`) are read as those cmdlets. `Invoke-Command` or `icm`
  given its first argument by position or by splatting (`Invoke-Command srv01 { ... }`, `Invoke-Command $servers { ...
  }`, `Invoke-Command @p`) is `unresolved-call`: where it runs is not shown; a variable the script sets only to a
  script block (`$sb = { Get-Date }`, then `Invoke-Command $sb`) is the block it runs, not a computer. Any cmdlet
  handed a splat of a variable whose hashtable sets one of these parameters to another computer (`$p = @{ ComputerName
  = 'srv01' }` or `$p.ComputerName = 'srv01'`, then `Get-Service @p`) is `unresolved-call` too; a key in a comment, in
  another hashtable, in a script block inside the hashtable, or added with `.Add(...)`, and a `@name` inside a string,
  are not read. A command inside a here-string is read as a command, and a key inside one as a key: each assignment of
  the variable anywhere in the script counts (a `$p = @{ ComputerName = 'srv01' }` line inside `@' '@` makes a later
  `Get-Service @p` `unresolved-call`, whatever `$p` is set to after it). A hashtable copied to another variable (`$q =
  $p`, then `Get-Service @q`) or returned by a function is not read. A computer given by position after other
  arguments (`Invoke-Command -ScriptBlock { ... } srv01`) or to another cmdlet (`Restart-Computer srv01`), and a
  splatted variable more than 2,000 characters after its cmdlet, are not read. An alias set to a literal program
  (`Set-Alias g git`, `New-Alias`, `sal`, `nal`) is read where a later line starts with it, while it is in force: one
  set in a function ends with the function unless it is set for a scope above it (`-Scope Global`, `Script` or a
  number above 0) or the script dot-sources the function (`. Set-Mine`; a dot-source written with quotes, `.
  'Set-Mine'`, is not read); one set with `-WhatIf` is not set; `Remove-Alias` and `Remove-Item alias:` end it only
  outside every block; one inside a here-string is text. An alias never removes a reading: a line that starts with a
  program this tool reads (`git pull` after `Set-Alias git Get-Item`) is read as that program. An alias used after `;`
  or `|`, or set with its name or value written with a colon (`-Name:g`) or after other parameters (`Set-Alias -Scope
  Global -Name g -Value git`), is not read. A Jenkinsfile's Groovy `//` and `/* */` comments outside strings hold no
  step. A string there is `'...'`, `"..."`, `'''...'''`, `"""..."""`, a dollar-slashy `$/.../$` where a value starts
  (after `=`, `(`, `,`, `[`, `{`, `:`, an operator, or a name that starts a statement, as in `echo $/.../$`), or a
  slashy `/.../` closed on its line where Groovy reads one: a `/` after an operator, `(`, `[`, `,`, `{`, `;`, `:`, the
  start of a line, or `return`, `case`, `assert`, `in`, `yield`, `throw`, `else` or `do` opens a slashy string (`x ==~
  /it's/`, `x =~/a\/*b/`, `f(1, /a\/*b/)`, `v in /a\/*b/`, `yield /a\/*b/`), and a `/` after a name, a number, a
  string, `this`, `)`, `]`, `}`, `++` or `--` divides (`sizes.collect { it / 1024 }; sh '...'`, `total / 2; sh '...'`,
  `i++ / 2`), inside `( )` or `[ ]` across a line break too (`(total` then `/ count)` on the next line). A `${ ... }`
  inside a `"..."`, `"""..."""`, slashy or dollar-slashy string is code, read to its closing `}` with its own strings
  and braces, so a quote, a `/` or a `/$` inside it ends nothing (`"${params.U ?: "https://u.example.com"}"`,
  `/${env.X.replace('/', '-')}-.*/`, `$/${m['/$']}/$`), and the text of a string inside it is text, not code. So the
  `$/` that ends `/release-.*$/` opens nothing, and a `/*` or a quote inside a slashy string opens nothing. A slashy
  string that goes on over more than one line is not read as one: a `/*` in it (`def r = /a \/* x`, closed on a later
  line) is taken to open a comment, and the steps up to the next `*/` are not read. A `${ ... }` in a `"..."` or
  slashy string is read on its own line only; in a `"""` or dollar-slashy string it goes on over lines to its `}`
  (`def v = """${`, then `new URL(u).text`, then `}"""`), after which the string's text goes on, and it ends early
  where that string's own `"""` or `/$` stands in its code. A slashy string inside a `${ ... }` is not read as a
  string, so a quote in it (`"${v ==~ /it's/}"`) is taken to open a string to the end of the line. In `bitrise.yml`, a
  `script` step's `content:` input is the script it runs and is read as commands; a `content:` anywhere else is
  text. Text that `echo` or `printf` pipes into a shell reading
  its standard input (`sh`, `bash -s`, `sh -`, `sudo bash`) is read as that shell's script, and text piped into `xargs
  PROGRAM` as PROGRAM run with the printed words (with `-I R`, each line put in place of R); text
  produced any other way (`cat file | sh`, a variable) is not followed. In a here-document body whose delimiter is
  not quoted, each `$(...)` and backquoted command is read as a command line, since the shell runs it before the
  program reads the body; with a quoted delimiter (`<<'EOF'`, `<<"EOF"`, `<<\EOF`) the body is text, and a
  substitution that goes on over more than one line of such a body is not read as a command. In a Makefile a value is
  read to 10,000 characters and copies of values are made to 8,000,000 characters in all, each charged before it is
  made; past either, the variable is left as written and the file is reported as not fully read
  (`unparseable-source` at that line). A recursively expanded variable that names itself (`X = $(X) a`), which make
  refuses, is read as the value it had. A long curl or wget option written without `=` is taken to take the next word, so
  `curl http://localhost/ --compressed evil.example.com` stays `loopback-call`.
  Configuration data (`.json`, `.yaml`, `.toml`) other than the files this page names as read (package manifests,
  notebooks, CI and Compose files, conda files, `pyproject.toml`, `tox.toml`, `Pipfile`), lockfiles and other
  languages (Go, Rust, Java, PHP, Ruby) are not read: they are counted in `not_scanned`. In each of the 147 long-line shapes measured at 1
  MB and 2 MB, the time at 2 MB is about twice the time at 1 MB; the slowest at 2 MB, a line of PowerShell words that
  name parameters (`Set-Alias ` repeated), takes tens of seconds on the desktop machine measured, in time in
  proportion to its length. This is a measurement of those shapes, not a bound for every input.
- **One depth limit on every Python version.** A file whose expressions nest deeper than 1,000 levels (a chain such as
  `a.b.b...` or `1+1+...` that long) is not parsed by any of the tools, on any Python version or machine, and is
  reported as not parsed. Python 3.11 to 3.13 refuse such a file themselves at about 2,990 levels, fewer on 3.11 when
  the calling code is already deep; Python 3.14 sets its limit from the stack it finds. Without one lower limit the
  same file would be read on one machine, or from one caller, and not on another. A JSON file (`package.json`, a
  notebook) nested deeper than 900 levels is likewise not read, on every version: Python's own JSON reader accepts
  990 levels on 3.11 and, on 3.14, as many as the stack allows. A TOML manifest (`pyproject.toml`, `Pipfile`)
  nested deeper than 100 levels of arrays or inline tables is not read either, on every version and from every
  caller; it is reported as not parsed, never as clean. Python source longer than 4,194,304 characters once
  decoded is not parsed by any tool (a syntax tree takes several hundred times its source in memory) and is reported
  as not parsed.
- **Python is read the way Python reads it.** The file's encoding cookie and BOM are
  honoured (so a `# coding:` line cannot hide an import from the auditor that the interpreter
  executes), the extension is matched without regard to case, a file with no extension, `.cgi` or `.fcgi` and a
  Python shebang (`python`, `pypy`, or `uv run`) is Python, as are `SConstruct`, `SConscript`, `.wsgi`, `.tac` and
  `.rpy` files (a Python shebang on any other extension is not read), notebook code cells are Python, in nbformat 3
  and 4 (a `%` or `!` counts as a magic or an escape only where a statement starts, never inside brackets or a
  string; with `!`, `%system`, `%sx`, `%pip` and
  `%uv` lines reported, `%load` and `%loadpy` of an address reported as a fetch (of a variable, as not
  resolved), `%sql` and `%%sql` with a connection string reported as a connection, a cell under `%%bash`, `%%sh`
  or `%%script` reported as a program, a cell under `%%html` (or its alias `%%HTML`), `%%svg` or `%%markdown` read as markup and one
  under `%%javascript` as JavaScript, a cell in another language (`%%R`, `%%julia`, `%%sql`, `%%cython` and
  the like) reported as not analysed, a `%%writefile` cell's findings marked as text written
  to a file (a cell written to a script read as that script, one written to another file that is not Python as
  text), the code after `%time`, `%timeit`, `%prun` and `%debug` read as the Python it is, and the
  modules `%aimport`, `%load_ext`, `%reload_ext` and `%run -m` load read as imports), the IPython
  calls an exported notebook holds (`get_ipython().run_cell_magic(...)`, `run_line_magic(...)`, `magic(...)`,
  `ex(...)`, `run_cell(...)`, through a name the shell is bound to as well) are read the same way, Python inside
  them included, and `.pth` start-up lines are Python. A `.py` file saved by Databricks (`# Databricks notebook
  source`, its `# MAGIC` lines) or by Jupytext (`# %%` or `#%%` cell markers) is read as the notebook it is, its
  text cells (`%md`, `# %% [markdown]`) as markup. In a Jupytext file an escape or
  magic held as a comment (`# !wget ...`, `# %pip install x`) runs when the notebook does and is read as one,
  so there a comment that starts with `# !` is read as an escape; in a Databricks file such a comment is read as a
  comment, and its `# MAGIC` lines are read. An IPython help request (`obj?`,
  `??obj`) runs nothing. A configuration that names a class to load where a
  framework loads it by name (a dict's `class` or `()` key, as in logging's dictConfig; a `MIDDLEWARE` or
  `INSTALLED_APPS` list) is reported when the class is a network handler or comes from a network package
  (`'logging.handlers.HTTPHandler'`, `'rollbar.logger.RollbarHandler'`); the same text elsewhere is text. A network
  submodule reached through its package's name (`import http`, then `http.client.HTTPSConnection(...)`) is a
  network import, and a server submodule so reached (`http.server.HTTPServer(...)`) is `inbound-listener` when it is the only one
  the file uses (with `http.client` used too, the import is one `network-import`).
  `from M import *` binds, for this reading, every name a call rule reads off M that M exports on some supported
  system, so `from os import *` binds `system`, `popen`, `spawnlp` and `startfile` on every system; it binds no name
  starting with an underscore, and nothing of a module no rule reads. A call of a name the file imports by name from a
  module a rule reads (`from os import system`), or from a module whose name for it is that callable or a callable the
  rule reads the same way (`from nt import system`, `from posix import execv`, `from _pickle import loads`, `from
  _socket import getaddrinfo`), is read as that import wherever it stands, also beside a star import of the same name
  and where a parameter or a later binding of the name stands in for it; the same name called as an attribute of that
  module (`nt.system(...)`, `posix.execv(...)`, `_pickle.loads(...)`) is read as the rule's callable, and a name bound
  once to a process function written so (`runner = nt.system`) is read as one bound once to `os.system` is. Where the
  file imports the name by name both from such a module and from another module (a relative one included), in any two
  places (`try` and `except ImportError`, an `if` body, a function's own import, the module's body), a call of it that
  the import from the rule's module would report is `unresolved-call`. Every other star-imported name is bound in
  source order, as Python binds it, by the statements of the module's body: an import of it, `def`, `class`, an
  assignment, the target of a `with`, a star import that binds it. A call in the module's body, a default value of a
  function or `lambda` defined there included, is read against the last of those before it; a call inside a function
  against the binding at the end of the module's body, or against the star import's or named import's binding (a named
  import inside an `if` or `try` body included) while a call in the module's body between that import and the next
  binding may run the function. A decorator is such a call (it is called with the function it decorates). A binding
  that may not run is not taken to end a rule's reading. A star import inside an `if`, `try`, `for`, `while`, `with`
  or `match` body binds the rule names it binds as if it ran; a name it binds to something else may or may not be
  bound, so a call of that name after it is `unresolved-call` where the binding before it is a rule's callable. The
  target of a `for` is the loop's own inside its body; after the loop, a call of the name is read against the binding
  before the loop (the loop's own where none comes before it) and is `unresolved-call` where that binding, or the last
  one in the loop's body, is a rule's callable; where both are the same star import's binding, with no other star
  import between them, the call is that callable's finding. A `def`, `class`, assignment or `with` target inside such
  a body is not taken to run, nor an import there of a name that is not a rule's callable, so a rule reading before it
  stands. A later star import of a standard-library module binds only the rule names that module exports, as CPython
  3.14 exports them, for the standard-library modules this tool lists (`from json import *` binds `load`, `from turtle
  import *` binds `listen`, `from math import *` none). A later star import of a third-party or relative module, of a
  module the tree holds (also one named like a standard-library module other than one a rule reads), or of a
  standard-library module not listed may bind any name, so it does not end an earlier star import's reading of a rule
  name: a call of that name after it is `unresolved-call`. A star import of such a module that no rule reading comes
  before is not read (`from mylib import *` then `system(...)` is not reported). A star import of a module a rule
  reads (`os`, `subprocess`, `socket`, `asyncio` and the others above) binds only the names the rules read off that
  module: a name it also exports that another module's rule reads keeps the earlier reading (`from subprocess import
  *` then `from asyncio import *` then `run(...)` is read as `subprocess.run`). `getattr(module, "name")`,
  `vars(module)["name"]`, `module.__dict__["name"]` and `module.name.__call__` are read as
  `module.name`, and a name bound to one of them for a process starter or a native-library loader (`f = getattr(os,
  "system")`) as that call. A process starter, native-library loader or connection call handed to another call as a
  value (`functools.partial(subprocess.run, ...)`, `map(os.system, ...)`, `Thread(target=subprocess.run)`) is
  `unresolved-call`; one handed to a call that only looks at it (`isinstance`, `inspect.signature`, `mock.patch`) is
  not. A name handed on is read against the binding in force where it is handed on, by the order above: a parameter or
  local of the enclosing function, or a binding of the file's own in the module's body before it, is not the callable.
  A notebook cell with no `cell_type`, or one the format does not have (`code`, `markdown`, `raw`, and nbformat
  3's `heading`, compared as written), is reported
  as `unparseable-source` at its cell number, and the other cells are read. A name lookup (`socket.getaddrinfo`, an
  event loop's `getaddrinfo` or `getnameinfo`) asks a
  resolver and is reported as one, and as `loopback-call` when the name is this machine's. A notebook
  in any other layout, or one whose kernel speaks another language (its metadata says R, Julia...), is not
  analysed, and says so. A markdown cell is read as markup, and a cell's saved HTML, SVG, markdown or JavaScript output as
  markup or JavaScript: what a notebook shows and runs when it is opened. `cbom` and `key_provenance` read
  Python in all of these forms, every cell except one handed to another program or displayed as markup
  (`%%html`, `%%markdown`, `%%latex`, `%%svg`, `%%javascript`); a finding in a notebook is at its cell's number.
  Text is decoded the way the program that reads it decodes it: UTF-8, or UTF-16 and UTF-32 by their byte-order
  mark (Windows PowerShell runs a UTF-16 script, pip reads a UTF-16 requirements file); without a mark, as UTF-8, which is how pip reads it. Importing
  `_winapi` or `_posixsubprocess`, private modules that start processes directly, is reported. A local module shadows an import only when the scan reads
  it: a link or a link stand-in with that name shadows nothing.
- **Programs started from Python** (`subprocess`, `os.exec*`, `os.spawn*`, `pty.spawn`,
  `asyncio.create_subprocess_exec`) are judged by the program the call starts. That program is read through names
  bound once, `executable=`, `sys.executable` and the wrappers before it (`sudo`, `env`, `env -S`, `timeout` and the
  others; `taskset`, `unshare` and `nsenter` among them), and code handed to a child interpreter is read. An event
  loop's `subprocess_exec` and `subprocess_shell` start a program too. `python -m pip ...` and `pip ...` are judged
  alike, and `pip3.12` as `pip3`: a pip command that asks the package index, that names a share or an address on
  another machine in any word (a requirement, any path or value an option takes, pip's own `--cert`, `--cache-dir`,
  `--log` or `--proxy`, an option written as the unique prefix pip accepts), or that is an install, download or wheel
  with `--no-index` and a word the line does not spell out, is reported. The words of `show`, `config`, `help`,
  `completion`, `cache` and `check` are names or settings and are not read as places, and `hash` reads a share it
  names, not an address. An install, download or wheel with `--no-index`, every word spelled out and naming this
  machine only, is not reported. More than 32 wrappers in a row are reported as `unresolved-call` when a word after
  them names a program this tool has a rule for. The full rules are in the 1.1.4 entry of
  [CHANGELOG.md](../CHANGELOG.md#programs-started-from-python).

## `.pth` files, local modules and newer syntax

- **`.pth` files are read as what they are.** Python runs every `.pth` line that begins
  with `import` at interpreter start; from 3.15 the line is stripped first, so an indented
  one runs too, and the report counts it on every version. Each such line is reported as
  `startup-exec` and analysed like source. A `.pth` that an install step writes later is not
  in the tree and is not seen. Binary files that share the extension (model checkpoints) are
  not scanned.
- **`.start` files are read too.** From 3.15 Python calls each `pkg.mod:callable` line of a
  `.start` file in a site directory at interpreter start. Each such line is reported as
  `startup-exec`; the code it names is analysed where it is in the tree. Lines of any other
  shape are not entry points and are not reported.
- **A local module of the same name is not a network import.** `motor.py` at the top of
  the audited tree shadows the package; the name is listed in `shadowed_imports` rather than
  vanished. Audit a folder above it and `motor.py` is no longer at the top, so `import motor`
  is reported.
  The same holds for the tree's own top-most package: auditing the `celery` repository
  does not report every `from celery import ...` in it as a dependency on celery, and an import of a
  module the tree holds at its root or under a source folder is the tree's own code where Python would import it
  from the tree: under a top-level package of the tree's own, in an ordinary package inside a namespace folder a
  project in the tree installs (`nats-core/src/nats/client/` beside `nats-core/pyproject.toml`), or under a
  namespace several distributions share (`google`, `azure`, `opentelemetry`). A module lying loose in such
  folders (`src/twisted/plugins/x.py`, a plugin for an installed package) is reached through that package. A package whose `__init__.py` extends its path shares its name with
  what is installed, so only the modules the tree holds are its own (a name imported from the package itself,
  `from azure import x`, is taken as the tree's, since its `__init__.py` is). A namespace folder no project here installs,
  beside an installed ordinary package of that name (`src/boto3/s3/` with no `__init__.py`), is not, since the
  installed package wins. A package nested inside
  another package (a vendored copy) does not get this treatment.
- **The audit is as new as the Python that runs it.** A file written in syntax newer
  than the running Python is `unparseable-source`, not analysed. Every report records
  `parser_python`; run the audit with a Python at least as new as the code. On files
  every supported version can parse, the findings digest is the same under each. The same holds
  for letters: each Python carries its own Unicode version, so a letter added to Unicode after the
  oldest supported Python's version is a letter only to a newer Python. The JavaScript and link rules
  decide by ASCII and are unaffected; in Python source and in patterns that match words, a tree that
  writes such a letter right against a name can be read differently by different Pythons.

## Arguments, addresses and what a finding says

- **An argument is read when the source spells it out.** A literal list, a literal
  string, `"curl -s x".split()`, or a name bound once in the file to one of those. Lists joined with `+` (any number
  of them) and a list repeated a number of times are read word by word: a count written out (a literal, its negation,
  or a product of literals) gives its copies up to 16 words, then the first copy and a word the line does not spell
  out; a count not written out stands for words the line does not spell out on either side. Any other operand of a
  chain is a word the line does not spell out, and a chain that starts with one (`prefix + ['curl']`) is not read. A
  starred list or chain (`*['curl', url]`, `*(['curl'] + [url])`) is read in place. A `+` chain inside a repetition
  (`(['curl'] + [url]) * 2`) is not read, `pty.spawn` reads neither a chain nor a repetition, and a name is followed
  only when it is bound once to a list, tuple or string literal (`B = A + ['-s']` is not followed). Any other command
  assembled at run time is not resolved.
- **A finding says only what the line supports.** A request or client object built from a
  literal address is `network-target` (nothing is sent at that line), not a call. A call or
  a download command, a connection string or a port check whose literal address is this
  machine (`localhost`, `127.0.0.1`) is `loopback-call`: network code, and nothing leaves the machine at that line.
  A connection string for this machine is not read that way when the host may be set somewhere else: a keyword on the
  call (`host=`, `service=`, a `connect_args` that sets a host, keywords spread from a mapping with `**`), or, for a
  string that names no host (`postgresql:///db`), a service or options file in it (`?service=prod`), the file naming
  the variable libpq or the MySQL client reads for one (`os.environ["PGHOST"] = ...`), loading a settings file into
  the environment (`load_dotenv()`) or updating the environment from a mapping (`os.environ.update(cfg)`). A name the file may rebind as a whole
  (`from settings import *`, `globals().update(...)`, `setattr(sys.modules[__name__], ...)`, `exec(...)`, or the
  namespace handed to a call) is not read for the literal it was first bound to. A
  protocol library (`h2`, `h11`) is evidence of a network stack, not a connection. In a
  page, only what a browser acts on counts: tags, scripts, styles and template
  expressions. Text a page displays, vocabulary identifiers (`itemtype`, RDF), metadata
  tags and an address on this machine (`localhost`, `127.0.0.1`) are not external
  references. An anchor is `external-link`: nothing loads until someone follows it. A URL in
  markup is `html-external` (a load) only where the page fetches from it: a `src`, `srcset` or
  `poster`, an object's `data`, the `href` of a stylesheet link or of an SVG `use`, `image` or
  `script`, a CSS `url(...)` or `@import`, a refresh, or a script line that fetches or navigates.
  Anywhere else in markup it is `external-url`, which says no load was shown. A load written without a web scheme
  names a machine too: `//host/x` is fetched with the page's own scheme whatever the host is (`//10.0.0.5/app.js`,
  `//intranet/x.js`, `//[2001:db8::1]/x.js`), a backslash pair is read as `//` (`\\host\share\x.png`), and
  `file://host/...` or `file:////host/...` is a share on another machine; `//localhost/x`, `//127.0.0.1/x`,
  `file:///x` and `file://localhost/x` are this machine, as their `https://` forms are. In a `file:` address a drive
  letter (`file://C:/x.png`), `.`, `~` and the folder variables `$HOME`, `$PWD`, `$TMPDIR`, `$USERPROFILE` and
  `%USERPROFILE%` (written `$NAME`, `${NAME}` or `%NAME%`) are this machine, as is a drive in the device namespace
  (`\\.\C:\x.png`). Any other variable where the host stands is read as another machine (`//${CDN_HOST}/app.js`,
  `\\%FILESERVER%\share\x.png`), another folder variable or spelling included (`file://%APPDATA%/x.png`,
  `file://$env:USERPROFILE/x.png`, `\\%COMPUTERNAME%\share\x.png`); `$HOSTNAME` and `${HOSTNAME}` are read as this
  machine. `//./app.js` is a host to the browser and is reported. This is read in a load
  attribute (each `srcset` candidate too) and a stylesheet's `url(...)` and `@import`; in script text, prose and a
  link, `//host` is not read this way, so a link to `//10.0.0.5/` is not reported. A comment loads nothing, whatever it
  holds. An HTML comment opens with `<!--` outside a tag and outside a script or style block and ends at the first
  `-->` or `--!>`; a template comment `{# ... #}` is taken away with what it holds, a `<script>` or `<style>` element
  included, in a Jinja, Nunjucks or Twig template, as the Jinja lexer finds one: not inside a `{{ }}` expression or a
  `{% %}` statement (whose strings and brackets are read as Jinja reads them), and not inside a block the engine
  prints as it stands: `{% raw %}` with Jinja's `-` and `+` modifiers (`{%+ raw %}`, `{% endraw +%}`), Twig's and
  Nunjucks' `{% verbatim %}`, and Twig's `~` (`{%~ raw ~%}`). After an expression or statement that does not close, no
  `{# ... #}` is taken as a comment. In a page (`.html`, `.htm`, `.xhtml`, `.svg`) that holds a `{% ... %}` statement,
  and so may be a Django, Jinja or Liquid template, only a `{# ... #}` that opens and closes on one line is taken as
  one, and none in a page that holds `{% verbatim %}`; in a Liquid page (Jekyll), which has no such comment and prints
  it, a one-line `{# ... #}` is still taken as one, so a load written inside it is not reported. In a static page, a
  Svelte or Vue component, or a Handlebars, EJS or ERB template, only a `{# ... #}` that closes before the next script
  or style block is taken as one. A conditional comment (`<!--[if IE]> ... <![endif]-->`) is read as markup: the
  browsers that honour it load what it holds. A `<!--` that nothing closes takes nothing away and the rest of the file
  is read, though a browser shows none of it: a stated over-report. An address is read as a browser reads
  it, tabs and line breaks inside it dropped and a backslash taken for a slash (`https:\\host\p.png`). A `data:` URI
  fetches nothing; one that holds script or a page, written out or base64-encoded, is `dynamic-exec`, its code not
  read (in JavaScript too: `new Worker("data:text/javascript,...")`), and an SVG image or an XML document counts only where it is
  opened as a document (a frame, an object, an embed), never in an `img` or a CSS `url(...)`. A postMessage origin or an
  origin comparison is not a request; on a line that also calls `fetch`, a WebSocket or `sendBeacon`, or jQuery's
  `$.ajax` (or `jQuery.ajax`), the call is what is reported. A character reference for a letter, a digit or an
  address's punctuation inside a tag is read as that character (`h&#116;tps://`, `https:&#47;&#47;`); CSS escapes (a
  `\68` for an `h`) are not decoded.
- **A call is reported where the file shows its address.** A fetch, a connection or a
  download by a call this tool knows by name, whose address is written in the file (a literal,
  or a name bound once in the file to one), is reported at its line. That covers `http`,
  `https`, `ws` and `ftp` addresses, and object-store, hub, remote file system and stream
  addresses (`s3://`, `gs://`, `az://`, `hf://`, `hdfs://`, `rtsp://` and the like) handed to a
  reader such as `read_csv`, `load_dataset` or `VideoCapture` or a writer such as `to_csv` or `to_parquet`, and a
  database connection string handed to pandas' `read_sql` or `to_sql`. An address handed to a call the
  tool does not know by name (a client's own constructor) is reported through the import of
  that client's package, or, when no list names the package, appears in `unlisted_imports`.
  A call whose address is computed while running
  (`requests.get(url)`, `urlopen(req)`, `session.post(u)`) gets no finding at its line: the
  import of its package is what reports it. So the import findings answer *whether* the code
  can reach the network; the call findings are a partial answer to *where*.
- **A call is judged by what it is called on.** `get`, `post`, `request` and the other
  fetch-named methods given an address are reported as `network-call` only when the object they are called on
  traces back, within the file, to a network package (`requests.Session()`, a name bound by
  `with httpx.Client() as c`, a parameter annotated `httpx.Client`, `self.s` assigned from one).
  When it does not (a parameter with no type, a fixture, a container the file does not build itself, the project's
  own helper), the call is `unresolved-call`: still reported, and the sentence says that whether it reaches the
  network is not shown.

  Two exceptions give no finding:
  - `get` on a receiver whose last name is one a mapping usually has (`MAPPING_RECEIVERS` in the auditor: `environ`,
    `env`, `config`, `cfg`, `conf`, `settings`, `defaults`, `options`, `opts`, `kwargs`, `params`, `headers`,
    `data`, `cache`, `mapping`, `registry`, `meta`, `metadata`, `attrs`) is read as a lookup, whatever the name is
    bound to. `def f(cache): cache.get("https://...")` therefore gives no finding, and a call on a network client
    given one of these names (`cache = requests.Session()`) gets none at its line; the import of its package is still
    reported. That is a detection limit.
  - A method called on a container the file builds itself (a dict, list or set literal or comprehension, or a
    `queue` or `collections` object bound once through an import the file does not rebind) is the container's own.
    This holds only in a file that cannot change what that container or its module is, under the conditions the
    1.1.4 entry of [CHANGELOG.md](../CHANGELOG.md) lists: the file reaches no part of the module system (`sys`,
    `importlib`, `builtins`, `__import__` and the others), cannot rebind its names (`globals()[...] = ...`,
    `from x import *`), uses no reflection a reading cannot follow (`setattr`, `vars`, `exec`, `mock.patch` and the
    others), stores no attribute named like a method it calls on one of its containers, and sits in a tree with no
    module named `queue`, `collections`, `_queue` or `_collections` outside `.git` and `node_modules`. Anywhere
    else the call is `unresolved-call`.

  Tracing stops at the file: a client handed in from another file is not followed. A method named like asyncio's server or connection call is taken as
  asyncio's in a file that uses asyncio or on an event loop; a server-named one on an object
  the file does not trace, with no asyncio in the file, is `unresolved-call`. An address with
  no host (`ftp:///x`) names neither this machine nor another one, and is `unresolved-call`. The SAX parser's `parse`
  (positional or `source=`, on the module or on a parser the file binds, `self.p` included) fetches its source with
  urllib when it is an address: given a literal file name, an open file or an `InputSource` holding a stream it
  reads this machine, given anything else it is `unresolved-call`. (`xml.dom.pulldom.parse` opens a name as a file.)

## What is listed as not read

- **A file that will not parse is reported, not skipped** (`unparseable-source`). An
  unanalysed region is not "nothing found." A warning the audited file would raise when
  compiled (an invalid escape in a string) is that file's, not the auditor's: it is not
  printed, and running Python with warnings turned into errors does not change a report.
- **Python that Python cannot decode is not read another way.** Bytes that are not UTF-8 with no encoding
  declaration, or a declaration naming an unknown codec, make a file the interpreter refuses; every tool's Python reader reports it
  as not parsed (`unparseable-source`, or listed in `files_not_parsed`). A `setup.py` is also read as a dependency
  manifest, as UTF-8 with undecodable bytes replaced, so the auditor's declared dependencies and `sbom` still list what
  it declares.
- **Forms these tools do not read, stated so a `CLEAN` is not read as covering them:** a network fetch made by a
  standard-library call that runs another program (`venv.EnvBuilder(with_pip=True)`), a module reached through
  `sys.modules`, a process starter, native-library loader or connection call reached through `getattr` with a name
  that is not written as a literal, through `operator.attrgetter` or `methodcaller`, or bound to a name from another
  name (`from os import system` then `sh = system`), the wrappers `chrt`, `flock` and `runuser` (an address handed to
  them is reported as `external-url` and the program is named in `unlisted_programs`), programs not on the list
  (`tftp`, `grpcurl`), and the commands in `.envrc`, a dev container's
  `postCreateCommand`, `.vscode/tasks.json`, `Taskfile.yml`, `.pre-commit-config.yaml`, CMake `file(DOWNLOAD)` and
  Bazel `http_archive`. Files of those types are counted as not read. A code loader or `eval`, `exec`, `compile` or
  `__import__` bound to a name and called through it is not read: `r = pickle.loads` then `r(data)`, `r =
  getattr(marshal, "loads")`, `r = _pickle.Unpickler`, `e = eval` then `e(s)` give no `dynamic-exec`, while the call
  written out (`pickle.loads(data)`, `getattr(pickle, "loads")(data)`) is reported. A name bound once to a process
  function and handed on as a value (`r = os.system` then `Thread(target=r)`) is not read either; the hand-on of
  `os.system` itself is `unresolved-call`. Two files whose names are one name after
  Unicode NFC are both read, and each finding names its file in the form it is stored in: the two print alike and
  differ byte for byte.
- **Where the reading of Python names in source order stops.** A call of a name imported by name from a module a rule
  reads, and from no other module, is that import everywhere in the file, also where a parameter, a local or a later
  binding of the name stands in for it (a finding, not a miss); a call written as an attribute of such a module
  (`os.system(...)`, `nt.system(...)`) is read so also where a parameter or a later binding of the module's name
  stands in. A name imported by name from such a module and from another is `unresolved-call` wherever a call of it is
  one the rule's import would report, also where the import in force could be read (both in the module's body, a
  function's own import, a parameter). A star-imported name called in the module's body before every binding of it
  this reading takes to run is read against the binding at the end of the module's body (`unresolved-call` where that
  binding may not run). Python raises `NameError` there, or runs a binding this reading does not take to run: `try:` /
  `from json import *` / `except ImportError:` / `pass`, then `loads(b'x')`, then `from pickle import *` is read as
  `pickle.loads`, where Python runs `json.loads`. One called after only a `for` loop's binding of it is the loop's. A
  `for` loop whose target is the name ends the stretch in which a call may run a function with an import's binding,
  though the loop may not run (`for system in []:`): a call of the function after the loop is read against the binding
  at the end of the module's body. An import by name inside a function that binds the module's name through `global`
  does not open that stretch: a function that hands the name on is read against the binding at the end of the module's
  body, while a call of the name is read as that import, as above. Any call in the module's body between an import and
  the next binding of the name is taken as one that may run a function (`print(...)` included), and so is every
  decorator, also one that calls nothing of the file's (`@property`, `@staticmethod`, `@functools.cache`) or runs the
  function later or not at all (`@atexit.register`): a call inside a function that nothing runs in that stretch is
  then read with the import's binding. A function that Python runs without a call written in the module's body
  (`__init_subclass__` when a subclass is defined, a metaclass, an operator's method) is read as any call inside a
  function is, against the binding at the end of the module's body. A call in an annotation is read as code inside the
  function. A comprehension variable named like a star-imported name is not read as the comprehension's own, and a
  name a function or a class imports by name for itself is read, in the whole file, as that import and not as a star
  import's. A star import inside a class body, which the compiler refuses, is read as one inside an `if` body is; one
  inside a function binds nothing for this reading. A star import of a module the tree holds under a standard-library
  name is read as the tree's module, also where the interpreter loads its own (a module built into the interpreter, or
  one imported before the script starts): a call of a rule name after it is `unresolved-call`, not the rule's finding.
  The standard-library modules whose star imports are read are listed from CPython 3.14; a module another version adds
  is read as a third-party module is. `_socket.getaddrinfo(...)` written as an attribute is reported through the
  import of `_socket` (`network-import`), not as a lookup. Code given to a child interpreter with `-c` that holds a
  NUL byte is reported as code that does not parse.
- **Where the reading of pip lines started from Python stops.** A path in the Windows device namespace
  (`\\.\pipe\name`) is read as a share on another machine. A variable where a share's host stands
  (`\\%USERPROFILE%\w`) is read as a host name: nothing expands it in an argv list, and pip reads the word as written.
  `--no-index` written before pip's subcommand, which pip refuses, is read as an index option in the `python -m pip`
  spelling, so such a line is reported there and not in the `pip` spelling.
- **What was not read is listed.** Every no-egress report carries `not_scanned`: the directories the
  scan skips by name wherever they sit inside the tree (`.git`, `build`, `dist`, `venv`,
  `.venv`, `node_modules`, `__pycache__`, `.mypy_cache`, `.pytest_cache`, `.hypothesis`,
  `.ruff_cache`, `.tox`, `.nox`, `.ipynb_checkpoints`, `.eggs`, `*.egg-info`, `htmlcov`, `_build`, and a
  worktree's `.git` file) with the
  number of files under each that could be listed (a folder inside a skipped directory that cannot be listed adds
  nothing to that number, and a skipped directory that could not be listed in full is named even when its number is
  0), the files of types it
  has no reader for, by extension, and the links it met and did not follow: symbolic links,
  Windows junctions, and a directory reached a second time through a mount. A link that Git
  on Windows checked out as a one-line text file naming its target is counted as a link too:
  a small file whose whole content is one relative path, written only with letters, digits and
  `._~@+-/`, naming a file or folder inside the tree spelled exactly as its folder lists it, is counted
  as a link and not read, as is one naming a path into or onto a skipped directory (`build`, `node_modules/...`)
  whether or not that directory is there. That is decided from the tree alone: where the tree sits and whether the
  file system ignores case make no difference. A file judged by its size must keep that size while
  it is read, or the run stops. Text of that
  shape cannot import, call or name an address. In a manifest a bare word is a declaration, so
  there the text must be a path with a `/`, which pip reads as a location and not a package.
  `files_not_read` is the count of all three, printed beside the files scanned, so a `CLEAN`
  that rests on one file out of forty says so. A folder inside the tree that cannot be listed (its permissions
  refuse the reader) is an `unparseable-source` finding named `folder/`, is counted once in `files_not_read`, and
  stands in the subject digest as unread, so no report is `CLEAN` over it; `cbom`, `key_provenance` and `sbom`
  list it as not read the same way. A file the folder names and the run cannot examine or open is reported by the
  tool that would have read it as a file that could not be read, and no result is clean over it: on Linux and
  macOS that is every file of a folder that may be listed and not entered (mode `r--`), and anywhere a file that
  went away after the folder was listed. A named pipe, a socket or a device is never opened (a pipe would hold the
  run until something wrote to it) and is reported the same way when its name is one the tool reads. A tree in which nothing was read is `NOT-ANALYSED`,
  exit 2, never `CLEAN`, unless what could not be read is itself a finding (a file that will not parse, a folder
  that cannot be listed), which makes it `FINDINGS`, exit 1. Compiled modules, shared libraries, executables, wheels, archives
  and pickled objects in the tree are `unanalysed-artifact` findings, unless the file is non-empty UTF-8 text of at most 1 MiB (counted with CRLF as
  LF), with no NUL byte and no zip or `ar` header, that is not a pickle (Cython source, `.pyx` and `.pxd`, is
  always a finding), when it is counted by its extension as a file not read; an executable or a shared library with no
  extension or a version for one (`bin/tool`, `libx.so.1`), or one named as a script, a JavaScript, TypeScript or markup file
  (`tool.sh`, `app.js`), is recognised by its first bytes (ELF, Mach-O, PE).

## Manifests

- **A declared dependency is not a call site.** `stripe` in `pyproject.toml` is
  `declared-network-dependency`. Names the import list does not know stay invisible
  here too, because a declared dependency is matched against the same list.
  Manifests read: `pyproject.toml` (PEP 621, build requirements, dependency groups, dynamic dependencies and optional
  dependencies read from the files `[tool.setuptools.dynamic]` or Hatch's requirements-txt hook names, in the scope
  the manifest gives them (a file named like a development file is then the product's), and otherwise recorded as
  not read; a dependency list that is not a list, as PEP 621 requires, is recorded as not read, and so are
  `optional-dependencies` and `dependency-groups` that are not tables, the note naming the field
  (`build-system.requires`, the extra or the group by name) on its key's line; a requirement written in a
  multi-line string is reported on the line its text starts on;
  Poetry, uv, PDM sources and groups, Hatch environments, Pixi dependencies), requirement and constraint files
  (a `requirements/` directory and `-e` lines included; in the SBOM a constraints file adds no component, and a
  development, test, lint or docs requirements file is not the product's), `setup.cfg` (with its `[easy_install]` index and the files a `file:` value names),
  `setup.py` literals (`setup` imported under any name; a list or a string a name is bound to, in each branch of an
  `if` too, with what `.append`, `.extend`, `+=`, `.update` and an item assignment add to it and what `.remove` takes
  out, either branch of a condition, a requirements string over several lines, `"a b".split()`, a comprehension
  that copies a list, and the keywords of a dict passed as `**`; each name is followed once and a value is read to
  10,000 items, so a file whose names double costs a bounded time; an `install_requires` computed as setup.py runs is read from a requirements file the script names beside it
  or in a folder it names, or from a function returning a list literal, and otherwise recorded as not read, as is a
  requirement list or `extras_require` changed with a value this tool does not resolve; test and build requirements
  are read where they are literals and their gaps are not recorded, as they are not the product's), `Pipfile`, conda environment files, `package.json`
  (with `overrides`, `resolutions` and `pnpm.overrides`, and a script that runs `node -e` code reaching the
  network), `tox.ini` `deps` (each package once, at its first line; each `deps` line of tox.ini's `[testenv...]` and
  `[pkgenv]` sections, of setup.cfg's `[testenv...]` sections, of pyproject's `[tool.tox]`, native or
  `legacy_tox_ini`, and of tox.toml's `env_run_base`, `env_pkg_base` and `env.<name>` tables (a `deps` or `requires`
  there that is not a list of strings is recorded as not read) read for its
  sources as a requirements file's line is, since tox hands it to pip: a factor condition taken off, braces and
  all (`py{311,312}:`), a value's comments taken off, a `{[section]key}` substitution read where it stands (a whole
  line is the value's lines; inside a line, a one-line value is put in place and a value of several lines is read
  as its own lines, reported on the line holding the substitution; one that names its own value is left as
  written, as tox refuses it; nested ten levels deep or more, or making more than 200,000 lines or eight million
  characters, each copy charged before it is made, the file is reported as not fully read and what lies within the
  limits is read), `{env:NAME:default}`
  read as the variable and as its default (a nested default too), `requires` too, an index or find-links given to
  pip, or to uv through tox-uv, through `setenv` (`PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL`, `PIP_FIND_LINKS`,
  `UV_INDEX_URL`, `UV_EXTRA_INDEX_URL`, `UV_DEFAULT_INDEX`, `UV_INDEX`, `UV_FIND_LINKS`, each word of the value,
  uv's `name=URL` form and a default included; a constraints or requirements file through `PIP_CONSTRAINT`,
  `PIP_REQUIREMENT`, `PIP_BUILD_CONSTRAINT`, `UV_CONSTRAINT`, `UV_BUILD_CONSTRAINT` or `UV_OVERRIDE` as a requirements file, and a proxy
  through `PIP_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY` or `ALL_PROXY`, as a network location: a share in tox.ini and
  setup.cfg; a URL or a share in `set_env` in
  tox.toml and pyproject's native `[tool.tox]`, TOML's `{replace = "env", default = ...}` included), every address
  written in `install_command` (each URL with a network scheme, `localhost` included, a variable, a token or an IPv6
  host inside it, the `bzr+lp:` and `git+user@host:path` forms pip clones from, and each share, wherever it stands in
  a word: after an option or a group of option letters, glued to one, after an `=`, `@`, a quote, a bracket or a
  comma, in a variable set before the program, in an `{env:NAME:default}` default or a shell default `${NAME:-...}`; which option or variable takes it is not told
  apart, so an address pip never fetches, such as a `-t` target, is named too, as an address the command names; a
  local folder, a local `file:` URL, as in `--find-links=file://{toxinidir}/dist`, and a variable with no default
  name nothing; each distinct command read once and reported on the line of each section that holds it),
  `[DEFAULT]`'s values read once, when an environment takes them, rather than once per section, and each `-r` or
  `-c` include followed in
  the tree as a requirements file's is, tox's folder substitutions put in place first (`{toxinidir}` and `{tox_root}`
  as the folder that holds the tox file, and `{/}` as `/`); an include written with a backslash
  (`-r{toxinidir}\ci\r.txt`) is named as written, with what pip reads it as, and not followed; an include under a
  folder tox makes or chooses when it runs (`{toxworkdir}`, `{envdir}`, `{envtmpdir}`, `{work_dir}`, `{env_dir}`,
  `{env_tmp_dir}`, `{temp_dir}` and the like), one filled in from an environment variable, or one holding another
  substitution is listed as not read, and the note says which), a noxfile's `session.install(...)`, `.npmrc`,
  `pip.conf`, `.gitmodules`. Lockfiles
  are not read. Each of these files is read as the program that uses it reads it, so a source is reported in any
  spelling that program accepts. Requirement files
  are read the way pip reads them: a line ending in `\` continues on the next, a file whose first two lines name an
  encoding (`# coding: utf-7`) is decoded in it, every option on a line is read (`--pre -i URL`, `-egit+https://...`,
  an abbreviation, a quoted value), and a `-r` or `-c`
  include is recognised in every spelling pip accepts (`-rfile`, `--requirement=file`, an unambiguous abbreviation,
  after another option). An option of pip's requirements-file parser that takes no value (`--pre`, `--require-hashes`)
  does not take the include after it, one that takes a value takes the next word whatever it starts with, and an
  option that parser does not know (`--no-deps`, `--upgrade`) takes the next word only when it does not start with
  `-`; an include in a comment is not read. A backslash in an include's path is an escape character, as pip reads it
  (`-r a\b\r.txt` names `abr.txt`); when that file is not in the tree, the note names the path as written and, if the
  tree holds it, the file the backslashes would separate, which pip does not read from that line. It is followed to a
  file the scan itself reads, however long the chain of includes; one outside the tree,
  behind a link or in a skipped directory is listed as not read, and one given as a URL is a remote
  source. `pip.conf` and `pip.ini` are read as configparser reads them for pip (`:` for `=`, `_` for `-`, a value
  continued on indented lines; the indexes, `find-links` and `proxy`; of a value, its first word and each later word
  with a `/` or `\` in it, since configparser keeps a comment after a value as part of it), `.npmrc` as npm's ini reader reads it (a quoted
  key, `key[]`, any `<scope>:registry`; `proxy` and `https-proxy`), and `.gitmodules` as git's configuration parser
  reads it (`url` in any case, on the section's line, continued or quoted; a continued `url` is named joined, as git
  reads it, and a quoted one is shown as it is written, its quotes included). In `pyproject.toml` every address
  written in a string under `[tool.uv]`, `[tool.poetry]`, `[tool.pdm]`, `[tool.pixi]` or `[tool.hatch]` is
  reported, a string that is one address and an address inside a command (`[tool.hatch.envs.<env>.scripts]`,
  `[tool.pdm.scripts]`, `[tool.pixi.tasks]`) alike, each address once, on the line that holds it, except under the
  keys that hold an address for people (`homepage`, `repository`, `urls` and the like) at the top of a tool's own
  table and of `[tool.pixi.workspace]`, `[tool.pixi.project]` and `[tool.pixi.package]` (in a table of packages such
  a word is a package's name, and is read), the keys uv uploads to (`publish-url` and `check-url` in `[tool.uv]`, an
  index's `publish-url`), `[tool.hatch.publish]` and Hatch's metadata hooks (`[tool.hatch.metadata]`). Not reported
  either: the `help` and `description` of a PDM script or a Pixi task written as a table (`[tool.pdm.scripts.<name>]`,
  `[tool.pixi.tasks.<name>]` and a feature's or a target's tasks), the `description` of a Hatch environment, a comment
  inside a `pattern` or `regex` value, and an address on this machine inside a command (`localhost`, an IPv4 address
  in 127.0.0.0/8 in the forms `inet_aton` reads, the same mapped into IPv6, `[::1]`, `0.0.0.0`, `[::]`). `[tool.tox]`
  is read as a tox configuration; no other tool table (`[tool.rye]`, `[tool.flit]`, `[tool.maturin]`,
  `[tool.setuptools]` beyond `dynamic`) is read for addresses. A conda environment file is read line by
  line, as a block mapping of block lists, which is how these files are written; conda flow lists
  (`dependencies: [a, b]`) read like block lists, a quoted item is read as YAML reads it (a quote opens an item only
  at its start, so not after `a:` in `a:'b`), a plain item may go on over the next lines, and a comment inside a flow
  list or on an item's first line is not part of the item. YAML
  the line reader does not follow in the two lists (a flow mapping, a mapping in the channel or dependency list, an
  anchor or an
  alias, a tag, a block scalar, a complex key, a second document, text on the `---` line) makes the file an
  `unparseable-source` finding that says it was not
  fully read, and every address written in such a file is shown in some finding's text, read from the file's own
  lines (a line that starts with `#` is left out only where no other line of the file holds a quote or a block
  scalar, either of which can hold such a line as text): as written, as double-quote escapes spell it wherever they stand on the line
  (`"see https:\x2f/host/c"`), across lines that an escaped line break joins, and as pip joins an item that ends
  in a backslash to the next item (conda writes the pip list one item to a line, without YAML's blank lines and
  comments; each item of a flow list is a line to pip, the list on one line or over lines, on the line after `pip:`,
  in `{pip: [...]}` or under a quoted `"pip":` key; a quoted item over lines is joined as YAML joins it; a line
  break YAML puts inside an item (`\n`, `\r`, `\N`, U+2028, U+2029) and each line of a literal block scalar is a line
  of its own), an include so joined (`- -\` then `- r pins.txt`) or so made followed. Where its quotes open is not asked
  of such a file, since that is what the reader may have got wrong. In a file that is in the plain form, an address
  in the channel or dependency list that the reader reads as no source and that is not in a comment does the same (a
  form of item it does not know, such as `numpy[url=https://...]`); there a comment begins after the closing quote,
  after a flow list's `]`, or at the first `#` after white space in a plain value, as YAML reads it. A `file:` address with no host (`file:///x`,
  `file://localhost/x`) names a place on this machine and is not one of these; `file://host/share/x` is. A channel,
  or a package given as a URL, is still reported whatever its address, as `-i` and `-f` are in a requirements file,
  though a `file:` address with no host names this machine: `- file:///opt/ch` under `channels:` gives the
  `declared-remote-source` finding `conda channel file:///opt/ch`. A pip item that
  holds a line break (`"numpy\n-r more.txt"`) is YAML this reader does not follow, and an item longer than its
  finding's text has each further address in it named on its own row. **The file is fully read only when every line
  of it is written the plain way**: in the channel and dependency lists, `- item`, one to a line, plain (printable
  text, no `: `, no ending `:`, not `a:[`) or in quotes that close on the line (double quotes with no escape), with at
  most a comment after it, at one indentation; in `dependencies`, `- pip:` and its items one level further in; or a
  value or a flow list of such items on the key's own line, with no item after it; and each item read by the reader
  where it stands; and no pip item that ends in a backslash. Under any other key (`name`, `variables`, `prefix`,
  plain or quoted), nothing is read, so only what a line leaves open matters: a line is taken when it leaves no
  quote and no flow list open (after a key or a nested `- ` or `? ` inside it too: `- k: "abc` and `- - "abc` are
  not), read in one pass along the line, and starts no value with an anchor,
  an alias or a tag; a block scalar, nesting and escapes are taken. Then the line reader must reach every item the
  plain form reads, on its line and in its list (a flow list on the key's line counted item by item), and no other:
  text it takes for the start of a quote or a list (`-"x`, a no-break space before `[`) swallows the items after it,
  and the counts differ. Any other line makes the file not fully read, even where the reader follows it: an item
  over lines, a list inside the list, `--no-binary :all:` (which YAML reads as a mapping), a no-break space at an
  item's edge, a quote or flow list left open under any key (`a: |` then `  b: [`), a top-level line that is not a
  key. Some block-scalar text that leaves nothing open is still taken for such a line (a line of it that starts with
  `*`, `&`, `>` or a tab, or with a closed quote and more text): an over-flag, never a miss. A
  finding's text keeps 120 characters, and more where that is needed to show a host or a share's host whole. A
  network share given as a requirement, as a requirement's location (`pkg @`), or as a conda package or channel is a
  source, since pip opens it on that host. It is asked of the location as pip reads it: a `file:` URL's escapes
  such as `%5C` decoded (no other location's), `\` read as `/`, and an option's value as pip's shell-style split
  leaves it (its quotes off, doubled backslashes halved), so an editable however its option is spelled
  (`-efile://host/...`, `--pre -e //host/...`, `--edit`); then `//host/...` (after `//?/UNC/` or `//./UNC/` too,
  the host in any characters), `file://host/...`, `file:////host/...` or `file://localhost//host/...` is a share,
  and `file:///x`, `file://localhost/x`, `//?/C:/x` and a relative path are this machine (a device path is read to
  what it names: `//?/UNC/host` and `//?/GLOBALROOT/Device/Mup/host` are shares, `//?/C:/x` and `file:////./C:/x`
  this machine; so are the other NT-namespace names for a share that Windows opens and this reader knows,
  `//?/GLOBALROOT/??/UNC/`, `//?/Global/UNC/`, `//?/GLOBALROOT/DosDevices/UNC/`, `//?/GLOBALROOT/Device/LanmanRedirector/`
  and `\??\UNC\`, while a name reaching a share through another object (a drive letter's link to a redirector, say)
  is not read; a tox substitution where a host would stand, `file://{toxinidir}/`,
  is this machine). A share is a source as a Pipfile `path` or `file`, a uv source's `path` (in list form too) and
  `[tool.uv.pip]`'s index and find-links, and an npm `file:////host/...` or `file:////?/UNC/host/...`, the two
  spellings npm opens on another host (`file:\\host` and a bare `//host` resolve to this machine's drive, as
  npm-package-arg reads them). A VCS URL's scheme is read as pip reads it (`hg+static-http://`), and the bare
  schemes pip clones from (`-e git://host/repo.git#egg=x`, `svn://`) are sources; an editable written
  `name @ location` is asked of its location. A key inside another key's
  value is found however it is spelled (`a#b:`, `a:b:`, a no-break space before the `:`), up to the value's first
  comment. **A stated over-report, never a miss:** every byte-order mark at a conda file's start is taken off, where
  YAML takes off one, so a file whose second mark would hide its first key from conda is read with that key. So is a location pip fills in from the environment, anywhere in it
  (`pkg @ ${URL}`, `http${S}://...`, `file:${SHARE}/x`, `git+${REPO}#egg=x`, `-e${X}`), whose file does not say where
  it is; a version so filled in (`numpy==${V}`) names no place. **Not read as package files:** `.yarnrc`,
  `.yarnrc.yml`, `bunfig.toml`, a pnpm workspace or catalog file, `.condarc`, `uv.toml`, `poetry.toml`, `pixi.toml`,
  a requirements file under another name (`deps.txt`, `requirements.lock`, one more than one folder below a
  `requirements/` directory), a conda environment file under another name (`environment-dev.yml`, `conda.yaml`), and
  a `pip.conf` inside a skipped directory (`venv/`, `.venv/`), which is where pip reads a virtual environment's own
  configuration. An index given through the environment (`ENV PIP_INDEX_URL=...` in a Dockerfile, a URL in
  `setenv` in `tox.ini`, a line of a `.env` file) is reported as an address the file names, not as a package index;
  in tox.toml and pyproject's native `[tool.tox]`, `set_env`'s index is reported as a package index. In the SBOM only
  an exact version written in ASCII digits is a version: a range, a wildcard, a tag such as `latest`, a partial
  version, or a version written in other digits (`1.0.1١`), in any package file and on every Python version, is
  `unknown`, and a dependency installed from a file, a link, a repository, a URL or an npm alias
  gets no registry package URL, nor does one a Poetry, Pipfile or uv table takes from git, a URL, a path,
  another index (Poetry's `source =`) or the workspace: a registry name would point a scanner at whatever
  package of that name the registry holds. A requirement given only as a path or an archive's address (`./pkg`,
  `-e ../lib`, `dist/x.whl`, `file:../w`, `https://host/u-1.0.tar.gz`) names no package in the file: it is listed
  among the document's unknown fields, not as a component (the project itself, `-e .`, is neither). A Poetry version written bare (`2.31.0`) is exact, as Poetry reads it,
  and a name declared in two tables is reported at each. A package URL's version is the normal form PEP 440 gives
  it (`01.0` is `1.0`), percent-encoded (`+local` is `%2Blocal`), and its name is lowercased with each run of `-`,
  `_` and `.` written as one `-`, as the package-url rule for PyPI says (`pkg:pypi/zope-interface`). A PyPI
  component's `version` is the same normal form (`01.02` is `1.2`); the version as declared is in `spec`. A conda
  item pinned to a version and a build string (`python==3.11.5=h123_0`, `numpy=1.26.4=py311h_0`) has that version
  and the package URL's `build` qualifier; `name=1.26` alone, a wildcard or an operator is a range and has none.

## Inbound and outbound

- **Outbound and inbound are different findings.** A server started through
  `socketserver`, `http.server`, `create_server` or `asyncio.start_server` is
  `inbound-listener`, never egress. A raw socket's `bind` and `listen`, and a web framework's
  `run(host=...)`, are not reported at their line; the import of their package is.

## Radio and peripheral links

- **A radio or peripheral link is a finding, and it is not network egress.** A Python import of a library whose
  purpose is a link off the device that is not the IP network is `peripheral-link`: Bluetooth (`bleak`, `bluetooth`
  from PyBluez, `bluepy`, `pygatt`, `simplepyble`), mesh and Zigbee radios (`meshtastic`, `zigpy` and its radio
  drivers `zigpy_*`), a CAN bus (`can`, from python-can), a serial line (`serial`, from pyserial) and USB (`usb`,
  from pyusb). Data can leave the device over such a link, so a tree whose only outbound channel is one of these links
  is not `CLEAN`; what reaches the device at the other end is not visible in source, so the finding means review. The list
  is `PERIPHERAL_LINK_MODULES` in `entrovouch/no_egress_auditor.py`.
- **What this does not cover.** Only Python imports of those names are reported. A dependency declared in a
  manifest (`pyserial` in `requirements.txt`), a JavaScript package (`serialport`, `noble`, `usb`), a device file
  opened by path (`open("/dev/ttyUSB0")`), a radio or peripheral library not on the list (`serial_asyncio`,
  `pyvisa`) and one imported by a name built at run time give no `peripheral-link` finding; a name built at run
  time is reported as `dynamic-exec`. A module the tree holds under one of these names (`serial.py` at the top of the tree) shadows the
  installed library and is listed in `shadowed_imports`, as it is for a network library. An unrelated package
  installed under the same top-level name (PyPI's `serial` is also a serialization library) is reported all the same.
