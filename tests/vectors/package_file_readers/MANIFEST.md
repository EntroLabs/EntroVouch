# Recorded answers: what the real readers of three package files take from them, and what the previous release reported

| | |
|---|---|
| What | Generated files, each with the answer of the program that reads that kind of file, and one file of what the published release 1.1.5 reported on generated package files. Nothing here was written by the readers under test. |
| `npm_ini.json` | `.npmrc` texts and what npm's own `ini` package gives for them (`ini.parse`): the values of `registry`, of every `<scope>:registry`, and of `proxy` and `https-proxy`. Reader: `ini` 7.0.0, as bundled with npm 12.1.0, run with Node.js 24.22.3. |
| `git_config.json` | `.gitmodules` texts and what `git config -f FILE --list -z` gives for them: whether git reads the file at all, and the value of every `url` variable. Reader: git 2.56.0.windows.3. |
| `pip_req_file.json` | Requirements files (base64, since they carry byte-order marks and coding lines) and what pip's own code gives for them: its decoding of the bytes (`_decode_req_file`), its preprocessing (`preprocess`: line joining, comments) and its option parser (`get_line_parser`), with no session and no finder, so nothing is fetched. `refused` is set when pip stops at the file; `fetches` lists `[line, what, value]` for every index, find-links location, URL or repository requirement, editable and URL include pip would use. Reader: pip 26.2.2 on Python 3.14. |
| `previous_release.json` | 400 folders of generated package files (requirements files, `pyproject.toml`, `Pipfile`, conda environment files, `.npmrc`, `pip.conf`, `.gitmodules`, `package.json`, `setup.cfg`; base64) and every remote source ENTROVOUCH 1.1.5 reported on them (`manifests.collect_manifests`): file, line, kind and text. Seed 20261120; the folders are a seeded sample of those of 4,000 where 1.1.5 reported something. |
| Made | 2026-11-20, on Windows, offline. Seed 20261119 for the generated files of the first three; the first entries of each of those are written by hand, one per spelling. |
| Used here by | `tests/test_package_files_as_their_readers_read_them.py` |

The test asks one thing of each entry: what the reader took from the file must be reported. A file the reader
refuses (`accepted: false`, `refused` set) is not held to that. Of `previous_release.json` it asks that each
finding 1.1.5 gave is given again, word for word, or that one of the corrections the CHANGELOG names for 1.1.6
applies and its own finding is there.

Each line below is the file's SHA-256 and its path under this folder. The test checks every file against this list
and fails on a file that is missing, changed or not listed.

```
f15b084cb11b8dc3db242375673943ab725e64e1b50ced7f85ce4bed5c541747  git_config.json
dc7f5fd33a64a2d40f17b83c8a8ffa483fcb746d55e039ec3f7cdc32abef815e  npm_ini.json
ad693a8ebd89ea17cbad77bf2d749fdda8ed48077593352d34bd534b8d905580  pip_req_file.json
ca5e4dc2fc3af0fe77aa0b88137e57ceaae27b94ed859795d13a044253c6c48f  previous_release.json
```
