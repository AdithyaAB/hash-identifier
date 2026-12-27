# Hash Identifier

A small command-line tool that tells you what kind of hash a string probably is,
using its prefix, length and character set. It does not crack anything and makes
no network requests.

## Quick start

Needs Python 3.10+.

```bash
git clone https://github.com/YOUR_USERNAME/hash-identifier.git
cd hash-identifier
python -m pip install .
hashid 5f4dcc3b5aa765d61d8327deb882cf99
```

On macOS or Linux, use `python3`. If pip says the environment is
"externally managed", use one of the options below.

| Method | Command |
| --- | --- |
| pipx (no clone) | `pipx install git+https://github.com/YOUR_USERNAME/hash-identifier.git` |
| uv (no install) | `uvx --from git+https://github.com/YOUR_USERNAME/hash-identifier.git hashid '<hash>'` |
| Docker | `docker build -t hashid .` then `docker run --rm hashid '<hash>'` |
| Dev setup (macOS, Linux, WSL) | `./install.sh` then `just run -- '<hash>'` |

## Usage

```bash
hashid '$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQNQy.uK4Of2T7G'   # bcrypt
hashid --top 2 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

Use single quotes in macOS, Linux and PowerShell. In Windows `cmd`, use double quotes.

The exit code is `0` when something was identified and `1` when nothing was.

The results are guesses from shape alone. For example, MD5 and NTLM both
produce 32 hex characters and cannot be told apart.

> The command is called `hashid`, the same as another tool on PyPI. Install in an
> isolated environment (pipx, uv or a venv) if you use both.

## Development

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
mypy hash_identifier.py
```

## Learn

Start with [learn/00-OVERVIEW.md](learn/00-OVERVIEW.md). Extension ideas are in
[learn/04-CHALLENGES.md](learn/04-CHALLENGES.md).

## Credits and license

Based on the Hash Identifier project from
[CarterPerez-dev/Cybersecurity-Projects](https://github.com/CarterPerez-dev/Cybersecurity-Projects)
by AngelaMos. Licensed under [AGPL-3.0](LICENSE); see [NOTICE](NOTICE).

Only analyze hashes you are authorized to handle.

#cd hash_identifier
##cd hash_identifier
 python -m pip install rich 
#dir
#python hash_identifier.py '---- '
#python -m venv .venv
#.venv\Scripts\python -m pip install .
#Running with hashid > .venv|Scripts\hashid 'give hash in Double quotes'