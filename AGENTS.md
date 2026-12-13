# AGENTS.md

Python 3.13 vulnerability-assessment orchestrator. It wraps about 210 external security tools, can enrich findings with an LLM, can run optional Pydantic AI agents, and writes reports in Markdown, HTML, JSON and PDF. `README.md` is the full user reference; `docs/multi-agent.md` covers the agent layer.

## Safety rule (read first)

**Never run real scanning tools, PoCs or agents on the host, and never point them at anything outside the lab targets.** Real execution happens only inside the BlackArch Docker image, which sets `VS_IN_CONTAINER=1`. `PocRunner` and `vuln_scanner/agents/guards.py` refuse to execute without that variable. Do not weaken, bypass or mock away these guards, the scope or denylist checks, or secret scrubbing (`agents/scrub.py`). Unit tests must stay host-safe: mock subprocess calls and feed canned tool output to the parsers.

## Setup / lint / test (same as CI, `.github/workflows/ci.yml`)

```bash
uv sync --group dev              # creates .venv from uv.lock
uv run ruff check .              # must pass (rules E,F,W,I; line length 120, E501 ignored)
uv run ruff format <files you touched>   # see note below
uv run pytest -q                 # about 460 tests, a few seconds, no network or tools needed
uv run pytest tests/test_tool_parsers.py -q -k nuclei   # run a subset
uv run vuln-scanner --list-tools # host-safe smoke test of registry and plugins
```

- `ruff format --check .` is advisory in CI because about 50 files predate the formatter. Format only the files you change, and don't reformat the whole repo in an unrelated change.
- Pre-commit (`.pre-commit-config.yaml`) runs ruff check with `--fix`, ruff format, whitespace/EOF fixers and check-yaml.
- `tests/check_binaries.py` and `tests/check_invocations.py` are **not** pytest tests. They are meant to run inside the image, for example `docker run --rm <image> uv run python tests/check_invocations.py --tool nmap`.
- Docker: CI only runs hadolint on the `Dockerfile` (error threshold). The image is about 30 GB, so build it only when needed, with `./scanner.sh --build --shell` or `docker compose -f docker-compose.scanner.yaml build`. `./poc.sh` starts DefectDojo, the vulnerable targets and a scan, end to end.

## Layout

- `main.py`: CLI entry point (`vuln-scanner = "main:main"`). The flow is config → plugins → scope → orchestrator → LLM → PoC → agents → reports → DefectDojo.
- `vuln_scanner/config/`: `models.py` defines the pydantic `AppConfig`. `loader.py` merges TOML < `VS_*` env vars < CLI, and `build_arg_parser()` lives there too.
- `vuln_scanner/tools/`: one module per tool. `abstract.py` holds `AbstractTool`, `enums.py` the enums, `models.py` the models (`Finding`, `ScanInput`, `ScanResult`), and `__init__.py` holds `TOOL_REGISTRY`.
- `vuln_scanner/orchestrator.py`: type-gated parallel execution plus the asset-chaining scheduler. Related modules are `assets.py`, `pipeline.py`, `port_router.py`, `scope.py` and `progress.py`.
- `vuln_scanner/llm/`: 4-pass analyzer. `poc/` contains the generator (host-safe) and the runner (container-only). `reports/` has one reporter per format. `defectdojo/` is the REST client.
- `vuln_scanner/agents/`: agent layer (runner, supervisor, blackboard, tasks, roles, sandbox, audit, verifier). Prompts live in `agents/templates/**/*.jinja`, loaded via `templating.py`.
- `plugins/`: drop-in tool plugins, auto-discovered (see `plugins/example_plugin.py.disabled`).
- `tests/test_*.py`: pytest, using plain classes and functions.

## Adding or changing a tool

1. Create `vuln_scanner/tools/<name>.py` with a subclass of `AbstractTool`. Set `name`, `category` and `binary`, a narrow `applicable_targets`, `produces`/`consumes` if it takes part in chaining, and implement `build_command()` and `parse_output()`. Tools that write to a file use `OUTPUT_FILE_SENTINEL` and `_run_with_tempfile()`.
2. Import the class and register it in `TOOL_REGISTRY` in `vuln_scanner/tools/__init__.py`. The key is the CLI name, for example `"enum4linux-ng"`.
3. Install the binary in `Dockerfile`.
4. Add parser tests with sample output in `tests/test_tool_parsers.py` or a dedicated test file.
5. Document the tool in the README `## Tools` table and in `docs/supported-tools/<category>.md`.

## Conventions

- Use Pydantic models with `Field(description=...)` instead of inline comments and long parameter lists. Keep models in `models.py`, separate from logic, and put behaviour on the models as methods.
- Use enums and named module-level constants instead of magic strings and numbers. Spell names out in full (`match`, not `m`; `work_dir`, not `wd`).
- Put prompt and report text in Jinja templates, not Python string literals.
- Use full type hints in modern syntax (`str | None`, `frozenset[...]`), and `logging` rather than `print`, except in CLI output.
- A new config option must be added in every place it can be set: `config/models.py`, the env/CLI mapping in `config/loader.py`, `config.example.toml`, `.env.example` (if it has an env var) and the README.
- Commits follow Conventional Commits (`feat:`, `fix(docker):`, `refactor(agents):`, ...). `release.yml` derives the semver bump from them on every push to `main`: `feat` gives minor, `!`/BREAKING gives major, anything else gives patch. It also bumps `pyproject.toml`/`uv.lock` and creates the tag. Don't commit `chore(release):` yourself.
- Manage dependencies with `uv add` / `uv add --group dev`, and commit `uv.lock` along with them.
- Never commit `config.toml`, `.env` (both contain secrets and are gitignored) or anything under `reports/`.
