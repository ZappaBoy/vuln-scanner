"""Store configuration: TOML < env < CLI, and --no-store precedence."""

from argparse import Namespace
from pathlib import Path

from vuln_scanner.config.loader import build_arg_parser, load_config


def _args(**kwargs) -> Namespace:
    base = build_arg_parser().parse_args([])
    for key, value in kwargs.items():
        setattr(base, key, value)
    return base


def test_store_defaults(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    config = load_config(_args())
    assert config.store.enabled is True
    assert Path(config.store.path) == Path("./reports/vuln-scanner.db")
    assert config.store.keep_artifacts is True


def test_store_toml(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    cfg = tmp_path / "config.toml"
    cfg.write_text('[store]\nenabled = false\npath = "state/runs.db"\nkeep_artifacts = false\n')
    config = load_config(_args(config=str(cfg)))
    assert config.store.enabled is False
    assert Path(config.store.path) == Path("state/runs.db")
    assert config.store.keep_artifacts is False


def test_store_env(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VS_STORE_ENABLED", "false")
    monkeypatch.setenv("VS_STORE_PATH", str(tmp_path / "env.db"))
    config = load_config(_args())
    assert config.store.enabled is False
    assert Path(config.store.path) == tmp_path / "env.db"


def test_cli_db_overrides_path(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    config = load_config(_args(db=str(tmp_path / "cli.db")))
    assert Path(config.store.path) == tmp_path / "cli.db"


def test_no_store_wins_over_db(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    config = load_config(_args(db=str(tmp_path / "cli.db"), no_store=True))
    assert config.store.enabled is False
    assert Path(config.store.path) == tmp_path / "cli.db"
