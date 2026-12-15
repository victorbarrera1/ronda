import sys
from importlib import resources

import yaml

from ronda.config import load

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib


def text(name):
    return resources.files("ronda").joinpath("templates", name).read_text(encoding="utf-8")


def test_workflow_template_is_valid_yaml():
    flow = yaml.safe_load(text("ronda.yml"))
    steps = flow["jobs"]["round"]["steps"]
    runs = " ".join(step.get("run", "") for step in steps)
    assert "ronda run --explain" in runs and "gh issue create" in runs
    assert flow["permissions"] == {"contents": "write", "issues": "write"}
    # The dashboard describes weaknesses: it is kept as a private download, never published to Pages.
    assert "deploy-pages" not in text("ronda.yml")


def test_config_template_loads(tmp_path):
    path = tmp_path / "ronda.toml"
    path.write_text(text("ronda.toml"), encoding="utf-8")
    tomllib.loads(path.read_text(encoding="utf-8"))
    config = load(path)
    assert [s.name for s in config.sites] == ["Example"]
    assert not config.llm.enabled
