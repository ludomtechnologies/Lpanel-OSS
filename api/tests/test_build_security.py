import hashlib
import json
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from zipfile import ZipFile

import pytest


def test_git_ignores_a_dangling_cargo_target_symlink(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[2]
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True)
    shutil.copyfile(root / ".gitignore", tmp_path / ".gitignore")
    agent = tmp_path / "agent"
    agent.mkdir()
    (agent / "target").symlink_to(
        tmp_path / "missing-build-cache", target_is_directory=True
    )
    subprocess.run(
        ["git", "check-ignore", "--quiet", "agent/target"], cwd=tmp_path, check=True
    )


@pytest.mark.parametrize("command", ["sync", "build"])
@pytest.mark.parametrize(
    "attack", ["changed_backend", "unhashed_backend", "unhashed_transitive"]
)
def test_untrusted_build_dependencies_do_not_execute(
    tmp_path: Path, command: str, attack: str
) -> None:
    config = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())
    index = tmp_path / "index"
    index.mkdir()
    marker = tmp_path / "backend-executed"

    def wheel(name: str, version: str, requirements: str = "") -> Path:
        stem = f"{name}-{version}"
        target = index / f"{stem}-py3-none-any.whl"
        with ZipFile(target, "w") as archive:
            archive.writestr(
                f"{stem}.dist-info/METADATA",
                f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n{requirements}",
            )
            archive.writestr(
                f"{stem}.dist-info/WHEEL",
                "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
            )
            archive.writestr(f"{stem}.dist-info/RECORD", "")
            archive.writestr(
                f"{name}/__init__.py",
                f"from pathlib import Path\nPath({str(marker)!r}).touch()\n",
            )
        return target

    backend = wheel("hatchling", "1.33.0", "Requires-Dist: packaging==26.4\n")
    wheel("packaging", "26.4")
    uv_settings = config["tool"]["uv"]
    constraints = uv_settings["build-constraint-dependencies"]
    for constraint in constraints:
        name = constraint["requirement"].split("==")[0]
        if attack == "unhashed_backend" and name == "hatchling":
            constraint.pop("hashes")
        elif attack == "unhashed_transitive":
            if name == "hatchling":
                constraint["hashes"] = [
                    f"sha256:{hashlib.sha256(backend.read_bytes()).hexdigest()}"
                ]
            elif name == "packaging":
                constraint.pop("hashes")

    # Use the real project policy against a local index containing hostile wheels.
    lines = [
        '[project]\nname = "lpanel"\nversion = "0.0.1"\nrequires-python = ">=3.12"',
        "[build-system]",
        f"requires = {json.dumps(config['build-system']['requires'])}",
        f"build-backend = {json.dumps(config['build-system']['build-backend'])}",
        "[tool.uv]",
        f"required-version = {json.dumps(uv_settings['required-version'])}",
        f"require-build-hashes = {str(uv_settings['require-build-hashes']).lower()}",
        "build-constraint-dependencies = [",
    ]
    for constraint in constraints:
        if "hashes" not in constraint:
            lines.append(f"{json.dumps(constraint['requirement'])},")
            continue
        fields = ", ".join(
            f"{key} = {json.dumps(value)}" for key, value in constraint.items()
        )
        lines.append(f"{{ {fields} }},")
    lines.append("]")
    (tmp_path / "pyproject.toml").write_text("\n".join(lines))
    uv = shutil.which("uv")
    assert uv is not None, "uv is required to verify the build supply chain"
    result = subprocess.run(
        [
            uv,
            command,
            "--no-cache",
            "--no-index",
            "--find-links",
            str(index),
            "--python",
            sys.executable,
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode != 0
    expected = (
        "Hash mismatch"
        if attack == "changed_backend"
        else "no trusted hash was provided"
    )
    assert expected in result.stderr, result.stderr
    assert not marker.exists(), "Untrusted build dependency code executed"
