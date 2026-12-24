from pathlib import Path

import pytest
from pydantic import ValidationError

from secauto.settings import Settings

LAB = Path(__file__).parents[1] / "config" / "lab.yaml"


def test_the_lab_config_loads():
    settings = Settings.load(LAB)
    assert settings.vms == {"victim": "10.30.0.101"}
    assert not str(settings.state_dir).startswith("~")


def test_a_misspelled_setting_is_an_error(tmp_path):
    path = tmp_path / "bad.yaml"
    path.write_text(LAB.read_text().replace("protected:", "protectd:"))
    with pytest.raises(ValidationError):
        Settings.load(path)


def test_simulated_targets_must_not_be_protected(tmp_path):
    path = tmp_path / "bad.yaml"
    path.write_text(LAB.read_text().replace("vms: [victim]", "vms: [lab-vm]"))
    with pytest.raises(ValidationError, match="protected"):
        Settings.load(path)
