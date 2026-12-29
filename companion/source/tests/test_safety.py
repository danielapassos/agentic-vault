import pytest

from creator_access.safety import check_settings, flag_names, private_key_file
from creator_access.state import Stop


@pytest.mark.parametrize(
    "name",
    [
        "IG_2FA_CODE",
        "TIKTOK_OTP",
        "THREADS_TOTP_SECRET",
        "login_code",
        "BACKUP_CODES",
        "INSTAGRAM_RECOVERY_CODE",
        "MFA_SEED",
        "social-verification-code",
        "one_time_password",
        "AUTHENTICATOR_SETUP_KEY",
    ],
)
def test_warn(name):
    assert flag_names([name])


def test_normal():
    assert not flag_names(
        [
            "OPENAI_API_KEY",
            "INSTAGRAM_APP_SECRET",
            "CREATOR_TOKEN_KEY",
            "OTP_ENABLED",
            "PATH",
            "LANG",
            "MFA_REQUIRED",
            "THREADS_APP_ID",
        ]
    )


def test_only_names():
    class Keys(dict):
        def __getitem__(self, key):
            pytest.fail("Values must not be fetched")

    assert flag_names(Keys(TOTP_CODE=None))


def test_unknown_file_entries_rejected(tmp_path):
    path = tmp_path / "local"
    path.write_text("OPENAI_API_KEY=example\nIG_2FA_SECRET=sentinel_text\n")
    path.chmod(0o600)
    with pytest.raises(Stop) as err:
        private_key_file(path)
    assert "sentinel_text" not in str(err.value)


def test_no_values_in_message(monkeypatch):
    monkeypatch.setenv("THREADS_TOTP_SEED", "sentinel_text")
    with pytest.raises(Stop) as err:
        check_settings()
    assert "sentinel_text" not in str(err.value)


def test_reject_live_without_printing(monkeypatch, capsys):
    from creator_access.cli import main

    monkeypatch.setattr(
        "creator_access.cli.client_from_env", lambda: pytest.fail("Provider accessed")
    )
    monkeypatch.setattr("sys.argv", ["ca", "--live", "round"])
    monkeypatch.setenv("TIKTOK_RECOVERY_CODES", "fictional")
    assert main() == 1
    assert "fictional" not in capsys.readouterr().err
