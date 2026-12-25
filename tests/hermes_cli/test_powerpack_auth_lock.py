import errno
import os

import pytest

from hermes_cli.auth_store_paths import open_lock_file, store_lock_path


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="POSIX no-follow open")
def test_lock_rejects_symlink_without_modifying_destination(tmp_path):
    destination = tmp_path / "destination"
    destination.write_text("unchanged", encoding="utf-8")
    lock = tmp_path / "auth.lock"
    lock.symlink_to(destination)
    with pytest.raises(OSError) as exc:
        open_lock_file(lock, "a+")
    assert exc.value.errno == errno.ELOOP
    assert destination.read_text(encoding="utf-8") == "unchanged"


@pytest.mark.skipif(os.name != "posix", reason="POSIX modes and symlinks")
def test_auth_alias_uses_one_private_lock(tmp_path):
    shared = tmp_path / "shared.json"
    alias = tmp_path / "auth.json"
    alias.symlink_to(shared)
    with open_lock_file(store_lock_path(alias), "a+"):
        assert store_lock_path(shared).stat().st_mode & 0o777 == 0o600
