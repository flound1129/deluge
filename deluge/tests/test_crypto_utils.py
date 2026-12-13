#
# This file is part of Deluge and is licensed under GNU General Public License 3.0, or later, with
# the additional special exception to link portions of this program with the OpenSSL library.
# See LICENSE for more details.
#

import os
import stat

import pytest

from deluge import crypto_utils
from deluge.common import windows_check


def test_generate_ssl_keys(config_dir):
    ssl_dir = config_dir / 'ssl'
    ssl_dir.mkdir(parents=True)
    pkey = ssl_dir / 'daemon.pkey'
    pkey.write_text('old')
    os.chmod(pkey, 0o644)

    crypto_utils.check_ssl_keys()

    cert = ssl_dir / 'daemon.cert'
    assert crypto_utils.get_context_factory(str(cert), str(pkey))
    if not windows_check():
        for path in (cert, pkey):
            assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


@pytest.mark.skipif(windows_check(), reason='POSIX file modes')
def test_generate_ssl_keys_ignores_umask(config_dir):
    (config_dir / 'ssl').mkdir(parents=True)
    old_umask = os.umask(0o000)
    try:
        crypto_utils.generate_ssl_keys()
    finally:
        os.umask(old_umask)
    for name in ('daemon.pkey', 'daemon.cert'):
        assert stat.S_IMODE(os.stat(config_dir / 'ssl' / name).st_mode) == 0o600


@pytest.mark.skipif(windows_check(), reason='POSIX symlinks')
def test_generate_ssl_keys_replaces_symlink(config_dir, tmp_path):
    """A symlink at daemon.pkey is replaced; the key is not written through it."""
    ssl_dir = config_dir / 'ssl'
    ssl_dir.mkdir(parents=True)
    target = tmp_path / 'target'
    target.write_text('unrelated\n')
    target.chmod(0o644)
    pkey = ssl_dir / 'daemon.pkey'
    os.symlink(target, pkey)

    crypto_utils.generate_ssl_keys()

    assert target.read_text() == 'unrelated\n'
    assert stat.S_IMODE(target.stat().st_mode) == 0o644
    assert not os.path.islink(pkey)
    assert stat.S_IMODE(os.stat(pkey).st_mode) == 0o600
