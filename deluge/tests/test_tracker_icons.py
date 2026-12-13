#
# This file is part of Deluge and is licensed under GNU General Public License 3.0, or later, with
# the additional special exception to link portions of this program with the OpenSSL library.
# See LICENSE for more details.
#
import os.path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from twisted.python.failure import Failure
from twisted.web.error import Error as WebError

import deluge.component as component
import deluge.ui.tracker_icons
from deluge.conftest import BaseTestCase
from deluge.ui.tracker_icons import TrackerIcon, TrackerIcons

from . import common

common.disable_new_release_check()


@pytest.mark.internet
class TestTrackerIcons(BaseTestCase):
    def set_up(self):
        # Disable resizing with Pillow for consistency.
        self.patch(deluge.ui.tracker_icons, 'Image', None)
        self.icons = TrackerIcons()

    def tear_down(self):
        return component.shutdown()

    @pytest.mark.flaky(reruns=3, reruns_delay=2)
    async def test_get_deluge_png(self, mock_mkstemp):
        # Deluge has a png favicon link
        icon = TrackerIcon(common.get_test_data_file('deluge.png'))
        result = await self.icons.fetch('deluge-torrent.org')
        assert result == icon
        assert not os.path.isfile(mock_mkstemp[1])

    async def test_get_google_ico(self):
        # Google doesn't have any icon links
        # So instead we'll grab its favicon.ico
        icon = TrackerIcon(common.get_test_data_file('google.ico'))
        result = await self.icons.fetch('www.google.com')
        assert result == icon

    async def test_get_google_ico_hebrew(self):
        """Test that Google.co.il page is read as UTF-8"""
        icon = TrackerIcon(common.get_test_data_file('google.ico'))
        result = await self.icons.fetch('www.google.co.il')
        assert result == icon

    async def test_get_google_ico_with_redirect(self):
        # google.com redirects to www.google.com
        icon = TrackerIcon(common.get_test_data_file('google.ico'))
        result = await self.icons.fetch('google.com')
        assert result == icon

    @pytest.mark.skip(reason='Site removed favicon, new SNI test will be needed')
    async def test_get_seo_svg_with_sni(self):
        # seo using certificates with SNI support only
        icon = TrackerIcon(common.get_test_data_file('seo.svg'))
        result = await self.icons.fetch('www.seo.com')
        assert result == icon

    async def test_get_empty_string_tracker(self):
        result = await self.icons.fetch('')
        assert result is None

    async def test_invalid_host(self, mock_mkstemp):
        """Test that TrackerIcon can handle invalid hostname"""
        result = await self.icons.fetch('deluge.example.com')
        assert not result
        assert not os.path.isfile(mock_mkstemp[1])


@pytest.mark.parametrize(
    ('status', 'retried'), [(404, True), (403, True), (500, False)]
)
def test_download_icon_fail_tries_next_icon(status, retried):
    """A 404 or 403 for one icon moves on to the next icon; other errors give no icon."""
    icons = SimpleNamespace(
        download_icon=Mock(return_value='next'), icons={None: 'no icon'}
    )
    remaining = [('http://example.com/b.png', 'image/png')]
    failure = Failure(WebError(status))

    result = TrackerIcons.on_download_icon_fail(
        icons, failure, 'example.com', remaining
    )

    if retried:
        assert result == 'next'
        icons.download_icon.assert_called_once_with(remaining, 'example.com')
    else:
        assert result == 'no icon'
        icons.download_icon.assert_not_called()
