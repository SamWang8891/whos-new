import pytest

import monitor

OUI_SAMPLE = """\
OUI/MA-L                                                    Organization

A0-AD-9F   (hex)\t\tASUSTek COMPUTER INC.
A0AD9F     (base 16)\t\tASUSTek COMPUTER INC.
\t\t\t\t15,Li-Te Rd., Peitou, Taipei 112, Taiwan

00-1A-0B   (hex)\t\tBona Technology, Inc.
"""


@pytest.fixture(autouse=True)
def oui_file(tmp_path, monkeypatch):
    """A list on disk, and a download address that fails unless a test sets one."""
    path = tmp_path / 'oui.txt'
    path.write_text(OUI_SAMPLE)
    monkeypatch.setattr(monitor, 'OUI_FILES', [path, tmp_path / 'other.txt'])
    monkeypatch.setattr(monitor, 'OUI_URL', (tmp_path / 'nowhere').as_uri(), raising=False)
    monkeypatch.setattr(monitor, '_brands', {}, raising=False)
    return path


@pytest.mark.parametrize('mac, brand', [
    ('a0:ad:9f:21:33:e1', 'ASUSTek COMPUTER INC.'),
    ('a0-ad-9f-21-33-e1', 'ASUSTek COMPUTER INC.'),   # Windows style
    ('0:1a:b:1:2:3', 'Bona Technology, Inc.'),        # macOS drops leading zeros
    ('00:00:01:00:00:00', '—'),                       # not in the list
    ('da:12:34:56:78:9a', '(private MAC)'),           # randomised, e.g. phones
    ('—', '—'),
])
def test_brand(mac, brand):
    monitor.load_brands()
    assert monitor.get_brand(mac) == brand


ASUS = 'a0:ad:9f:21:33:e1'


def test_missing_list_is_downloaded_and_kept(oui_file, tmp_path, monkeypatch):
    oui_file.unlink()
    served = tmp_path / 'served.txt'
    served.write_text(  # Wireshark's format
        '# comment\n'
        'A0:AD:9F         \tASUSTekCOMPU\tASUSTek COMPUTER INC.\n'
        '00:55:DA:00/28   \tShinkoTechno\tShinko Technos co.,ltd.\n'
    )
    monkeypatch.setattr(monitor, 'OUI_URL', served.as_uri())
    monitor.load_brands()
    assert monitor.get_brand(ASUS) == 'ASUSTek COMPUTER INC.'
    assert oui_file.read_bytes() == served.read_bytes()


def test_no_download_when_any_list_exists(oui_file, tmp_path, monkeypatch):
    oui_file.rename(tmp_path / 'other.txt')
    monitor.load_brands()
    assert monitor.get_brand(ASUS) == 'ASUSTek COMPUTER INC.'
    assert not oui_file.exists()


def test_offline_leaves_brand_blank(oui_file, capsys):
    oui_file.unlink()
    monitor.load_brands()
    assert monitor.get_brand(ASUS) == '—'
    assert 'brand' in capsys.readouterr().err.lower()


def test_error_page_is_not_saved_as_the_list(oui_file, tmp_path, monkeypatch):
    oui_file.unlink()
    page = tmp_path / 'page.html'
    page.write_text('<html>Please log in to the Wi-Fi</html>')
    monkeypatch.setattr(monitor, 'OUI_URL', page.as_uri())
    monitor.load_brands()
    assert not oui_file.exists()
