import socket
import subprocess
import time
import tkinter as tk
from unittest.mock import patch

import pytest

import monitor


def _done(stdout, returncode=0):
    return subprocess.CompletedProcess([], returncode, stdout=stdout, stderr='')


# --- get_hostname ---

def test_name_cmd_linux_uses_avahi():
    with patch('monitor._SYSTEM', 'Linux'):
        assert monitor._build_name_cmd('10.0.0.1') == ['avahi-resolve', '-a', '10.0.0.1']


def test_name_cmd_macos_asks_host_directly():
    with patch('monitor._SYSTEM', 'Darwin'):
        cmd = monitor._build_name_cmd('10.0.0.1')
    assert cmd[0] == 'dig'
    assert cmd[-1] == '@10.0.0.1'


def test_hostname_from_avahi_output():
    with patch('monitor.subprocess.run', return_value=_done('10.0.0.1\tnas.local\n')):
        assert monitor.get_hostname('10.0.0.1') == 'nas.local'


def test_hostname_from_dig_output_after_a_retry():
    out = ';; communications error to 10.0.0.1#5353: timed out\nnas.local.\n'
    with patch('monitor.subprocess.run', return_value=_done(out)):
        assert monitor.get_hostname('10.0.0.1') == 'nas.local'


def test_hostname_dig_timeout_text_is_not_a_name():
    with patch('monitor.subprocess.run', return_value=_done(';; no servers could be reached\n', 9)), \
         patch('monitor.socket.gethostbyaddr', side_effect=socket.herror):
        assert monitor.get_hostname('10.0.0.1') == '—'


@pytest.mark.parametrize('failure', [FileNotFoundError(), subprocess.TimeoutExpired('x', 1)])
def test_hostname_falls_back_to_dns(failure):
    with patch('monitor.subprocess.run', side_effect=failure), \
         patch('monitor.socket.gethostbyaddr', return_value=('ldap.example.org', [], [])):
        assert monitor.get_hostname('10.0.0.1') == 'ldap.example.org'


# --- Hosts table ---

@pytest.fixture
def app(monkeypatch):
    monkeypatch.setattr(monitor, 'load_brands', lambda: None, raising=False)  # no network
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip('no display')
    root.withdraw()
    yield monitor.MonitorApp(root)
    root.destroy()


def _hostname_cell(app, ip):
    return app._tree.set(ip, 'hostname')


def test_hosts_table_shows_hostname_and_keeps_it(app):
    ip = '10.0.0.1'
    app._tree.insert('', 'end', iid=ip)
    online = {'ip': ip, 'alive': True, 'mac': 'aa:bb:cc:dd:ee:ff'}
    with patch('monitor.get_hostname', return_value='nas.local') as lookup:
        app._queue.put(online)
        deadline = time.time() + 5
        while _hostname_cell(app, ip) != 'nas.local' and time.time() < deadline:
            app._poll()
            time.sleep(0.01)
        assert _hostname_cell(app, ip) == 'nas.local'

        app._queue.put(online)  # next sweep, still online
        app._poll()
        assert _hostname_cell(app, ip) == 'nas.local'
        assert app._tree.set(ip, 'mac') == 'aa:bb:cc:dd:ee:ff'
        assert app._tree.set(ip, 'brand') == '(private MAC)'
        assert lookup.call_count == 1  # not looked up again every sweep


# --- Highlighting rows ---

def _click(widget, x, y):
    widget.event_generate('<Button-1>', x=x, y=y)
    widget.event_generate('<ButtonRelease-1>', x=x, y=y)
    widget.update()


@pytest.fixture
def shown_app(app):
    app.root.attributes('-alpha', 0.0)
    app.root.deiconify()
    app.root.update()
    yield app


def test_clicking_a_host_highlights_it_across_updates(shown_app):
    app, ip = shown_app, '10.0.0.1'
    app._tree.insert('', 'end', iid=ip, values=(ip,))
    app.root.update()
    x, y, _, h = app._tree.bbox(ip)
    _click(app._tree, x + 5, y + h // 2)
    assert app._tree.selection() == (ip,)

    app._queue.put({'ip': ip, 'alive': False, 'mac': '—'})
    app._poll()
    assert app._tree.selection() == (ip,)


def test_clicking_an_event_highlights_its_whole_line(shown_app):
    app = shown_app
    for n in (1, 2):
        app._append_log({'time': '12:00:00', 'ip': f'10.0.0.{n}', 'status': 'OFFLINE', 'mac': '—'})
    app.root.update()
    x, y, _, h = app._log.bbox('1.3')
    _click(app._log, x + 1, y + h // 2)
    assert app._log.get('sel.first', 'sel.last') == app._log.get('1.0', '2.0')


def test_new_events_do_not_scroll_away_from_what_is_being_read(shown_app):
    app = shown_app
    event = {'time': '12:00:00', 'ip': '10.0.0.1', 'status': 'OFFLINE', 'mac': '—'}
    for _ in range(30):
        app._append_log(event)
    assert app._log.yview()[1] == 1.0  # follows new events by default
    app._log.yview_moveto(0)
    app._append_log(event)
    assert app._log.yview()[0] == 0.0


# --- Input boxes ---

@pytest.mark.skipif(monitor._SYSTEM == 'Darwin', reason='macOS uses Cmd+A')
@pytest.mark.parametrize('widget_class', ['TEntry', 'TSpinbox'])
def test_ctrl_a_selects_all(shown_app, widget_class):
    bar = shown_app.root.winfo_children()[0]
    box = next(w for w in bar.winfo_children() if w.winfo_class() == widget_class)
    box.focus_force()
    box.update()
    box.selection_clear()
    box.event_generate('<Control-a>')
    box.update()
    assert box.selection_present()
    assert (box.index('sel.first'), box.index('sel.last')) == (0, len(box.get()))


@pytest.mark.parametrize('key', ['<Return>', '<KP_Enter>'])
def test_enter_in_ip_range_starts_and_stops(shown_app, monkeypatch, key):
    app = shown_app
    monkeypatch.setattr(app, '_sweep_loop', lambda ips: None)  # no real pings
    bar = app.root.winfo_children()[0]
    box = next(w for w in bar.winfo_children() if w.winfo_class() == 'TEntry')
    box.focus_force()
    box.update()
    box.event_generate(key)
    box.update()
    assert app._btn_text.get() == 'Stop'
    box.event_generate(key)
    box.update()
    assert app._btn_text.get() == 'Start'
