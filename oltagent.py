#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
oltagent — лёгкий агент для GPON OLT-стика VOLT (EtherType 0x88B6).

Назначение: стоять в L2-сегменте рядом со стиком и отдавать по HTTP ровно то,
что нужно центральному oltman. Без веб-интерфейса, без истории и графиков,
только стандартная библиотека Python 3 — один файл, минимум места.

Запуск:
    python3 oltagent.py /etc/oltagent.json
    (или переменная окружения AGENT_CONF)

Конфиг:
{
  "listen": "0.0.0.0",
  "port": 8199,
  "timeout": 1.0,
  "allow_write": false,
  "auth": {"user": "admin", "password": "..."},
  "olts": [{"name": "OLT-1", "mac": "AA:BB:CC:00:11:22", "iface": "eth0"}]
}

HTTP API (Basic auth, как у oltman):
    GET  /api/health
    GET  /api/status
    GET  /api/read?olt=<имя>&page=0&reg=3&idx=255
    POST /api/command {"olt","command_id","target","operation","data_hex","confirm"}
    POST /api/onu/action {"olt","idx","action":"activate|deactivate"}
"""

import base64
import json
import math
import os
import secrets
import socket
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

ETH_TYPE = 0x88B6
MAGIC = bytes.fromhex('b958d63a')
CMD_READ = 0x00
CMD_RESP = 0x01
CMD_SET = 0x02
CMD_SET_RESP = 0x03
REQ_DATA_LEN = 38

OFFLINE_REASONS = {
    0: 'не применимо', 1: 'dying gasp (пропало питание)',
    2: 'нет сигнала (LOS)', 3: 'потеря кадра (LOF)',
    4: 'потеря PLOAM', 5: 'ошибка авторизации',
    6: 'деактивирована', 7: 'ошибка OMCI', 8: 'ошибка ranging',
}

CONF_PATH = '/etc/oltagent.json'


def save_conf(conf, path=None):
    """Сохранить конфиг с резервной копией и правами 600."""
    path = path or CONF_PATH
    try:
        if os.path.exists(path):
            bak = '%s.bak_%s' % (path, time.strftime('%Y%m%d_%H%M%S'))
            with open(path, 'rb') as src, open(bak, 'wb') as dst:
                dst.write(src.read())
            os.chmod(bak, 0o600)
        tmp = path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(conf, f, ensure_ascii=False, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        return True
    except Exception as e:  # noqa: BLE001
        log('не удалось сохранить конфиг: %s' % e)
        return False


def log(msg):
    print(time.strftime('%Y-%m-%d %H:%M:%S'), msg, flush=True)


def iface_mac(iface):
    with open('/sys/class/net/%s/address' % iface) as f:
        return bytes.fromhex(f.read().strip().replace(':', ''))


def mac_str(b):
    return ':'.join('%02x' % c for c in b)


class Olt:
    """Минимальный L2-клиент протокола VOLT."""

    def __init__(self, name, mac_hex, iface, timeout=1.0):
        self.name = name
        self.olt_mac = bytes.fromhex(mac_hex.replace(':', ''))
        self.iface = iface
        self.timeout = timeout
        self.src_mac = iface_mac(iface)
        self.seq = 0
        self.lock = threading.Lock()

    def request(self, page, reg, idx=0xFF, data=b'', cmd=CMD_READ,
                timeout=None, retries=2):
        timeout = timeout or self.timeout
        with self.lock:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_TYPE))
            s.bind((self.iface, 0))
            s.settimeout(0.2)
            try:
                for _ in range(retries + 1):
                    self.seq = (self.seq + 1) & 0xFFFF
                    seq = self.seq
                    total = 12 + len(data)
                    pl = MAGIC + struct.pack('!HH', seq, total)
                    pl += bytes([cmd, page, reg, idx]) + data
                    pl += b'\x00' * max(0, REQ_DATA_LEN - len(data))
                    s.send(self.olt_mac + self.src_mac + struct.pack('!H', ETH_TYPE) + pl)
                    deadline = time.time() + timeout
                    while time.time() < deadline:
                        try:
                            pkt = s.recv(4096)
                        except socket.timeout:
                            continue
                        if len(pkt) < 26:
                            continue
                        if struct.unpack_from('!H', pkt, 12)[0] != ETH_TYPE:
                            continue
                        if pkt[6:12] != self.olt_mac:
                            continue
                        rpl = pkt[14:]
                        if rpl[:4] != MAGIC:
                            continue
                        rseq, rlen = struct.unpack_from('!HH', rpl, 4)
                        if rseq != seq:
                            continue
                        rdata = rpl[12:12 + max(0, rlen - 12)]
                        return rpl[8], rdata
            finally:
                s.close()
        return None, None

    def read(self, page, reg, idx=0xFF):
        cmd, data = self.request(page, reg, idx)
        return data if cmd == CMD_RESP else None

    @staticmethod
    def discover(iface, rounds=3, wait=0.8):
        """Найти все OLT в сегменте: broadcast-запрос читает версию (p00 r00).

        В одном VLAN может быть несколько OLT — ответят все, у каждого свой MAC.
        """
        src = iface_mac(iface)
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_TYPE))
        s.bind((iface, 0))
        s.settimeout(0.2)
        found = {}
        try:
            for _ in range(rounds):
                seq = secrets.randbelow(65536)
                payload = MAGIC + struct.pack('!HH', seq, 12)
                payload += bytes([CMD_READ, 0x00, 0x00, 0xFF])
                payload += b'\x00' * REQ_DATA_LEN
                s.send(b'\xff' * 6 + src + struct.pack('!H', ETH_TYPE) + payload)
                deadline = time.time() + wait
                while time.time() < deadline:
                    try:
                        pkt = s.recv(4096)
                    except socket.timeout:
                        continue
                    if len(pkt) < 26:
                        continue
                    if struct.unpack_from('!H', pkt, 12)[0] != ETH_TYPE:
                        continue
                    rpl = pkt[14:]
                    if rpl[:4] != MAGIC:
                        continue
                    rseq, rlen = struct.unpack_from('!HH', rpl, 4)
                    if rseq != seq:
                        continue
                    mac = pkt[6:12]
                    data = rpl[12:12 + max(0, rlen - 12)]
                    found[mac] = data.decode('ascii', 'replace').rstrip('\x00')
        finally:
            s.close()
        out = []
        for mac, ver in found.items():
            item = {'mac': mac_str(mac), 'version': ver}
            probe = Olt('probe', mac_str(mac), iface, timeout=1.0)
            sn = probe.read(0x00, 0x08)
            if sn:
                item['serial'] = sn.hex()
            out.append(item)
        return out

    @staticmethod
    def _xadc(raw):
        # Температура чипа: код внутреннего датчика XADC.
        return round(raw * 503.975 / 4096.0 - 273.15, 2)

    def status(self):
        st = {'online': False, 'error': None, 'name': self.name}
        try:
            ver = self.read(0x00, 0x00)
            if ver is None:
                st['error'] = 'нет ответа'
                return st
            st['online'] = True
            st['version'] = ver.decode('ascii', 'replace').rstrip('\x00')

            sn = self.read(0x00, 0x08)
            st['serial'] = sn.hex() if sn else None

            up = self.read(0x00, 0x01)
            st['uptime_raw'] = int.from_bytes(up, 'big') if up else None

            t = self.read(0x00, 0x03)
            st['temperature'] = self._xadc(int.from_bytes(t, 'big')) if t else None
            tm = self.read(0x00, 0x04)
            st['temp_max'] = self._xadc(int.from_bytes(tm, 'big')) if tm else None

            sp = self.read(0x00, 0x0F)
            st['uplink_mbps'] = (int.from_bytes(sp[:2], 'little')
                                 if sp and len(sp) >= 2 else None)

            mx = self.read(0x01, 0x18)
            st['max_onu'] = mx[0] if mx else None
            fw = self.read(0x01, 0x19)
            st['fw_major'] = fw[0] if fw else None

            cnt = self.read(0x02, 0x00)
            st['onu_count'] = cnt[0] if cnt else None

            onus = []
            for idx in range(32):
                state = self.read(0x02, 0x01, idx)
                if not state or state[0] == 0:
                    continue
                sval = state[0]
                info = self.read(0x02, 0x06, idx) or b''
                vendor = info[:4].decode('ascii', 'replace').rstrip('\x00') if len(info) >= 4 else ''
                oid = info[4:8].hex() if len(info) >= 8 else ''
                onu = {'idx': idx, 'state': sval, 'vendor': vendor, 'id': oid}

                _c, loid = self.request(0x02, 0x08, idx, timeout=0.5, retries=0)
                if loid:
                    txt = loid.split(b'\x00', 1)[0].decode('ascii', 'replace').strip()
                    if txt:
                        onu['loid'] = txt
                _c, offr = self.request(0x02, 0x0D, idx, timeout=0.5, retries=0)
                if offr:
                    onu['offline_reason'] = OFFLINE_REASONS.get(offr[0], 'код %d' % offr[0])

                d7 = self.read(0x02, 0x07, idx)
                if d7 and len(d7) == 4:
                    onu['distance_m'] = round(int.from_bytes(d7, 'big') * 0.001048576, 2)

                d0f = self.read(0x02, 0x0F, idx)
                if d0f and len(d0f) >= 4:
                    rx = int.from_bytes(d0f[0:2], 'big')
                    tx = int.from_bytes(d0f[2:4], 'big')
                    if rx:
                        onu['rx_dbm'] = round(10 * math.log10(rx / 512 / 1000), 2)
                    if tx:
                        onu['tx_dbm'] = round(10 * math.log10(tx / 10000), 2)
                onus.append(onu)
            st['onus'] = onus
        except Exception as e:  # noqa: BLE001
            st['online'] = False
            st['error'] = str(e)
        st['ts'] = time.time()
        st['mac'] = mac_str(self.olt_mac)
        st['iface'] = self.iface
        return st

    def command(self, command_id, target=0xFF, operation='get', data=b'', timeout=2.0):
        page = (command_id >> 8) & 0xFF
        reg = command_id & 0xFF
        opcode = CMD_SET if operation == 'set' else CMD_READ
        t0 = time.time()
        rcmd, rdata = self.request(page, reg, target, data=data, cmd=opcode,
                                   timeout=timeout, retries=0)
        ok = (rcmd == CMD_SET_RESP) if operation == 'set' else (rcmd == CMD_RESP)
        return {'ok': ok, 'cmd': rcmd,
                'hex': rdata.hex() if rdata is not None else None,
                'elapsed_ms': int((time.time() - t0) * 1000),
                'page': page, 'reg': reg}

    def onu_action(self, action, idx):
        reg = {'deactivate': 0x09, 'activate': 0x0E}.get(action)
        if reg is None:
            return False, 'неизвестное действие'
        cmd, data = self.request(0x02, reg, idx, data=b'', cmd=CMD_SET)
        if cmd != CMD_SET_RESP:
            return False, 'нет подтверждения'
        return data == b'\x01', data.hex()


class Handler(BaseHTTPRequestHandler):
    conf = {}
    olts = {}

    def _auth(self):
        a = self.conf.get('auth', {})
        h = self.headers.get('Authorization', '')
        if not h.startswith('Basic '):
            return False
        try:
            u, p = base64.b64decode(h[6:]).decode().split(':', 1)
        except Exception:  # noqa: BLE001
            return False
        return u == a.get('user', 'admin') and p == a.get('password', '')

    def _send(self, code, body):
        if isinstance(body, str):
            body = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def _deny(self):
        self.send_response(401)
        self.send_header('WWW-Authenticate', 'Basic realm="oltagent"')
        self.end_headers()

    def do_GET(self):  # noqa: N802
        if not self._auth():
            return self._deny()
        u = urlparse(self.path)
        if u.path == '/api/health':
            self._send(200, json.dumps({'ok': True, 'ts': time.time()}))
            return
        if u.path == '/api/status':
            out = {name: olt.status() for name, olt in self.olts.items()}
            self._send(200, json.dumps({'olts': out}, ensure_ascii=False))
            return
        if u.path == '/api/discover':
            q = parse_qs(u.query)
            iface = q.get('iface', [None])[0]
            if not iface:
                self._send(400, json.dumps({'error': 'нужен iface'}, ensure_ascii=False))
                return
            try:
                found = Olt.discover(iface)
                self._send(200, json.dumps({'found': found}, ensure_ascii=False))
            except Exception as e:  # noqa: BLE001
                self._send(500, json.dumps({'error': str(e)}, ensure_ascii=False))
            return
        if u.path == '/api/olts':
            items = [{'name': n, 'mac': mac_str(o.olt_mac), 'iface': o.iface}
                     for n, o in self.olts.items()]
            self._send(200, json.dumps({'olts': items}, ensure_ascii=False))
            return
        if u.path == '/api/read':
            q = parse_qs(u.query)
            try:
                name = q.get('olt', [None])[0]
                page = int(q.get('page', ['0'])[0], 0)
                reg = int(q.get('reg', ['0'])[0], 0)
                idx = int(q.get('idx', ['255'])[0], 0)
            except ValueError:
                self._send(400, json.dumps({'error': 'bad params'}))
                return
            olt = self.olts.get(name)
            if olt is None:
                self._send(404, json.dumps({'error': 'olt not found'}))
                return
            cmd, data = olt.request(page, reg, idx)
            self._send(200, json.dumps({'cmd': cmd,
                                        'hex': data.hex() if data is not None else None}))
            return
        self._send(404, json.dumps({'error': 'not found'}))

    def do_POST(self):  # noqa: N802
        if not self._auth():
            return self._deny()
        u = urlparse(self.path)
        if u.path not in ('/api/command', '/api/onu/action', '/api/olts'):
            self._send(404, json.dumps({'error': 'not found'}))
            return
        try:
            n = int(self.headers.get('Content-Length', '0'))
            req = json.loads(self.rfile.read(n) or b'{}')
        except Exception:  # noqa: BLE001
            self._send(400, json.dumps({'error': 'bad json'}))
            return
        if u.path == '/api/olts':
            name = (req.get('name') or '').strip()
            mac = (req.get('mac') or '').strip()
            iface = (req.get('iface') or '').strip()
            if not name or not mac or not iface:
                self._send(400, json.dumps({'error': 'нужны name, mac, iface'},
                                           ensure_ascii=False))
                return
            olts = [dict(x) for x in self.conf.get('olts', []) if x.get('name') != name]
            olts.append({'name': name, 'mac': mac, 'iface': iface})
            self.conf['olts'] = olts
            if not save_conf(self.conf, CONF_PATH):
                self._send(500, json.dumps({'error': 'не удалось сохранить конфиг'},
                                           ensure_ascii=False))
                return
            self.olts[name] = Olt(name, mac, iface, timeout=float(self.conf.get('timeout', 1.0)))
            log('OLT добавлен: %s (%s) на %s' % (name, mac, iface))
            self._send(200, json.dumps({'ok': True}, ensure_ascii=False))
            return
        name = req.get('olt')
        olt = self.olts.get(name)
        if olt is None and len(self.olts) == 1:
            name, olt = next(iter(self.olts.items()))
        if olt is None:
            self._send(404, json.dumps({'error': 'olt not found'}))
            return

        if u.path == '/api/onu/action':
            idx = req.get('idx')
            if not isinstance(idx, int) or not 0 <= idx <= 31:
                self._send(400, json.dumps({'error': 'bad idx'}))
                return
            if not self.conf.get('allow_write', False):
                self._send(403, json.dumps({'error': 'запись запрещена (allow_write=false)'},
                                           ensure_ascii=False))
                return
            ok, info = olt.onu_action(req.get('action'), idx)
            self._send(200, json.dumps({'ok': ok, 'info': info}))
            return

        try:
            cid = int(req.get('command_id'))
            target = int(req.get('target', 255))
            data = bytes.fromhex(req.get('data_hex') or '')
        except (TypeError, ValueError):
            self._send(400, json.dumps({'error': 'bad command params'}))
            return
        op = req.get('operation', 'get')
        if op not in ('get', 'set'):
            self._send(400, json.dumps({'error': 'operation must be get|set'}))
            return
        if op == 'set':
            if not self.conf.get('allow_write', False):
                self._send(403, json.dumps({'error': 'запись запрещена (allow_write=false)'},
                                           ensure_ascii=False))
                return
            if req.get('confirm') is not True:
                self._send(400, json.dumps({'error': 'нужен confirm: true'},
                                           ensure_ascii=False))
                return
        self._send(200, json.dumps(olt.command(cid, target, op, data), ensure_ascii=False))

    def do_DELETE(self):  # noqa: N802
        if not self._auth():
            return self._deny()
        u = urlparse(self.path)
        if u.path != '/api/olts':
            self._send(404, json.dumps({'error': 'not found'}))
            return
        name = parse_qs(u.query).get('name', [None])[0]
        if not name:
            self._send(400, json.dumps({'error': 'нужен name'}, ensure_ascii=False))
            return
        olts = [dict(x) for x in self.conf.get('olts', []) if x.get('name') != name]
        self.conf['olts'] = olts
        if not save_conf(self.conf, CONF_PATH):
            self._send(500, json.dumps({'error': 'не удалось сохранить конфиг'},
                                       ensure_ascii=False))
            return
        self.olts.pop(name, None)
        log('OLT удалён: %s' % name)
        self._send(200, json.dumps({'ok': True}, ensure_ascii=False))

    def log_message(self, fmt, *args):  # тихо, только в stdout сервиса
        log('%s %s' % (self.address_string(), fmt % args))


def main():
    global CONF_PATH
    path = (sys.argv[1] if len(sys.argv) > 1
            else os.environ.get('AGENT_CONF', '/etc/oltagent.json'))
    CONF_PATH = path
    with open(path, encoding='utf-8') as f:
        conf = json.load(f)
    Handler.conf = conf
    Handler.olts = {}
    timeout = float(conf.get('timeout', 1.0))
    for o in conf.get('olts', []):
        Handler.olts[o['name']] = Olt(o['name'], o['mac'], o['iface'], timeout=timeout)
    host = conf.get('listen', '0.0.0.0')
    port = int(conf.get('port', 8199))
    log('oltagent слушает %s:%d, OLT: %s, allow_write=%s' % (
        host, port, ', '.join(Handler.olts) or 'нет', bool(conf.get('allow_write'))))
    ThreadingHTTPServer((host, port), Handler).serve_forever()


if __name__ == '__main__':
    main()
