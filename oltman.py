#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
oltman — веб-приложение для мониторинга GPON OLT-стика LINK-XUNXING VOLT-32 (HT-VOLT32).

Протокол управления — собственный, поверх "сырого" Ethernet (EtherType 0x88b6),
поэтому сервер с этим приложением должен находиться в том же L2-сегменте, что и OLT.
Доступ к веб-интерфейсу — обычный HTTP, из любой точки сети.

Формат кадра 0x88b6 (payload после EtherType):
    0..3   b9 58 d6 3a        константа
    4..5   seq                16-битный счётчик транзакции
    6..7   длина              = 12 + len(data)
    8      команда            0x00 запрос, 0x01 ответ
    9      page
    10     reg
    11     idx               (0xff — без индекса)
    12..   данные
"""

import json
import math
import os
import socket
import struct
import threading
import time
import secrets
import base64
import urllib.request
import urllib.error
import urllib.parse
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# ----------------------------------------------------------------------------
# Константы протокола
# ----------------------------------------------------------------------------
ETH_TYPE = 0x88B6
MAGIC = bytes.fromhex('b958d63a')
CMD_READ = 0x00
CMD_RESP = 0x01
REQ_DATA_LEN = 38          # запрос всегда 50 байт (12 заголовок + 38 данных)
CONF_PATH = os.environ.get('OLTMAN_CONF', '/etc/oltman/oltman.json')

# Причина последнего ухода ONU в offline (p02 r0d, 1 байт).
# Соответствие кодов взято из реверса zh-volt (EnumOnuOfflineReason).
OFFLINE_REASONS = {
    0: 'не применимо',
    1: 'dying gasp (пропало питание)',
    2: 'нет сигнала (LOS)',
    3: 'потеря кадра (LOF)',
    4: 'потеря PLOAM',
    5: 'ошибка авторизации',
    6: 'деактивирована',
    7: 'ошибка OMCI',
    8: 'ошибка ranging',
}

# Полный каталог команд VOLT (из реверса zh-volt, 83 команды).
# Формат: (wire_id, имя, категория, описание, риск).
COMMANDS = [
    (0x0000, 'OltVersion', 'system', 'OLT firmware version', 'ReadOnly'),
    (0x0001, 'OltUpTime', 'system', 'OLT uptime counter', 'ReadOnly'),
    (0x0002, 'LedSwitch', 'system', 'OLT LED control', 'Configuration'),
    (0x0003, 'OltTemperature', 'system', 'Current OLT temperature', 'ReadOnly'),
    (0x0004, 'OltTemperatureMax', 'system', 'Maximum OLT temperature', 'ReadOnly'),
    (0x0005, 'OltIntVoltage', 'system', 'Internal supply voltage', 'ReadOnly'),
    (0x0006, 'OltAuxVoltage', 'system', 'Auxiliary supply voltage', 'ReadOnly'),
    (0x0007, 'ResetLedEnable', 'system', 'Reset LED enable state', 'Configuration'),
    (0x0008, 'FpgaDna', 'system', 'FPGA unique DNA', 'ReadOnly'),
    (0x0009, 'FlashRead', 'firmware', 'Read flash memory', 'ReadOnly'),
    (0x000a, 'FlashErase', 'firmware', 'Erase flash sector', 'Firmware'),
    (0x000b, 'FlashWrite', 'firmware', 'Write flash data', 'Firmware'),
    (0x000c, 'FlashErase64K', 'firmware', 'Erase 64 KiB flash block', 'Firmware'),
    (0x000d, 'FlashProtect', 'firmware', 'Change flash protection', 'Firmware'),
    (0x000e, 'FlashWrite1K', 'firmware', 'Write 1 KiB flash block', 'Firmware'),
    (0x000f, 'UplinkSpeed', 'system', 'Uplink speed', 'ReadOnly'),
    (0x0010, 'LoginStat', 'authentication', 'Authentication status', 'ReadOnly'),
    (0x0011, 'OltPassword', 'authentication', 'Verify OLT password', 'Configuration'),
    (0x0012, 'OltLogout', 'authentication', 'Log out current session', 'Configuration'),
    (0x0013, 'ChangePassword', 'authentication', 'Change OLT password', 'Configuration'),
    (0x0014, 'ChangePasswordRet', 'authentication', 'Password-change result', 'ReadOnly'),
    (0x0015, 'ResetPassword', 'authentication', 'Reset password', 'ServiceDisruption'),
    (0xf123, 'Reboot', 'system', 'Reboot OLT', 'ServiceDisruption'),
    (0x0100, 'OpticalTxEnable', 'optical', 'OLT optical transmitter enable', 'Configuration'),
    (0x0101, 'OpticalVoltage', 'optical', 'OLT optical module voltage', 'ReadOnly'),
    (0x0102, 'OpticalCurrent', 'optical', 'OLT laser bias current', 'ReadOnly'),
    (0x0103, 'OpticalPower', 'optical', 'OLT TX/RX optical power', 'ReadOnly'),
    (0x0104, 'OpticalTemperature', 'optical', 'OLT optical module temperature', 'ReadOnly'),
    (0x0105, 'BroadcastTxCnt', 'counters', 'Broadcast TX counter', 'ReadOnly'),
    (0x0106, 'BroadcastRxCnt', 'counters', 'Broadcast RX counter', 'ReadOnly'),
    (0x0107, 'MulticastTxCnt', 'counters', 'Multicast TX counter', 'ReadOnly'),
    (0x0108, 'MulticastRxCnt', 'counters', 'Multicast RX counter', 'ReadOnly'),
    (0x0109, 'UnicastTxCnt', 'counters', 'Unicast TX counter', 'ReadOnly'),
    (0x010a, 'UnicastRxCnt', 'counters', 'Unicast RX counter', 'ReadOnly'),
    (0x010b, 'LoidAuthSwitch', 'authentication', 'LOID authentication switch', 'Configuration'),
    (0x010c, 'AuthLoid', 'authentication', 'Authentication LOID', 'Configuration'),
    (0x010d, 'AuthPassword', 'authentication', 'Authentication password', 'Configuration'),
    (0x010e, 'RogueOnuDetectSwitch', 'onu_config', 'Rogue ONU detection switch', 'Configuration'),
    (0x010f, 'DiscoverOnuSwitch', 'onu_config', 'ONU auto-discovery switch', 'Configuration'),
    (0x0110, 'OpticalModuleIIC', 'diagnostic', 'Raw optical-module I2C access', 'Diagnostic'),
    (0x0111, 'PeriodicalOptical', 'diagnostic', 'Periodic optical mode', 'Configuration'),
    (0x0112, 'PeriodicalOpticalOnPeriod', 'diagnostic', 'Periodic optical on interval', 'Configuration'),
    (0x0113, 'PeriodicalOpticalOffPeriod', 'diagnostic', 'Periodic optical off interval', 'Configuration'),
    (0x0114, 'Prbs23Enable', 'diagnostic', 'PRBS23 generator', 'Diagnostic'),
    (0x0115, 'Prbs23ErrorCnt', 'diagnostic', 'PRBS23 error count', 'ReadOnly'),
    (0x0116, 'OpticalSD', 'optical', 'Optical signal-detect threshold', 'Configuration'),
    (0x0117, 'Ux3326Reset', 'optical', 'Reset UX3326 transceiver', 'ServiceDisruption'),
    (0x0118, 'MaxONU', 'onu', 'Maximum supported ONU count', 'ReadOnly'),
    (0x0119, 'OmciMode', 'omci', 'OMCI mode', 'Configuration'),
    (0x011a, 'P2PSwitch', 'system', 'Point-to-point mode', 'Configuration'),
    (0x011b, 'EthAnSwitch', 'system', 'Ethernet auto-negotiation', 'Configuration'),
    (0x011c, 'CoverOffline', 'onu_config', 'Cover-offline behavior', 'Configuration'),
    (0x0200, 'OnuOnlineNumber', 'onu', 'Number of online ONUs', 'ReadOnly'),
    (0x0201, 'OnuStatus', 'onu', 'ONU state', 'ReadOnly'),
    (0x0202, 'OnuUpTime', 'onu', 'ONU registration timestamp/uptime', 'ReadOnly'),
    (0x0203, 'OnuDownTime', 'onu', 'ONU offline timestamp', 'ReadOnly'),
    (0x0204, 'OnuTxPower', 'onu_optical', 'ONU upstream TX power', 'ReadOnly'),
    (0x0205, 'OnuRxPower', 'onu_optical', 'OLT receive power from ONU', 'ReadOnly'),
    (0x0206, 'OnuGponSn', 'onu', 'ONU GPON serial number', 'ReadOnly'),
    (0x0207, 'OnuRangeTime', 'onu', 'ONU ranging time/distance', 'ReadOnly'),
    (0x0208, 'OnuLoid', 'onu', 'ONU LOID', 'ReadOnly'),
    (0x0209, 'DeactivateOnu', 'onu_control', 'Deactivate ONU', 'ServiceDisruption'),
    (0x020a, 'OnuPassword', 'onu', 'ONU authentication password', 'Configuration'),
    (0x020b, 'DisableSN', 'onu_control', 'Disable ONU serial number', 'ServiceDisruption'),
    (0x020c, 'OnuResponseTime', 'onu', 'ONU response time', 'ReadOnly'),
    (0x020d, 'OnuLastOfflineReason', 'onu', 'Last offline reason', 'ReadOnly'),
    (0x020e, 'ActivateOnu', 'onu_control', 'Activate ONU', 'ServiceDisruption'),
    (0x020f, 'OnuOpticalInfo', 'onu_optical', 'ONU DOM/DDM block', 'ReadOnly'),
    (0x0210, 'OnuOpticalInfoUpdate', 'onu_optical', 'Refresh ONU optical cache', 'Diagnostic'),
    (0x0300, 'OnuStatusChange', 'events', 'ONU state-change notification', 'ReadOnly'),
    (0x0301, 'RogueOnuDetected', 'events', 'Rogue ONU notification', 'ReadOnly'),
    (0x0302, 'DiscoverOnuGponSn', 'events', 'Discovered ONU serial notification', 'ReadOnly'),
    (0x0900, 'OmciErrorCnt', 'diagnostic', 'OMCI error counter', 'ReadOnly'),
    (0x0901, 'ResetPonRx', 'diagnostic', 'Reset PON receiver', 'ServiceDisruption'),
    (0x0902, 'BWmapLoopMax', 'diagnostic', 'BWmap loop maximum', 'Configuration'),
    (0x0903, 'BurstResetOffset', 'diagnostic', 'Burst reset offset', 'Configuration'),
    (0x0905, 'FanPwnWidth', 'system', 'Fan PWM width', 'Configuration'),
    (0x0906, 'BipErrorCnt', 'counters', 'BIP error counter', 'ReadOnly'),
    (0x0907, 'MacTabelAddCnt', 'counters', 'MAC table add counter', 'ReadOnly'),
    (0x0908, 'MacTabelAgingCnt', 'counters', 'MAC table aging counter', 'ReadOnly'),
    (0x0909, 'PwmCnt', 'diagnostic', 'PWM counter', 'ReadOnly'),
    (0x090a, 'PwmWidth', 'diagnostic', 'PWM width', 'Configuration'),
    (0x1000, 'OmciPackage', 'omci', 'Raw OMCI message passthrough', 'Diagnostic'),
]
COMMAND_BY_ID = {c[0]: c for c in COMMANDS}

# Русские подписи к каталогу (отдельно от wire-данных, чтобы не ломать логику риска).
CAT_RU = {
    'system': 'система',
    'authentication': 'авторизация',
    'optical': 'оптика',
    'counters': 'счётчики',
    'onu': 'ONU',
    'onu_optical': 'оптика ONU',
    'onu_control': 'управление ONU',
    'onu_config': 'настройка ONU',
    'events': 'события',
    'diagnostic': 'диагностика',
    'firmware': 'прошивка',
    'omci': 'OMCI',
}
RISK_RU = {
    'ReadOnly': 'чтение',
    'Configuration': 'настройка',
    'ServiceDisruption': 'простой',
    'Firmware': 'прошивка',
    'Diagnostic': 'диагностика',
}
DESC_RU = {
    0x0000: 'Версия прошивки OLT',
    0x0001: 'Счётчик аптайма OLT',
    0x0002: 'Управление светодиодом OLT',
    0x0003: 'Текущая температура чипа',
    0x0004: 'Максимальная зарегистрированная температура',
    0x0005: 'Внутреннее напряжение питания',
    0x0006: 'Вспомогательное напряжение питания',
    0x0007: 'Сброс состояния светодиода',
    0x0008: 'Уникальный DNA FPGA',
    0x0009: 'Чтение флеш-памяти',
    0x000a: 'Стирание сектора флеш-памяти',
    0x000b: 'Запись данных во флеш-память',
    0x000c: 'Стирание блока 64 КиБ',
    0x000d: 'Изменение защиты флеш-памяти',
    0x000e: 'Запись блока 1 КиБ',
    0x000f: 'Скорость аплинка',
    0x0010: 'Статус авторизации',
    0x0011: 'Проверка пароля OLT',
    0x0012: 'Выход из сессии',
    0x0013: 'Смена пароля OLT',
    0x0014: 'Результат смены пароля',
    0x0015: 'Сброс пароля',
    0xf123: 'Перезагрузка OLT',
    0x0100: 'Включение оптического передатчика',
    0x0101: 'Напряжение оптического модуля',
    0x0102: 'Ток смещения лазера',
    0x0103: 'Оптическая мощность TX/RX',
    0x0104: 'Температура оптического модуля',
    0x0105: 'Счётчик broadcast TX',
    0x0106: 'Счётчик broadcast RX',
    0x0107: 'Счётчик multicast TX',
    0x0108: 'Счётчик multicast RX',
    0x0109: 'Счётчик unicast TX',
    0x010a: 'Счётчик unicast RX',
    0x010b: 'Переключатель LOID-авторизации',
    0x010c: 'LOID для авторизации',
    0x010d: 'Пароль для авторизации',
    0x010e: 'Обнаружение rogue-ONU',
    0x010f: 'Автообнаружение ONU',
    0x0110: 'Прямой доступ к I2C оптического модуля',
    0x0111: 'Периодический опрос оптики',
    0x0112: 'Интервал включения периодического опроса',
    0x0113: 'Интервал выключения периодического опроса',
    0x0114: 'Генератор PRBS23',
    0x0115: 'Счётчик ошибок PRBS23',
    0x0116: 'Порог оптического signal-detect',
    0x0117: 'Сброс трансивера UX3326',
    0x0118: 'Максимальное число ONU',
    0x0119: 'Режим OMCI',
    0x011a: 'Режим точка-точка',
    0x011b: 'Автосогласование Ethernet',
    0x011c: 'Поведение при offline',
    0x0200: 'Число онлайн-ONU',
    0x0201: 'Состояние ONU',
    0x0202: 'Время регистрации ONU',
    0x0203: 'Время последнего offline',
    0x0204: 'Мощность TX ONU (upstream)',
    0x0205: 'Мощность приёма OLT от ONU',
    0x0206: 'GPON SN ONU',
    0x0207: 'Время/дистанция ranging',
    0x0208: 'LOID ONU',
    0x0209: 'Деактивировать ONU',
    0x020a: 'Пароль авторизации ONU',
    0x020b: 'Отключить SN ONU',
    0x020c: 'Время отклика ONU',
    0x020d: 'Причина последнего offline',
    0x020e: 'Активировать ONU',
    0x020f: 'Блок DOM/DDM ONU',
    0x0210: 'Обновить кэш оптики ONU',
    0x0300: 'Уведомление о смене состояния ONU',
    0x0301: 'Уведомление о rogue-ONU',
    0x0302: 'Уведомление об обнаруженной ONU',
    0x0900: 'Счётчик ошибок OMCI',
    0x0901: 'Сброс приёмника PON',
    0x0902: 'Максимум цикла BWmap',
    0x0903: 'Смещение burst reset',
    0x0905: 'ШИМ вентилятора',
    0x0906: 'Счётчик ошибок BIP',
    0x0907: 'Счётчик добавлений в MAC-таблицу',
    0x0908: 'Счётчик старения MAC-таблицы',
    0x0909: 'Счётчик ШИМ',
    0x090a: 'Ширина ШИМ',
    0x1000: 'Прямая передача OMCI-сообщения',
}

# Тип ввода для команд, которые что-то меняют: bool (вкл/выкл), int (число),
# text (строка -> ASCII), hex (сырые байты). Для ReadOnly не используется.
INPUT_TYPE = {
    0x0002: 'bool',   # LedSwitch
    0x0007: 'bool',   # ResetLedEnable
    0x0100: 'bool',   # OpticalTxEnable
    0x010b: 'bool',   # LoidAuthSwitch
    0x010e: 'bool',   # RogueOnuDetectSwitch
    0x010f: 'bool',   # DiscoverOnuSwitch
    0x0111: 'bool',   # PeriodicalOptical
    0x0114: 'bool',   # Prbs23Enable
    0x0119: 'bool',   # OmciMode
    0x011a: 'bool',   # P2PSwitch
    0x011b: 'bool',   # EthAnSwitch
    0x0112: 'int',    # PeriodicalOpticalOnPeriod
    0x0113: 'int',    # PeriodicalOpticalOffPeriod
    0x0116: 'int',    # OpticalSD
    0x0902: 'int',    # BWmapLoopMax
    0x0903: 'int',    # BurstResetOffset
    0x0905: 'int',    # FanPwnWidth
    0x090a: 'int',    # PwmWidth
    0x0011: 'text',   # OltPassword
    0x0013: 'text',   # ChangePassword
    0x010c: 'text',   # AuthLoid
    0x010d: 'text',   # AuthPassword
    0x020a: 'text',   # OnuPassword
}


def log(msg):
    print(time.strftime('%Y-%m-%d %H:%M:%S'), msg, flush=True)


def save_conf(conf):
    """Сохранить конфиг с резервной копией и правами 600."""
    try:
        if os.path.exists(CONF_PATH):
            bak = '%s.bak_%s' % (CONF_PATH, time.strftime('%Y%m%d_%H%M%S'))
            with open(CONF_PATH, 'rb') as src, open(bak, 'wb') as dst:
                dst.write(src.read())
            os.chmod(bak, 0o600)
        tmp = CONF_PATH + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(conf, f, ensure_ascii=False, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, CONF_PATH)
        return True
    except Exception as e:  # noqa: BLE001
        log('не удалось сохранить конфиг: %s' % e)
        return False


def iface_mac(iface):
    with open('/sys/class/net/%s/address' % iface) as f:
        return bytes.fromhex(f.read().strip().replace(':', ''))


def mac_str(b):
    return ':'.join('%02x' % c for c in b)


# ----------------------------------------------------------------------------
# L2-клиент протокола
# ----------------------------------------------------------------------------
class OltClient:
    def __init__(self, mac_hex, iface, timeout=1.0):
        self.olt_mac = bytes.fromhex(mac_hex.replace(':', ''))
        self.iface = iface
        self.timeout = timeout
        self.src_mac = iface_mac(iface)
        self.seq = 0
        self.lock = threading.Lock()

    def _open(self):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_TYPE))
        s.bind((self.iface, 0))
        s.settimeout(0.2)
        return s

    def request(self, page, reg, idx=0xFF, data=b'', cmd=CMD_READ, timeout=None, retries=2):
        """Один запрос/ответ. Возвращает (cmd, data) или (None, None)."""
        timeout = timeout or self.timeout
        with self.lock:
            s = self._open()
            try:
                for _ in range(retries + 1):
                    self.seq = (self.seq + 1) & 0xFFFF
                    seq = self.seq
                    total = 12 + len(data)
                    pl = MAGIC + struct.pack('!HH', seq, total) + bytes([cmd, page, reg, idx]) + data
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
                        rcmd, rpage, rreg, ridx = rpl[8], rpl[9], rpl[10], rpl[11]
                        rdata = rpl[12:12 + max(0, rlen - 12)]
                        return rcmd, rdata
            finally:
                s.close()
        return None, None

    # --- высокоуровневые чтения ---
    def read(self, page, reg, idx=0xFF):
        cmd, data = self.request(page, reg, idx)
        if cmd != CMD_RESP:
            return None
        return data

    @staticmethod
    def discover(iface, rounds=3, wait=0.8):
        """Найти все OLT в сегменте broadcast-запросом (чтение версии).

        В одном VLAN может быть несколько стиков — ответят все.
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
                    found[pkt[6:12]] = rpl[12:12 + max(0, rlen - 12)]
        finally:
            s.close()
        out = []
        for mac, data in found.items():
            item = {'mac': mac_str(mac),
                    'version': data.decode('ascii', 'replace').rstrip('\x00')}
            probe = OltClient(mac_str(mac), iface, timeout=1.0)
            sn = probe.read(0x00, 0x08)
            if sn:
                item['serial'] = sn.hex()
            out.append(item)
        return out

    # --- команды управления ONU (проверено на живом стике) ---
    # p02 r09 idx без данных — деактивировать ONU
    # p02 r0e idx без данных — активировать (перерегистрировать) ONU
    ONU_ACTIONS = {'deactivate': 0x09, 'activate': 0x0E}

    def onu_action(self, action, idx):
        reg = self.ONU_ACTIONS.get(action)
        if reg is None:
            return False, 'неизвестное действие'
        cmd, data = self.request(0x02, reg, idx, data=b'', cmd=0x02)
        if cmd != 0x03:
            return False, 'нет подтверждения'
        return data == b'\x01', data.hex()

    # --- универсальная команда из каталога (wire_id = page<<8 | reg) ---
    def command(self, command_id, target=0xFF, operation='get', data=b'', timeout=2.0):
        page = (command_id >> 8) & 0xFF
        reg = command_id & 0xFF
        opcode = 0x02 if operation == 'set' else 0x00
        t0 = time.time()
        rcmd, rdata = self.request(page, reg, target, data=data, cmd=opcode,
                                   timeout=timeout, retries=0)
        ok = (rcmd == 0x03) if operation == 'set' else (rcmd == CMD_RESP)
        return {
            'ok': ok,
            'cmd': rcmd,
            'hex': rdata.hex() if rdata is not None else None,
            'elapsed_ms': int((time.time() - t0) * 1000),
            'page': page,
            'reg': reg,
        }

    def status(self):
        st = {'online': False, 'error': None}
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

            # Карта регистров (проверено на живом стике, прошивка B.9.1):
            #   p00 r03 = текущая температура чипа (код внутреннего датчика XADC)
            #   p00 r04 = максимальная зарегистрированная температура (тот же код)
            #   p00 r05/r06 = внутреннее/вспомогательное напряжение (не отвечают)
            #
            # ВАЖНО: это не "raw / 100". UPG показывает 55.12/64.97, и сходится
            # только формула XADC: T = raw * 503.975 / 4096 - 273.15.
            # Проверка на максимуме: 2748 * 503.975 / 4096 - 273.15 = 64.97 °C.
            # Температура оптического модуля (DDM) — другой сенсор, по протоколу
            # 0x88B6 не отдаётся; на Cisco её видно как "show ... transceiver".
            def xadc(raw):
                return round(raw * 503.975 / 4096.0 - 273.15, 2)

            t = self.read(0x00, 0x03)
            st['temperature'] = xadc(int.from_bytes(t, 'big')) if t else None

            tmax = self.read(0x00, 0x04)
            st['temp_max'] = xadc(int.from_bytes(tmax, 'big')) if tmax else None

            vv = self.read(0x00, 0x05)
            st['voltage'] = round(int.from_bytes(vv, 'big') / 1000.0, 3) if vv else None

            mx = self.read(0x01, 0x18)
            st['max_onu'] = mx[0] if mx else None

            fwmaj = self.read(0x01, 0x19)
            st['fw_major'] = fwmaj[0] if fwmaj else None

            # Скорость аплинка: p00 r0f, uint16 little-endian (Мбит/с).
            # На B.8.8 регистр не отвечает, на B.9.1 отдаёт, например, 0x03e8 = 1000.
            sp = self.read(0x00, 0x0F)
            st['uplink_mbps'] = (int.from_bytes(sp[:2], 'little')
                                 if sp and len(sp) >= 2 else None)

            cnt = self.read(0x02, 0x00)
            st['onu_count'] = cnt[0] if cnt else None

            onus = []
            for idx in range(0, 32):
                state = self.read(0x02, 0x01, idx)
                if not state:
                    continue
                sval = state[0]
                if sval == 0:
                    continue
                info = self.read(0x02, 0x06, idx) or b''
                vendor = info[:4].decode('ascii', 'replace').rstrip('\x00') if len(info) >= 4 else ''
                oid = info[4:8].hex() if len(info) >= 8 else ''
                # Особенность прошивки: после широковещательной деактивации
                # (Set 0x0209 с idx=0xFF) стик начинает отдавать для ПУСТЫХ слотов
                # state=3 (LOS) вместо 0. Пустой слот определяем по нулевому
                # серийнику (у реальной ONU он всегда непустой) и отдаём ядру
                # state=0 — ровно как до деактивации. Тогда в биллинге слот снова
                # «Unused», и в него может сесть новая ONU (раньше такие слоты
                # показывались как offline, и слот считался занятым).
                # Флаг empty=1 — только для веб-интерфейса агента: пустые строки
                # там не рисуем, но в /api/status они уходят (нужны биллингу).
                if not vendor and oid in ('', '00000000'):
                    onus.append({'idx': idx, 'state': 0, 'empty': 1,
                                 'vendor': '', 'id': oid or '00000000'})
                    continue
                onu = {'idx': idx, 'state': sval, 'vendor': vendor, 'id': oid}
                # Доп. поля ONU. Читаем без повторов и с коротким таймаутом:
                # если прошивка их не поддерживает, опрос не должен тормозить.
                _c, loid = self.request(0x02, 0x08, idx, timeout=0.5, retries=0)
                if loid:
                    txt = loid.split(b'\x00', 1)[0].decode('ascii', 'replace').strip()
                    if txt:
                        onu['loid'] = txt
                _c, offr = self.request(0x02, 0x0D, idx, timeout=0.5, retries=0)
                if offr:
                    onu['offline_reason'] = OFFLINE_REASONS.get(offr[0], 'код %d' % offr[0])
                # Дистанция: p02 r07 (4 байта). Единица ≈ 1.048576 мм (требует калибровки).
                d7 = self.read(0x02, 0x07, idx)
                if d7 and len(d7) == 4:
                    raw = int.from_bytes(d7, 'big')
                    onu['dist_raw'] = raw
                    onu['distance_m'] = round(raw * 0.001048576, 2)
                # Сырые поля (смысл Tx/Rx пока не подтверждён)
                d5 = self.read(0x02, 0x05, idx)
                if d5:
                    onu['r05'] = d5.hex()
                d2 = self.read(0x02, 0x02, idx)
                if d2:
                    onu['r02'] = d2.hex()
                d0f = self.read(0x02, 0x0f, idx)
                if d0f:
                    onu['r0f'] = d0f.hex()
                    # r0f = [Rx_raw 2][Tx_raw 2][? 2][? 2][? 2]
                    # Масштабы подобраны по показаниям UPG (Tx 2.09 дБм, Rx -19.96 дБм):
                    #   Tx = 10*log10(raw/10000), Rx = 10*log10(raw/512/1000)
                    if len(d0f) >= 4:
                        f_rx = int.from_bytes(d0f[0:2], 'big')
                        f_tx = int.from_bytes(d0f[2:4], 'big')
                        if f_rx:
                            onu['rx_dbm'] = round(10 * math.log10(f_rx / 512 / 1000), 2)
                        if f_tx:
                            onu['tx_dbm'] = round(10 * math.log10(f_tx / 10000), 2)
                    # Температура ONU — последнее (5-е)
                    # слово блока r0f, смещение 8..9, signed 16-bit, единица 1/256 °C.
                    # Формула подтверждена по показаниям UPG на двух ONU:
                    #   9319/256 = 36.40 °C (HWTC), 10881/256 = 42.50 °C (SCOM).
                    # Слова 3 и 4 (смещения 4..7) пока не расшифрованы — отдаём как есть
                    # в r0f, чтобы не гадать.
                    if len(d0f) >= 10:
                        onu['temp_c'] = round(
                            int.from_bytes(d0f[8:10], 'big', signed=True) / 256.0, 2)
                onus.append(onu)
            st['onus'] = onus
        except Exception as e:  # noqa: BLE001
            st['online'] = False
            st['error'] = str(e)
        return st


# ----------------------------------------------------------------------------
# Опрос OLT в фоне
# ----------------------------------------------------------------------------
class Poller(threading.Thread):
    def __init__(self, conf):
        super().__init__(daemon=True)
        self.conf = conf
        self.interval = max(5, int(conf.get('poll_interval', 15)))
        self.data = {}
        self.lock = threading.Lock()
        self.events = {}
        self.hist = {}
        self.olt_hist = {}
        self.clients = {}
        # Удалённые агенты: список {name, url, user, password}.
        self.agents = list(conf.get('agents', []))
        # Маршруты команд: отображаемое имя OLT -> куда проксировать.
        self.remote = {}
        # Состояние агентов для UI.
        self.agent_state = {}
        for olt in conf.get('olts', []):
            self.clients[olt['name']] = OltClient(olt['mac'], olt['iface'],
                                                  timeout=float(conf.get('timeout', 1.0)))

    def _poll_one(self, name, cl):
        st = cl.status()
        st['ts'] = time.time()
        st['mac'] = mac_str(cl.olt_mac)
        st['iface'] = cl.iface
        with self.lock:
            prev = self.data.get(name)
            prev_states = {}
            if prev:
                for o in prev.get('onus', []):
                    prev_states[o['idx']] = o['state']
            ev = self.events.setdefault(name, deque(maxlen=200))
            hist = self.hist.setdefault(name, {})
            cur_states = {o['idx']: o['state'] for o in st.get('onus', [])}
            # ONU исчезла из списка (слот освободился)
            for idx, ps in prev_states.items():
                if idx not in cur_states:
                    ev.append({'ts': st['ts'], 'idx': idx, 'from': ps, 'to': 0})
                    log('ONU %s idx=%s: пропала (было %s)' % (name, idx, ps))
            # ONU появилась или сменила состояние
            for idx, sval in cur_states.items():
                ps = prev_states.get(idx)
                if ps != sval:
                    ev.append({'ts': st['ts'], 'idx': idx, 'from': ps if ps is not None else 0,
                               'to': sval})
                    log('ONU %s idx=%s: состояние %s -> %s' % (name, idx, ps, sval))
            for o in st.get('onus', []):
                idx = o['idx']
                # История уровня приёма (последние 720 замеров)
                rx = o.get('rx_dbm')
                if rx is not None:
                    h = hist.setdefault(idx, deque(maxlen=720))
                    h.append((st['ts'], rx))
                    vals = [v for _, v in h]
                    o['rx_min'] = round(min(vals), 2)
                    o['rx_max'] = round(max(vals), 2)
                    o['rx_avg'] = round(sum(vals) / len(vals), 2)
                    o['rx_samples'] = len(vals)
                    o['rx_hist'] = vals[-120:]
            # история температуры OLT (для графика); напряжение — если стик его отдаёт
            oh = self.olt_hist.setdefault(name, {'ts': deque(maxlen=720),
                                                 'temp': deque(maxlen=720),
                                                 'volt': deque(maxlen=720)})
            if st.get('temperature') is not None:
                oh['ts'].append(st['ts'])
                oh['temp'].append(st['temperature'])
            if st.get('voltage') is not None:
                oh['volt'].append(st['voltage'])
            st['chart'] = {'ts': list(oh['ts'])[-120:],
                           'temp': list(oh['temp'])[-120:],
                           'volt': list(oh['volt'])[-120:]}
            st['events'] = list(ev)[-10:]
            self.data[name] = st
        if not st['online']:
            log('OLT %s: нет ответа (%s)' % (name, st.get('error')))

    def refresh(self, name):
        """Внеочередной опрос одного OLT (после команды управления)."""
        # Если это удалённый OLT — перезапрашиваем его агента.
        r = self.remote.get(name)
        if r:
            for a in self.agents:
                if (a.get('name') or a.get('url')) == r['agent']:
                    threading.Thread(target=self._poll_agent, args=(a,), daemon=True).start()
                    return
        cl = self.clients.get(name)
        if cl:
            threading.Thread(target=self._poll_one, args=(name, cl), daemon=True).start()

    # --- удалённые агенты (другой L2-сегмент, доступ по HTTP) ---
    @staticmethod
    def _basic(user, password):
        raw = ('%s:%s' % (user or '', password or '')).encode()
        return 'Basic ' + base64.b64encode(raw).decode()

    @staticmethod
    def _http_json(url, method='GET', payload=None, user=None, password=None, timeout=8):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header('Authorization', Poller._basic(user, password))
        if data is not None:
            req.add_header('Content-Type', 'application/json')
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode() or '{}')

    def _poll_agent(self, agent):
        name = agent.get('name') or agent.get('url')
        url = (agent.get('url') or '').rstrip('/')
        user = agent.get('user')
        pwd = agent.get('password')
        try:
            data = self._http_json(url + '/api/status', user=user, password=pwd)
            olts = data.get('olts') or {}
            with self.lock:
                # Сначала убираем прежние записи этого агента.
                for key in [k for k, v in self.remote.items() if v['agent'] == name]:
                    self.remote.pop(key, None)
                    self.data.pop(key, None)
                for olt_name, st in olts.items():
                    key = name + ' / ' + olt_name
                    st = dict(st)
                    st['agent'] = name
                    st['agent_url'] = url
                    st['name'] = olt_name
                    self.remote[key] = {'agent': name, 'url': url, 'user': user,
                                        'password': pwd, 'olt': olt_name}
                    self.data[key] = st
                self.agent_state[name] = {'online': True, 'error': None, 'ts': time.time(),
                                          'olts': len(olts), 'url': url}
        except Exception as e:  # noqa: BLE001
            with self.lock:
                self.agent_state[name] = {'online': False, 'error': str(e), 'ts': time.time(),
                                          'olts': 0, 'url': url}
                for key in [k for k, v in self.remote.items() if v['agent'] == name]:
                    self.remote.pop(key, None)
                    self.data.pop(key, None)
            log('агент %s (%s): ошибка %s' % (name, url, e))

    def set_agents(self, agents):
        with self.lock:
            self.agents = list(agents)
            self.conf['agents'] = list(agents)
            # сбрасываем данные старых агентов
            for key in list(self.remote.keys()):
                self.data.pop(key, None)
            self.remote.clear()
            self.agent_state.clear()

    def agents_snapshot(self):
        with self.lock:
            return [{'name': a.get('name') or a.get('url'), 'url': a.get('url'),
                     'user': a.get('user'), 'state': self.agent_state.get(a.get('name') or a.get('url'))}
                    for a in self.agents]

    def run(self):
        while True:
            for name, cl in self.clients.items():
                self._poll_one(name, cl)
            for agent in list(self.agents):
                self._poll_agent(agent)
            time.sleep(self.interval)

    def snapshot(self):
        with self.lock:
            return dict(self.data)


# ----------------------------------------------------------------------------
# HTTP-сервер
# ----------------------------------------------------------------------------
PAGE = """<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>OLT-монитор</title>
<style>
 body{font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;background:radial-gradient(1200px 600px at 20% -10%, #223042 0%, #1b1f24 55%, #16191d 100%);color:#e6e6e6;margin:0;padding:24px}
 h1{font-size:20px;margin:0 0 16px;font-weight:600;letter-spacing:.01em}
 .tabs{display:flex;gap:8px;margin:0 0 16px;flex-wrap:wrap}
 .tab{background:#22282f;border:1px solid #333c46;color:#9aa7b4;padding:8px 16px;border-radius:9px;cursor:pointer;font-size:14px}
 .tab:hover{background:#2b333c;color:#dbe3ea}
 .tab.active{background:#2f3a45;color:#fff;border-color:#4a5a6a}
 .card{background:linear-gradient(180deg,#262d35,#22282f);border:1px solid #333c46;border-radius:12px;padding:18px;margin-bottom:16px;box-shadow:0 8px 24px rgba(0,0,0,.25)}
 .row{display:flex;flex-wrap:wrap;gap:24px}
 .kv{margin:4px 0}
 .k{color:#8b98a5;font-size:12px;text-transform:uppercase;letter-spacing:.03em}
 .v{font-size:18px;font-variant-numeric:tabular-nums}
 .ok{color:#4caf7d}.bad{color:#e05d5d}
 .pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;background:#22313a;color:#9fd3b8;border:1px solid #2f4a3e}
 .pill.bad{background:#3a2326;color:#f0a0a0;border-color:#5a2f34}
 .pill.warn{background:#3a3323;color:#f0d79a;border-color:#5a4d2f}
 table{border-collapse:collapse;width:100%;margin-top:8px}
 button{background:#2f3a45;color:#e6e6e6;border:1px solid #44515f;border-radius:6px;padding:3px 8px;cursor:pointer;font-size:12px}
 button:hover{background:#3a4753}
 th,td{text-align:left;padding:6px 10px;border-bottom:1px solid #333c46;font-size:14px}
 th{color:#8b98a5;font-weight:500}
 input{background:#1c2126;color:#e6e6e6;border:1px solid #44515f;border-radius:4px;padding:2px 6px;width:64px;font-size:13px}
 select{background:#1c2126;color:#e6e6e6;border:1px solid #44515f;border-radius:4px;padding:3px 6px;font-size:13px}
 .muted{color:#8b98a5;font-size:12px}
</style>
</head>
<body>
<h1>GPON OLT — управление</h1>
<div class="tabs">
 <button class="tab active" data-tab="olt" onclick="setTab('olt')">OLT</button>
 <button class="tab" data-tab="onu" onclick="setTab('onu')">ONU</button>
 <button class="tab" data-tab="cmds" onclick="setTab('cmds')">Команды</button>
 <button class="tab" data-tab="regs" onclick="setTab('regs')">Регистры</button>
 <button class="tab" data-tab="events" onclick="setTab('events')">События</button>
 <button class="tab" data-tab="agents" onclick="setTab('agents')">Агенты</button>
</div>
<div id="dyn">загрузка…</div>
<div id="pane-cmds" class="card" style="display:none">
 <h2 style="font-size:16px;margin:0 0 10px">Команды OLT <span class="muted" id="cmdsInfo"></span></h2>
 <div class="row" style="align-items:flex-end;gap:12px">
  <label class="muted">target (idx) <input id="ctarget" value="255"></label>
  <label class="muted">фильтр <input id="cfilter" value="" style="width:180px" oninput="renderCmds()"></label>
 </div>
 <div id="cmds" style="max-height:520px;overflow:auto;margin-top:10px"></div>
 <pre id="cout" class="muted" style="white-space:pre-wrap;margin:10px 0 0"></pre>
 <button onclick="toggleJson()" style="margin-top:8px">JSON</button>
 <pre id="coutJson" class="muted" style="display:none;white-space:pre-wrap;margin:8px 0 0"></pre>
</div>
<div id="pane-regs" class="card" style="display:none">
 <h2 style="font-size:16px;margin:0 0 10px">Чтение регистров <span class="muted">(только чтение)</span></h2>
 <div class="row" style="align-items:flex-end;gap:12px">
  <label class="muted">page <input id="rpage" value="0"></label>
  <label class="muted">reg <input id="rreg" value="3"></label>
  <label class="muted">idx <input id="ridx" value="255"></label>
  <button onclick="readReg()">Прочитать</button>
 </div>
 <pre id="rout" class="muted" style="white-space:pre-wrap;margin:10px 0 0"></pre>
</div>
<div id="pane-agents" class="card" style="display:none">
 <h2 style="font-size:16px;margin:0 0 10px">Удалённые агенты <span class="muted">(oltman в другой сети)</span></h2>
 <div class="row" style="align-items:flex-end;gap:12px">
  <label class="muted">имя <input id="aname" value="" style="width:140px"></label>
  <label class="muted">IP / хост <input id="ahost" value="" placeholder="10.0.0.5" style="width:160px"></label>
  <label class="muted">порт <input id="aport" value="8199" style="width:80px"></label>
  <label class="muted">логин <input id="auser" value="admin" style="width:110px"></label>
  <label class="muted">пароль <input id="apass" type="password" value="" style="width:140px"></label>
  <button onclick="addAgent()">Добавить</button>
 </div>
 <div id="agents" style="margin-top:12px"></div>
 <h2 style="font-size:16px;margin:18px 0 10px">Поиск OLT <span class="muted">(broadcast в VLAN)</span></h2>
 <div class="row" style="align-items:flex-end;gap:12px">
  <label class="muted">где искать <select id="dwhere" style="width:220px"><option value="">локально</option></select></label>
  <label class="muted">интерфейс <input id="diface" value="enp3s0" style="width:140px"></label>
  <button onclick="discoverOlts()">Найти</button>
 </div>
 <div id="dfound" style="margin-top:10px"></div>
 <h2 style="font-size:16px;margin:18px 0 10px">Локальные OLT</h2>
 <div id="olts" style="margin-top:6px"></div>
 <pre id="aout" class="muted" style="white-space:pre-wrap;margin:10px 0 0"></pre>
</div>
<script>
let TAB = 'olt', STATUS = {}, CATALOG = [], allowWrite = false;
async function tick(){
  try{
    const r = await fetch('api/status', {cache:'no-store'});
    if(!r.ok){ document.getElementById('dyn').innerHTML = '<div class="card">ошибка авторизации/сервера: '+r.status+'</div>'; return; }
    STATUS = (await r.json()).olts || {};
    if(TAB==='olt' || TAB==='onu' || TAB==='events') renderDyn();
    if(TAB==='agents') loadAgents();
  }catch(e){ document.getElementById('dyn').innerHTML = '<div class="card bad">ошибка запроса: '+e+'</div>'; }
}
function setTab(t){
  TAB = t;
  document.querySelectorAll('.tab').forEach(function(b){ b.classList.toggle('active', b.dataset.tab===t); });
  const map = {cmds:'pane-cmds', regs:'pane-regs', agents:'pane-agents'};
  ['pane-cmds','pane-regs','pane-agents'].forEach(function(id){
    document.getElementById(id).style.display = (map[t]===id) ? '' : 'none';
  });
  document.getElementById('dyn').style.display = map[t] ? 'none' : '';
  if(t==='cmds' && !CATALOG.length) loadCatalog();
  if(t==='agents') loadAgents();
  if(!map[t]) renderDyn();
}
function renderDyn(){
  const root = document.getElementById('dyn');
  const entries = Object.entries(STATUS);
  if(!entries.length){ root.innerHTML = '<div class="card muted">нет данных</div>'; return; }
  let h = '';
  for(const [name, st] of entries){
    if(TAB==='olt') h += cardOlt(name, st);
    else if(TAB==='onu') h += cardOnu(name, st);
    else h += cardEvents(name, st);
  }
  root.innerHTML = h;
}
function oltHead(name, st){
  return '<h2 style="font-size:16px;margin:0 0 12px">'+esc(name)+' <span class="muted">'+st.mac+' · '+st.iface+'</span>'
    + (st.agent ? ' <span class="pill">агент: '+esc(st.agent)+'</span>' : '') + '</h2>';
}
function cardOlt(name, st){
  let h = '<div class="card">' + oltHead(name, st);
  if(!st.online){ return h + '<div class="bad">нет связи'+(st.error?': '+st.error:'')+'</div></div>'; }
  h += '<div class="row">';
  h += kv('Версия', st.version);
  h += kv('Серийный номер', st.serial);
  h += kv('Температура', st.temperature!=null ? st.temperature+' °C' : '—');
  h += kv('Темп. макс', st.temp_max!=null ? st.temp_max+' °C' : '—');
  if(st.voltage!=null){ h += kv('Напряжение', st.voltage+' В'); }
  h += kv('Max ONU', st.max_onu);
  h += kv('Аптайм', st.uptime_raw!=null ? fmtUp(st.uptime_raw) : '—');
  h += kv('Аплинк', st.uplink_mbps!=null ? st.uplink_mbps+' Мбит/с' : '—');
  h += kv('ONU', st.onu_count);
  h += '</div>';
  if(st.chart && st.chart.temp && st.chart.temp.length>1){
    h += '<div class="row" style="margin-top:14px">';
    h += '<div><div class="k">Температура, °C · '+stats(st.chart.temp)+'</div>'+spark(st.chart.temp,320,60,'#4caf7d')+'</div>';
    if(st.chart.volt && st.chart.volt.length>1){
      h += '<div><div class="k">Напряжение, В · '+stats(st.chart.volt)+'</div>'+spark(st.chart.volt,320,60,'#4aa3df')+'</div>';
    }
    h += '</div>';
  }
  h += '<div class="muted" style="margin-top:10px">обновлено '+new Date(st.ts*1000).toLocaleString()+'</div>';
  return h + '</div>';
}
function cardOnu(name, st){
  let h = '<div class="card">' + oltHead(name, st);
  if(!st.online){ return h + '<div class="bad">нет связи</div></div>'; }
  if(st.onus && st.onus.length){
    h += '<table><tr><th>#</th><th>состояние</th><th>SN</th><th>Tx</th><th>Rx</th><th>темп.</th><th>дистанция</th><th></th></tr>';
    for(const o of st.onus){
      // Пустые слоты (empty=1) в API нужны биллингу
      // (там они дают статус «Unused»), но в веб-таблице агента их не рисуем.
      if(o.empty) continue;
      h += '<tr><td>'+o.idx+'</td><td>'+stPill(o.state)
         // p02 r0d — ПРИЧИНА ПОСЛЕДНЕГО offline, она остаётся
         // заполненной и у онлайн-ONU (например, после деактивации),
         // поэтому у online подписываем «последняя причина», чтобы не читалось
         // как текущее состояние.
         + (o.offline_reason?'<div class="muted">'+(o.state===1?'последняя причина: ':'причина: ')+esc(o.offline_reason)+'</div>':'')+'</td>'
         + '<td>'+o.vendor+'-'+(o.id||'').toUpperCase()
         + (o.loid?'<div class="muted">LOID: '+esc(o.loid)+'</div>':'')+'</td>'
         + '<td>'+(o.tx_dbm!=null?(o.tx_dbm+' dBm'):'—')+'</td>'
         + '<td'+(o.rx_dbm!=null&&o.rx_dbm<-27?' class="bad"':'')+'>'
         + (o.rx_dbm!=null?(o.rx_dbm+' dBm'):'—')
         + (o.rx_min!=null?'<div class="muted">min '+o.rx_min+' · avg '+o.rx_avg+' · max '+o.rx_max+'</div>':'')
         + (o.rx_hist && o.rx_hist.length>1 ? '<div style="margin-top:4px">'+spark(o.rx_hist,120,26,'#4caf7d')+'</div>' : '')
         + '</td>'
         + '<td>'+(o.temp_c!=null?(o.temp_c+' °C'):'—')+'</td>'
         + '<td>'+(o.distance_m!=null?('≈'+o.distance_m+' м'):'—')+'</td>'
         + '<td><button data-olt="'+esc(name)+'" data-idx="'+o.idx+'" data-act="deactivate" onclick="onuAct(this)">Выкл</button> '
         + '<button data-olt="'+esc(name)+'" data-idx="'+o.idx+'" data-act="activate" onclick="onuAct(this)">Вкл</button></td></tr>';
    }
    h += '</table>';
  } else {
    h += '<div class="muted">ONU не зарегистрированы</div>';
  }
  return h + '</div>';
}
function cardEvents(name, st){
  let h = '<div class="card">' + oltHead(name, st);
  if(st.events && st.events.length){
    h += '<table><tr><th>время</th><th>ONU</th><th>было</th><th>стало</th></tr>';
    for(const e of st.events.slice().reverse()){
      h += '<tr><td>'+new Date(e.ts*1000).toLocaleString()+'</td><td>'+e.idx+'</td><td>'+stTxt(e.from)+'</td><td>'+stTxt(e.to)+'</td></tr>';
    }
    h += '</table>';
  } else {
    h += '<div class="muted">событий нет</div>';
  }
  return h + '</div>';
}
function kv(k,v){ return '<div class="kv"><div class="k">'+k+'</div><div class="v">'+(v!=null?v:'—')+'</div></div>'; }
function stTxt(s){ return s===0?'нет':(s===1?'online':(s===3?'LOS/offline':(s===7?'регистрация':(s===10?'отключение':('состояние '+s))))); }
function fmtUp(ms){
  if(ms==null) return '—';
  let s = Math.floor(ms/1000), d = Math.floor(s/86400); s%=86400;
  const hh = Math.floor(s/3600); s%=3600;
  const mm = Math.floor(s/60); s%=60;
  return (d?d+'д ':'')+hh+'ч '+mm+'м '+s+'с';
}
function stPill(s){
  const cls = s===1 ? 'pill' : (s===0||s===3 ? 'pill bad' : 'pill warn');
  return '<span class="'+cls+'">'+stTxt(s)+'</span>';
}
function spark(data,w,h,color){
  if(!data || data.length<2) return '';
  let min=Math.min.apply(null,data), max=Math.max.apply(null,data);
  if(max-min<0.005){ const m=(max+min)/2; min=m-0.05; max=m+0.05; }
  const n=data.length, pts=[];
  for(let i=0;i<n;i++){
    const x = 2 + i*(w-4)/(n-1);
    const y = h-2 - (data[i]-min)*(h-4)/(max-min);
    pts.push(x.toFixed(1)+','+y.toFixed(1));
  }
  return '<svg width="'+w+'" height="'+h+'" style="display:block">'
       + '<polyline fill="none" stroke="'+color+'" stroke-width="1.5" points="'+pts.join(' ')+'"/>'
       + '</svg>';
}
function stats(data){
  if(!data || !data.length) return '';
  const min=Math.min.apply(null,data), max=Math.max.apply(null,data);
  return 'min '+min.toFixed(2)+' · max '+max.toFixed(2);
}
function esc(s){ return String(s).replace(/&/g,'&amp;').replace(/"/g,'&quot;').replace(/</g,'&lt;'); }
async function onuAct(el){
  const olt = el.dataset.olt, idx = parseInt(el.dataset.idx), act = el.dataset.act;
  const title = act==='deactivate' ? 'Отключить' : 'Включить';
  if(!confirm(title+' ONU #'+idx+' на «'+olt+'»?')) return;
  const r = await fetch('api/onu/action', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({olt:olt, idx:idx, action:act})
  });
  if(!r.ok){ alert('Ошибка HTTP '+r.status); return; }
  const j = await r.json();
  if(!j.ok) alert('OLT не подтвердил: '+j.info);
  setTimeout(tick, 3000);
}
async function readReg(){
  const name = Object.keys(STATUS)[0];
  const out = document.getElementById('rout');
  if(!name){ out.textContent = 'нет доступных OLT'; return; }
  const p = document.getElementById('rpage').value;
  const r = document.getElementById('rreg').value;
  const i = document.getElementById('ridx').value;
  out.textContent = 'чтение…';
  try {
    const res = await fetch('api/read?olt='+encodeURIComponent(name)
      +'&page='+encodeURIComponent(p)+'&reg='+encodeURIComponent(r)
      +'&idx='+encodeURIComponent(i), {cache:'no-store'});
    const j = await res.json();
    let txt = 'OLT: '+name+'\\ncmd: '+j.cmd+'\\nhex: '+(j.hex||'— (нет ответа)');
    if(j.hex && j.hex.length>=4){
      const b = j.hex;
      txt += '\\nu16 BE: '+parseInt(b.slice(0,4),16)
           + '   LE: '+parseInt(b.slice(2,4)+b.slice(0,2),16);
    }
    out.textContent = txt;
  } catch(e){ out.textContent = 'ошибка: '+e; }
}
async function loadCatalog(){
  try{
    const r = await fetch('api/catalog', {cache:'no-store'});
    const j = await r.json();
    CATALOG = j.commands || [];
    allowWrite = !!j.allow_write;
    document.getElementById('cmdsInfo').textContent = CATALOG.length+' команд'
      + (allowWrite ? ' · запись разрешена' : ' · запись запрещена (allow_write=false)');
    renderCmds();
  }catch(e){ document.getElementById('cmdsInfo').textContent = 'каталог недоступен: '+e; }
}
function inputHint(c){
  if(c.read_only) return '';
  let base = '';
  if(c.input==='bool') base = '0 = выкл, 1 = вкл (уйдёт 00 или 01)';
  else if(c.input==='int') base = 'целое число, уйдёт как hex (минимум 1 байт)';
  else if(c.input==='text') base = 'строка ASCII, уйдёт как hex';
  else base = 'сырые байты hex, например 01ff';
  if(c.risk==='Firmware') base += ' · ОПАСНО: прошивка';
  else if(c.risk==='ServiceDisruption') base += ' · ОПАСНО: возможен обрыв связи';
  return base;
}
function renderCmds(){
  const f = (document.getElementById('cfilter').value||'').toLowerCase();
  const rows = CATALOG.filter(function(c){
    return !f || (c.name+' '+c.category+' '+c.description+' '+c.id_hex).toLowerCase().indexOf(f)>=0;
  });
  let h = '<table><tr><th>ID</th><th>имя</th><th>категория</th><th>описание</th><th>риск</th><th>значение</th><th></th></tr>';
  for(const c of rows){
    let ctrl = '<span class="muted">—</span>';
    if(!c.read_only){
      if(c.input==='bool'){
        ctrl = '<select id="cv'+c.id+'" style="width:90px"><option value="0">выкл</option><option value="1">вкл</option></select>';
      } else if(c.input==='int'){
        ctrl = '<input id="cv'+c.id+'" type="number" value="0" style="width:90px">';
      } else if(c.input==='text'){
        ctrl = '<input id="cv'+c.id+'" type="text" value="" style="width:140px">';
      } else {
        ctrl = '<input id="cv'+c.id+'" type="text" value="" placeholder="hex" style="width:140px">';
      }
    }
    const hint = inputHint(c);
    h += '<tr><td>'+c.id_hex+'</td><td>'+c.name+'</td><td>'+c.category+'</td>'
       + '<td>'+esc(c.description)+(hint?'<div class="muted">'+esc(hint)+'</div>':'')+'</td>'
       + '<td>'+(c.risk_ru||c.risk)+'</td>'
       + '<td>'+ctrl+'</td>'
       + '<td><button data-id="'+c.id+'" data-ro="'+(c.read_only?1:0)+'" data-input="'+c.input+'" title="'+esc(hint||c.description)+'" onclick="runCmd(this)">'
       + (c.read_only?'Читать':'Записать')+'</button></td></tr>';
  }
  h += '</table>';
  document.getElementById('cmds').innerHTML = h;
}
function toHexBytes(text){
  const bytes = new TextEncoder().encode(text);
  let out = '';
  for(const b of bytes){ out += b.toString(16).padStart(2,'0'); }
  return out;
}
function toggleJson(){
  const el = document.getElementById('coutJson');
  el.style.display = (el.style.display==='none') ? '' : 'none';
}
function hexToText(h){
  let s = '';
  for(let i=0;i<h.length;i+=2){ s += String.fromCharCode(parseInt(h.substr(i,2),16)); }
  return s.replace(/\\0+$/,'');
}
function decodeValue(id, hex){
  if(!hex) return '';
  const b = [];
  for(let i=0;i<hex.length;i+=2){ b.push(parseInt(hex.substr(i,2),16)); }
  if(id===0x0000) return hexToText(hex);
  if(id===0x0003 || id===0x0004){
    if(b.length<2) return '';
    const raw = (b[0]<<8)|b[1];
    return (raw*503.975/4096-273.15).toFixed(2)+' °C';
  }
  if(id===0x000f){ return (b[0]|((b[1]||0)<<8))+' Мбит/с'; }
  if([0x0002,0x0100,0x010b,0x010e,0x010f,0x0111,0x0114,0x0119,0x011a,0x011b].indexOf(id)>=0){
    return b[0]===1 ? 'включено' : 'выключено';
  }
  if(id===0x0201){
    const map = {0:'нет',1:'online',3:'LOS/offline',7:'регистрация',10:'отключение'};
    return map[b[0]] || ('состояние '+b[0]);
  }
  if(b.length===1) return 'u8: '+b[0];
  const be = (b[0]<<8)|b[1], le = (b[1]<<8)|b[0];
  let s = 'u16 BE: '+be+' · LE: '+le;
  if(b.length>=8){
    const txt = hexToText(hex);
    if(/^[\\x20-\\x7e]+$/.test(txt)) s += ' · текст: '+txt;
  }
  return s;
}
function formatResult(j){
  if(!j || j.error) return 'ОШИБКА: '+((j && j.error) || 'нет ответа сервера');
  const c = j.command || {};
  const lines = [];
  lines.push('Команда: '+(c.name||'?')+' ('+(c.id_hex||'')+')');
  if(c.operation) lines.push('Операция: '+(c.operation==='set'?'запись':'чтение')+', target='+c.target);
  lines.push('Результат: '+(j.ok?'успешно':'нет подтверждения'));
  if(j.hex){
    let s = 'Данные: '+j.hex;
    const dec = decodeValue(c.id, j.hex);
    if(dec) s += '  →  '+dec;
    lines.push(s);
  } else {
    lines.push('Данные: нет ответа');
  }
  if(j.elapsed_ms!=null) lines.push('Время: '+j.elapsed_ms+' мс');
  return lines.join('\\n');
}
async function runCmd(el){
  const id = parseInt(el.dataset.id), ro = el.dataset.ro==='1', type = el.dataset.input;
  const name = Object.keys(STATUS)[0];
  if(!name){ alert('нет доступных OLT'); return; }
  const target = parseInt(document.getElementById('ctarget').value||'255');
  let dataHex = '';
  if(!ro){
    const box = document.getElementById('cv'+id);
    const v = box ? box.value : '';
    if(type==='bool'){
      dataHex = (v==='1') ? '01' : '00';
    } else if(type==='int'){
      const n = parseInt(v, 10);
      if(isNaN(n) || n < 0){ alert('введите неотрицательное число'); return; }
      dataHex = n.toString(16);
      if(dataHex.length % 2) dataHex = '0' + dataHex;
    } else if(type==='text'){
      dataHex = toHexBytes(v);
    } else {
      dataHex = (v||'').replace(/[^0-9a-fA-F]/g, '');
    }
    const tr = el.closest('tr');
    const title = tr ? tr.children[1].textContent : ('0x'+id.toString(16));
    if(!confirm('Изменить «'+title+'»? data='+(dataHex||'пусто'))) return;
  }
  document.getElementById('cout').textContent = 'выполнение…';
  try{
    const r = await fetch('api/command', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({olt:name, command_id:id, target:target,
        operation: ro?'get':'set', data_hex:dataHex, confirm:true})});
    const j = await r.json();
    document.getElementById('cout').textContent = formatResult(j);
    const jb = document.getElementById('coutJson');
    jb.textContent = JSON.stringify(j, null, 2);
    jb.style.display = 'none';
    if(!ro) setTimeout(tick, 1500);
  }catch(e){ document.getElementById('cout').textContent = 'ошибка: '+e; }
}
async function loadAgents(){
  const box = document.getElementById('agents');
  const sel = document.getElementById('dwhere');
  let list = [];
  try{
    const r = await fetch('api/agents', {cache:'no-store'});
    const j = await r.json();
    list = j.agents || [];
    if(!list.length){
      box.innerHTML = '<div class="muted">агентов нет</div>';
    } else {
      let h = '<table><tr><th>имя</th><th>URL</th><th>статус</th><th>OLT</th><th></th></tr>';
      for(const a of list){
        const s = a.state, ok = !!(s && s.online);
        h += '<tr><td>'+esc(a.name)+'</td><td class="muted">'+esc(a.url||'')+'</td>'
           + '<td>'+(ok ? '<span class="pill">online</span>'
                         : '<span class="pill bad">'+esc((s&&s.error)||'нет данных')+'</span>')+'</td>'
           + '<td>'+(s ? s.olts : '—')+'</td>'
           + '<td><button data-name="'+esc(a.name)+'" onclick="delAgent(this.dataset.name)">Удалить</button></td></tr>';
      }
      h += '</table>';
      box.innerHTML = h;
    }
  }catch(e){ box.innerHTML = '<div class="bad">ошибка: '+e+'</div>'; }
  const cur = sel.value;
  sel.innerHTML = '<option value="">локально</option>'
    + list.map(function(a){ return '<option value="'+esc(a.name)+'">'+esc(a.name)+'</option>'; }).join('');
  sel.value = cur;
  loadOlts();
}
async function loadOlts(){
  const box = document.getElementById('olts');
  try{
    const r = await fetch('api/olts', {cache:'no-store'});
    const j = await r.json();
    const list = j.olts || [];
    if(!list.length){ box.innerHTML = '<div class="muted">локальных OLT нет</div>'; return; }
    let h = '<table><tr><th>имя</th><th>MAC</th><th>интерфейс</th><th></th></tr>';
    for(const o of list){
      h += '<tr><td>'+esc(o.name)+'</td><td>'+esc(o.mac)+'</td><td>'+esc(o.iface)+'</td>'
         + '<td><button data-name="'+esc(o.name)+'" onclick="delOlt(this.dataset.name)">Удалить</button></td></tr>';
    }
    h += '</table>';
    box.innerHTML = h;
  }catch(e){ box.innerHTML = '<div class="bad">ошибка: '+e+'</div>'; }
}
async function discoverOlts(){
  const agent = document.getElementById('dwhere').value;
  const iface = document.getElementById('diface').value.trim();
  const box = document.getElementById('dfound');
  if(!iface){ alert('укажите интерфейс, например eth0.100'); return; }
  box.innerHTML = '<div class="muted">поиск…</div>';
  try{
    const q = 'api/discover?iface='+encodeURIComponent(iface)
      + (agent ? '&agent='+encodeURIComponent(agent) : '');
    const r = await fetch(q, {cache:'no-store'});
    const j = await r.json();
    if(j.error){ box.innerHTML = '<div class="bad">'+esc(j.error)+'</div>'; return; }
    const found = j.found || [];
    if(!found.length){ box.innerHTML = '<div class="muted">никто не ответил в этом сегменте</div>'; return; }
    let h = '<table><tr><th>MAC</th><th>версия</th><th>серийник</th><th>имя</th><th></th></tr>';
    for(const f of found){
      const def = 'OLT-'+f.mac.slice(-8).replace(/:/g,'');
      h += '<tr><td>'+esc(f.mac)+'</td><td>'+esc(f.version||'')+'</td>'
         + '<td class="muted">'+esc(f.serial||'')+'</td>'
         + '<td><input id="on_'+esc(f.mac)+'" value="'+def+'" style="width:160px"></td>'
         + '<td><button data-mac="'+esc(f.mac)+'" data-iface="'+esc(iface)+'" data-agent="'+esc(agent)+'" onclick="addOlt(this)">Добавить</button></td></tr>';
    }
    h += '</table>';
    box.innerHTML = h;
  }catch(e){ box.innerHTML = '<div class="bad">ошибка: '+e+'</div>'; }
}
async function addOlt(el){
  const mac = el.dataset.mac, iface = el.dataset.iface, agent = el.dataset.agent;
  const name = (document.getElementById('on_'+mac).value||'').trim();
  if(!name){ alert('укажите имя'); return; }
  try{
    const r = await fetch('api/olts', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({name:name, mac:mac, iface:iface, agent:agent})});
    const j = await r.json();
    document.getElementById('aout').textContent = JSON.stringify(j, null, 2);
    loadOlts(); setTimeout(tick, 1500);
  }catch(e){ document.getElementById('aout').textContent = 'ошибка: '+e; }
}
async function delOlt(name){
  if(!confirm('Удалить OLT «'+name+'»?')) return;
  try{
    const r = await fetch('api/olts?name='+encodeURIComponent(name), {method:'DELETE'});
    const j = await r.json();
    document.getElementById('aout').textContent = JSON.stringify(j, null, 2);
    loadOlts(); setTimeout(tick, 1000);
  }catch(e){ document.getElementById('aout').textContent = 'ошибка: '+e; }
}
async function addAgent(){
  const body = {name: document.getElementById('aname').value.trim(),
                host: document.getElementById('ahost').value.trim(),
                port: document.getElementById('aport').value.trim(),
                user: document.getElementById('auser').value.trim(),
                password: document.getElementById('apass').value};
  document.getElementById('aout').textContent = 'добавление…';
  try{
    const r = await fetch('api/agents', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify(body)});
    const j = await r.json();
    document.getElementById('aout').textContent = JSON.stringify(j, null, 2);
    loadAgents(); setTimeout(tick, 1500);
  }catch(e){ document.getElementById('aout').textContent = 'ошибка: '+e; }
}
async function delAgent(name){
  if(!confirm('Удалить агента «'+name+'»?')) return;
  try{
    const r = await fetch('api/agents?name='+encodeURIComponent(name), {method:'DELETE'});
    const j = await r.json();
    document.getElementById('aout').textContent = JSON.stringify(j, null, 2);
    loadAgents(); setTimeout(tick, 1000);
  }catch(e){ document.getElementById('aout').textContent = 'ошибка: '+e; }
}
loadCatalog();
tick(); setInterval(tick, 5000);
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    conf = {}
    poller = None

    def _auth(self):
        a = self.conf.get('auth', {})
        user = a.get('user', 'admin')
        pwd = a.get('password', '')
        h = self.headers.get('Authorization', '')
        if not h.startswith('Basic '):
            return False
        import base64
        try:
            u, p = base64.b64decode(h[6:]).decode().split(':', 1)
        except Exception:  # noqa: BLE001
            return False
        return u == user and p == pwd

    def _send(self, code, body, ctype='application/json; charset=utf-8'):
        if isinstance(body, str):
            body = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        if not self._auth():
            self.send_response(401)
            self.send_header('WWW-Authenticate', 'Basic realm="oltman"')
            self.end_headers()
            return
        u = urlparse(self.path)
        if u.path in ('/', '/index.html'):
            self._send(200, PAGE, 'text/html; charset=utf-8')
            return
        if u.path == '/api/status':
            self._send(200, json.dumps({'olts': self.poller.snapshot()}, ensure_ascii=False))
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
            # Удалённый OLT — переадресуем чтение его агенту.
            r = self.poller.remote.get(name)
            if r:
                try:
                    qs = urllib.parse.urlencode({'olt': r['olt'], 'page': page,
                                                 'reg': reg, 'idx': idx})
                    data = Poller._http_json(r['url'] + '/api/read?' + qs,
                                             user=r.get('user'), password=r.get('password'))
                    self._send(200, json.dumps(data, ensure_ascii=False))
                except Exception as e:  # noqa: BLE001
                    self._send(502, json.dumps({'error': str(e)}, ensure_ascii=False))
                return
            olt = None
            for o in self.conf.get('olts', []):
                if o['name'] == name:
                    olt = o
            if not olt:
                self._send(404, json.dumps({'error': 'olt not found'}))
                return
            cl = OltClient(olt['mac'], olt['iface'], timeout=float(self.conf.get('timeout', 1.0)))
            cmd, data = cl.request(page, reg, idx)
            self._send(200, json.dumps({'cmd': cmd, 'hex': data.hex() if data is not None else None}))
            return
        if u.path == '/api/catalog':
            items = [{'id': c[0], 'id_hex': '0x%04x' % c[0], 'name': c[1],
                      'category': CAT_RU.get(c[2], c[2]),
                      'description': DESC_RU.get(c[0], c[3]),
                      'risk': c[4], 'risk_ru': RISK_RU.get(c[4], c[4]),
                      'input': INPUT_TYPE.get(c[0], 'hex'),
                      'read_only': c[4] == 'ReadOnly'} for c in COMMANDS]
            self._send(200, json.dumps({
                'commands': items,
                'allow_write': bool(self.conf.get('allow_write', False)),
            }, ensure_ascii=False))
            return
        if u.path == '/api/agents':
            self._send(200, json.dumps({'agents': self.poller.agents_snapshot()},
                                       ensure_ascii=False))
            return
        if u.path == '/api/discover':
            q = parse_qs(u.query)
            iface = q.get('iface', [None])[0]
            agent = q.get('agent', [None])[0]
            if not iface:
                self._send(400, json.dumps({'error': 'нужен iface'}, ensure_ascii=False))
                return
            if agent:
                a = next((x for x in self.conf.get('agents', [])
                          if (x.get('name') or x.get('url')) == agent), None)
                if not a:
                    self._send(404, json.dumps({'error': 'agent not found'}, ensure_ascii=False))
                    return
                try:
                    url = a['url'].rstrip('/') + '/api/discover?' + \
                        urllib.parse.urlencode({'iface': iface})
                    data = Poller._http_json(url, user=a.get('user'),
                                             password=a.get('password'))
                    self._send(200, json.dumps(data, ensure_ascii=False))
                except Exception as e:  # noqa: BLE001
                    self._send(502, json.dumps({'error': str(e)}, ensure_ascii=False))
                return
            try:
                found = OltClient.discover(iface)
                self._send(200, json.dumps({'found': found}, ensure_ascii=False))
            except Exception as e:  # noqa: BLE001
                self._send(500, json.dumps({'error': str(e)}, ensure_ascii=False))
            return
        if u.path == '/api/olts':
            items = [{'name': n, 'mac': mac_str(c.olt_mac), 'iface': c.iface}
                     for n, c in self.poller.clients.items()]
            self._send(200, json.dumps({'olts': items}, ensure_ascii=False))
            return
        self._send(404, json.dumps({'error': 'not found'}))

    def do_POST(self):  # noqa: N802
        if not self._auth():
            self.send_response(401)
            self.send_header('WWW-Authenticate', 'Basic realm="oltman"')
            self.end_headers()
            return
        u = urlparse(self.path)
        if u.path not in ('/api/onu/action', '/api/command', '/api/agents', '/api/olts'):
            self._send(404, json.dumps({'error': 'not found'}))
            return
        try:
            n = int(self.headers.get('Content-Length', '0'))
            req = json.loads(self.rfile.read(n) or b'{}')
        except Exception:  # noqa: BLE001
            self._send(400, json.dumps({'error': 'bad json'}))
            return
        if u.path == '/api/command':
            self._handle_command(req)
            return
        if u.path == '/api/agents':
            self._handle_agent_add(req)
            return
        if u.path == '/api/olts':
            self._handle_olt_add(req)
            return
        name = req.get('olt')
        idx = req.get('idx')
        action = req.get('action')
        # Удалённый OLT — переадресуем действие его агенту.
        r = self.poller.remote.get(name)
        if r:
            if not isinstance(idx, int) or not 0 <= idx <= 31:
                self._send(400, json.dumps({'error': 'bad idx'}))
                return
            try:
                resp = Poller._http_json(
                    r['url'] + '/api/onu/action', method='POST',
                    payload={'olt': r['olt'], 'idx': idx, 'action': action},
                    user=r.get('user'), password=r.get('password'))
                self._send(200, json.dumps(resp, ensure_ascii=False))
            except Exception as e:  # noqa: BLE001
                self._send(502, json.dumps({'error': str(e)}, ensure_ascii=False))
            return
        cl = self.poller.clients.get(name)
        if cl is None:
            self._send(404, json.dumps({'error': 'olt not found'}))
            return
        if not isinstance(idx, int) or not 0 <= idx <= 31:
            self._send(400, json.dumps({'error': 'bad idx'}))
            return
        ok, info = cl.onu_action(action, idx)
        log('ONU %s idx=%s -> %s: %s' % (name, idx, action, ok))
        self.poller.refresh(name)
        self._send(200, json.dumps({'ok': ok, 'info': info}))

    def _handle_command(self, req):
        """Универсальное выполнение команды из каталога (чтение или запись)."""
        try:
            cid = int(req.get('command_id'))
        except (TypeError, ValueError):
            self._send(400, json.dumps({'error': 'bad command_id'}))
            return
        cdef = COMMAND_BY_ID.get(cid)
        if cdef is None:
            self._send(404, json.dumps({'error': 'unknown command_id'}))
            return
        op = req.get('operation', 'get')
        if op not in ('get', 'set'):
            self._send(400, json.dumps({'error': 'operation must be get|set'}))
            return
        try:
            target = int(req.get('target', 255))
            data = bytes.fromhex(req.get('data_hex') or '')
        except (TypeError, ValueError):
            self._send(400, json.dumps({'error': 'bad target or data_hex'}))
            return
        if not 0 <= target <= 255:
            self._send(400, json.dumps({'error': 'target must be 0..255'}))
            return
        if op == 'set':
            # Запись по умолчанию запрещена: включается только в конфиге.
            if not self.conf.get('allow_write', False):
                self._send(403, json.dumps({'error': 'запись запрещена (allow_write=false в конфиге)',
                                            'command': cdef[1]}, ensure_ascii=False))
                return
            if req.get('confirm') is not True:
                self._send(400, json.dumps({'error': 'для изменения нужен confirm: true'},
                                           ensure_ascii=False))
                return
        name = req.get('olt')
        # Удалённый OLT — проксируем команду на его агента.
        r = self.poller.remote.get(name)
        if r:
            try:
                payload = {'olt': r['olt'], 'command_id': cid, 'target': target,
                           'operation': op, 'data_hex': data.hex(), 'confirm': True}
                resp = Poller._http_json(r['url'] + '/api/command', method='POST',
                                         payload=payload, user=r.get('user'),
                                         password=r.get('password'))
                self._send(200, json.dumps(resp, ensure_ascii=False))
            except urllib.error.HTTPError as e:
                body = e.read().decode('utf-8', 'replace')
                self._send(e.code, body or json.dumps({'error': str(e)}))
            except Exception as e:  # noqa: BLE001
                self._send(502, json.dumps({'error': str(e)}, ensure_ascii=False))
            return
        cl = self.poller.clients.get(name)
        if cl is None:
            if len(self.poller.clients) == 1:
                name, cl = next(iter(self.poller.clients.items()))
            else:
                self._send(404, json.dumps({'error': 'olt not found'}))
                return
        res = cl.command(cid, target, op, data)
        res['command'] = {'id': cdef[0], 'id_hex': '0x%04x' % cdef[0], 'name': cdef[1],
                          'category': cdef[2], 'risk': cdef[4],
                          'operation': op, 'target': target}
        log('CMD %s (%s) op=%s target=%s -> ok=%s hex=%s' %
            (cdef[1], '0x%04x' % cdef[0], op, target, res['ok'], res['hex']))
        if op == 'set':
            self.poller.refresh(name)
        self._send(200, json.dumps(res, ensure_ascii=False))

    def _handle_agent_add(self, req):
        """Добавить или обновить удалённого агента и сохранить конфиг.

        Достаточно ввести IP/хост; схема http и порт подставляются сами.
        """
        name = (req.get('name') or '').strip()
        host = (req.get('host') or '').strip()
        port = str(req.get('port') or '').strip()
        raw = (req.get('url') or '').strip().rstrip('/')
        user = req.get('user') or ''
        password = req.get('password') or ''
        if raw:
            url = raw if '://' in raw else 'http://' + raw
        elif host:
            if '://' in host:
                url = host.rstrip('/')
            elif host.count(':') == 1:
                h, p = host.split(':', 1)
                url = 'http://%s:%s' % (h, p or (port or '8199'))
            else:
                url = 'http://%s:%s' % (host, port or '8199')
        else:
            url = ''
        if not name or not url:
            self._send(400, json.dumps({'error': 'нужны имя и IP/хост'},
                                       ensure_ascii=False))
            return
        agents = [dict(a) for a in self.conf.get('agents', [])
                  if (a.get('name') or a.get('url')) != name]
        agents.append({'name': name, 'url': url, 'user': user, 'password': password})
        self.conf['agents'] = agents
        if not save_conf(self.conf):
            self._send(500, json.dumps({'error': 'не удалось сохранить конфиг'},
                                       ensure_ascii=False))
            return
        self.poller.set_agents(agents)
        threading.Thread(target=self.poller._poll_agent, args=(agents[-1],),
                         daemon=True).start()
        log('агент добавлен: %s -> %s' % (name, url))
        self._send(200, json.dumps({'ok': True, 'agents': self.poller.agents_snapshot()},
                                   ensure_ascii=False))

    def _handle_olt_add(self, req):
        """Добавить OLT (локально или на удалённом агенте) и сохранить конфиг."""
        name = (req.get('name') or '').strip()
        mac = (req.get('mac') or '').strip()
        iface = (req.get('iface') or '').strip()
        agent = (req.get('agent') or '').strip()
        if not name or not mac or not iface:
            self._send(400, json.dumps({'error': 'нужны name, mac, iface'},
                                       ensure_ascii=False))
            return
        if agent:
            a = next((x for x in self.conf.get('agents', [])
                      if (x.get('name') or x.get('url')) == agent), None)
            if not a:
                self._send(404, json.dumps({'error': 'agent not found'}, ensure_ascii=False))
                return
            try:
                data = Poller._http_json(
                    a['url'].rstrip('/') + '/api/olts', method='POST',
                    payload={'name': name, 'mac': mac, 'iface': iface},
                    user=a.get('user'), password=a.get('password'))
                self._send(200, json.dumps(data, ensure_ascii=False))
            except Exception as e:  # noqa: BLE001
                self._send(502, json.dumps({'error': str(e)}, ensure_ascii=False))
            return
        olts = [dict(x) for x in self.conf.get('olts', []) if x.get('name') != name]
        olts.append({'name': name, 'mac': mac, 'iface': iface})
        self.conf['olts'] = olts
        if not save_conf(self.conf):
            self._send(500, json.dumps({'error': 'не удалось сохранить конфиг'},
                                       ensure_ascii=False))
            return
        self.poller.clients[name] = OltClient(mac, iface,
                                              timeout=float(self.conf.get('timeout', 1.0)))
        self.poller.refresh(name)
        log('OLT добавлен: %s (%s) на %s' % (name, mac, iface))
        self._send(200, json.dumps({'ok': True}, ensure_ascii=False))

    def do_DELETE(self):  # noqa: N802
        if not self._auth():
            self.send_response(401)
            self.send_header('WWW-Authenticate', 'Basic realm="oltman"')
            self.end_headers()
            return
        u = urlparse(self.path)
        if u.path not in ('/api/agents', '/api/olts'):
            self._send(404, json.dumps({'error': 'not found'}))
            return
        q = parse_qs(u.query)
        name = q.get('name', [None])[0]
        agent = q.get('agent', [None])[0]
        if not name:
            self._send(400, json.dumps({'error': 'нужен name'}, ensure_ascii=False))
            return
        if u.path == '/api/olts' and agent:
            a = next((x for x in self.conf.get('agents', [])
                      if (x.get('name') or x.get('url')) == agent), None)
            if not a:
                self._send(404, json.dumps({'error': 'agent not found'}, ensure_ascii=False))
                return
            try:
                url = a['url'].rstrip('/') + '/api/olts?' + \
                    urllib.parse.urlencode({'name': name})
                data = Poller._http_json(url, method='DELETE', user=a.get('user'),
                                         password=a.get('password'))
                self._send(200, json.dumps(data, ensure_ascii=False))
            except Exception as e:  # noqa: BLE001
                self._send(502, json.dumps({'error': str(e)}, ensure_ascii=False))
            return
        if u.path == '/api/olts':
            olts = [dict(x) for x in self.conf.get('olts', []) if x.get('name') != name]
            self.conf['olts'] = olts
            if not save_conf(self.conf):
                self._send(500, json.dumps({'error': 'не удалось сохранить конфиг'},
                                           ensure_ascii=False))
                return
            self.poller.clients.pop(name, None)
            with self.poller.lock:
                self.poller.data.pop(name, None)
            log('OLT удалён: %s' % name)
            self._send(200, json.dumps({'ok': True}, ensure_ascii=False))
            return
        agents = [dict(a) for a in self.conf.get('agents', [])
                  if (a.get('name') or a.get('url')) != name]
        self.conf['agents'] = agents
        if not save_conf(self.conf):
            self._send(500, json.dumps({'error': 'не удалось сохранить конфиг'},
                                       ensure_ascii=False))
            return
        self.poller.set_agents(agents)
        log('агент удалён: %s' % name)
        self._send(200, json.dumps({'ok': True, 'agents': self.poller.agents_snapshot()},
                                   ensure_ascii=False))

    def log_message(self, fmt, *args):  # тише в логах
        log('%s %s' % (self.address_string(), fmt % args))


def main():
    with open(CONF_PATH) as f:
        conf = json.load(f)
    poller = Poller(conf)
    poller.start()
    Handler.conf = conf
    Handler.poller = poller
    host = conf.get('listen', '0.0.0.0')
    port = int(conf.get('port', 8099))
    srv = ThreadingHTTPServer((host, port), Handler)
    log('oltman слушает %s:%d, OLT: %s' % (host, port,
        ', '.join(o['name'] for o in conf.get('olts', []))))
    srv.serve_forever()


if __name__ == '__main__':
    main()
