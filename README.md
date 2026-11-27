# oltman

Мониторинг и управление GPON OLT-стиками, которые работают по собственному
протоколу поверх «сырого» Ethernet (EtherType `0x88B6`, сигнатура `B9 58 D6 3A`),
а не по SNMP/IP. Проверено на стиках LINK-XUNXING VOLT-16/32 (HT-VOLT32),
прошивки B.8.8 и B.9.1.

Сервер и Python-агент — один файл, только стандартная библиотека Python 3,
pip не нужен. Для площадок есть Go-агент: один статический бинарник без
зависимостей.

Разработан и проверен в связке с биллингом **АСР «Казна-39»** — см.
[Интеграция с биллингом](#интеграция-с-биллингом).

## Возможности

- OLT: версия, серийный номер, аптайм, температура чипа и максимум,
  напряжение, скорость аплинка, MaxONU.
- ONU (до 32 портов): состояние (online / LOS / регистрация), SN
  (vendor + id), LOID, дистанция, Rx/Tx, температура, причина последнего
  offline; пустые слоты помечаются отдельно.
- Включение и выключение конкретной ONU.
- Каталог команд чтения/записи с пометками риска и ручное чтение регистров.
- История сигналов (до 720 замеров на ONU) и журнал событий.
- Несколько OLT и удалённые агенты в одном веб-интерфейсе.

## Как работает

Управление стиком идёт L2-кадрами `0x88B6`, они **не маршрутизируются**.
Поэтому сервер (или агент) обязан находиться в том же L2-сегменте/VLAN, что и
стик. Сам веб-интерфейс доступен обычным HTTP из любой сети.

```
стик <- L2 0x88B6 -> oltman / oltagent -> HTTP/JSON -> браузер или биллинг
```

`oltman` опрашивает регистры стика (версия, температура, состояние и оптика
ONU), выполняет команды и хранит историю. Удалённый агент — тот же oltman без
веб-интерфейса: центральный экземпляр опрашивает его по HTTP и объединяет
OLT всех площадок в одном списке.

## Состав

| Файл | Назначение |
|---|---|
| `oltman.py` | сервер: опрос OLT, веб-интерфейс, история, агенты |
| `oltman.service` | systemd-юнит сервера |
| `oltagent.py` | лёгкий агент (Python 3, без веба и истории) |
| `oltagent.go` | агент одним статическим бинарником (Linux) |
| `oltagent.service` | systemd-юнит агента |
| `examples/oltman.json` | пример конфига сервера |
| `examples/oltagent.json` | пример конфига агента |

## Установка сервера

Debian/Ubuntu, от root:

```sh
apt install -y python3
mkdir -p /opt/oltman /etc/oltman
cp oltman.py /opt/oltman/
cp examples/oltman.json /etc/oltman/oltman.json
chmod 600 /etc/oltman/oltman.json
cp oltman.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now oltman
```

В конфиге заполнить:

- `auth.user` / `auth.password` — Basic-авторизация веб-интерфейса и API;
- `olts[].mac` — MAC стика (в утилите производителя показывается как `OLT:`);
- `olts[].iface` — интерфейс сервера в том же VLAN, например `eth0.100`;
- `allow_write` — `false` по умолчанию; `true` разрешает команды записи.

Проверка:

```sh
curl -u admin:ПАРОЛЬ http://127.0.0.1:8099/api/status
# браузер: http://<ip-сервера>:8099/
```

Несколько OLT — просто несколько объектов в `olts`, каждому свой MAC и при
необходимости свой VLAN-интерфейс:

```sh
ip link add link eth0 name eth0.100 type vlan id 100
ip link set eth0.100 up
```

MAC заранее знать не обязательно: в веб-интерфейсе есть поиск OLT
broadcast-запросом по выбранному интерфейсу.

## Агенты

Агент нужен, когда стик стоит на удалённой площадке: он ставится в тот же L2,
а центральный oltman обращается к нему по HTTP.

### Python-агент

Нужны Linux и Python 3, запуск от root (AF_PACKET).

```sh
mkdir -p /opt/oltman
cp oltagent.py /opt/oltman/
cp examples/oltagent.json /etc/oltagent.json
chmod 600 /etc/oltagent.json

python3 /opt/oltman/oltagent.py /etc/oltagent.json      # проверка вручную
curl -u admin:ПАРОЛЬ http://127.0.0.1:8199/api/health
```

Для автозапуска возьмите `oltagent.service` и замените строку `ExecStart` на:

```
ExecStart=/usr/bin/python3 /opt/oltman/oltagent.py /etc/oltagent.json
```

### Go-агент

Готовый бинарник не требует Go, Python и библиотек — только Linux и root.

```sh
# сборка (на любой машине с Go)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w" -o oltagent-linux-amd64 oltagent.go

# установка на площадке
install -m 0755 oltagent-linux-amd64 /usr/local/bin/oltagent
cp examples/oltagent.json /etc/oltagent.json
chmod 600 /etc/oltagent.json
/usr/local/bin/oltagent /etc/oltagent.json
```

Архитектуры: `amd64`, `arm64`, `arm` (GOARM=7), `386`, `mips`, `mipsle`
(для mips добавить `GOMIPS=softfloat`), `mips64le`, `riscv64`, `ppc64le`,
`loong64`, `s390x`.

Systemd:

```sh
cp oltagent.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now oltagent
```

OpenWrt (procd), `/etc/init.d/oltagent`:

```sh
#!/bin/sh /etc/rc.common
START=95
USE_PROCD=1
start_service() {
    procd_open_instance
    procd_set_param command /usr/bin/oltagent /etc/oltagent.json
    procd_set_param respawn
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}
```

### Подключение агента к серверу

В центральном oltman: вкладка «Агенты» → имя, хост/IP, порт, логин, пароль.
Если порт не указан, используется `http://<IP>:8199`. Список хранится в
`/etc/oltman/oltman.json` (ключ `agents`), файл — 600.

## Интеграция с биллингом

`oltman` изначально разработан для связки с биллингом **АСР «Казна-39»** 
(https://it39.su https://wiki.it39.su) —
одним из лучших в своей области решений для операторов связи: абоненты,
тарифы, RADIUS, оборудование, склад, СОРМ. Совместимость проверена на реальных
OLT: работает без дополнительных модулей.

Отдельного протокола для биллинга нет — используется тот же HTTP/JSON API.
Модуль оборудования биллинга периодически запрашивает `GET /api/status` и:

- показывает состояние OLT и всех ONU в карточке оборудования;
- привязывает ONU к абоненту по серийному номеру (SN ↔ CPE MAC);
- пишет уровни Rx/Tx ONU в график сигналов;
- опрашивает удалённые площадки через агентов (адрес `IP:порт` из карточки).

SNMP для этого не нужен: у таких стиков его просто нет. Запись (включение и
выключение ONU) выполняется через `POST /api/onu/action`.

## API

Basic-авторизация, JSON. Основное:

| Метод | Путь | Назначение |
|---|---|---|
| GET | `/api/status` | состояние всех OLT и ONU |
| GET | `/api/read?olt=&page=&reg=&idx=` | чтение регистра (диагностика) |
| GET | `/api/catalog` | каталог команд (id, имя, риск) |
| POST | `/api/command` | выполнить команду каталога |
| POST | `/api/onu/action` | `activate` / `deactivate` ONU |
| GET | `/api/agents` | состояние агентов |
| POST | `/api/agents` | добавить/обновить агента |
| DELETE | `/api/agents?name=` | удалить агента |
| GET | `/api/discover?iface=` | поиск OLT broadcast-запросом |
| GET/POST/DELETE | `/api/olts` | список OLT площадки |

У агента дополнительно `GET /api/health`.

## Безопасность и ограничения

- Сервис работает от root: нужен `AF_PACKET`. Доступ к порту закрывайте
  firewall'ом, оставляйте только доверенные сети.
- Пароль Basic-авторизации хранится в конфиге (права 600). Перед сохранением
  конфига создаётся резервная копия.
- Команды записи выключены по умолчанию (`allow_write: false`). Опасные
  команды (перезагрузка, работа с flash, сброс пароля) помечены в интерфейсе.
- На проверенных прошивках канал OMCI снаружи недоступен: VLAN на ONU этим
  инструментом не настраивается. Чтение и включение/выключение ONU работают.
- Коммутатор между сервером и стиком должен пропускать кадры `0x88B6`;
  часть устройств (например, некоторые MikroTik) их не пропускает и годится
  только как L2-транспорт. Проверяйте на своей модели.
- Только Linux для агентов (AF_PACKET). Windows/macOS не поддерживаются.

Публикуется как есть, без гарантий. Протокол стика закрытый; карта регистров
получена реверсом и может отличаться на других прошивках.
