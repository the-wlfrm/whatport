# whatport

<<<<<<< Updated upstream
Многопоточный TCP-сканер портов и banner grabber на Python 3.12+. Поддерживает TCP Connect и SYN-сканирование, проверку доступности хоста и определение сервисов по баннерам с резервной базой из Nmap.

## Возможности

- Многопоточное сканирование портов через ThreadPoolExecutor с настройкой числа потоков и таймаута.
- Два режима сканирования:
  - TCP Connect (по умолчанию, без прав root).
  - TCP SYN (-sS, через scapy, требует права root; при отсутствии scapy переключается на TCP Connect).
- Проверка доступности хоста: TCP-проверка портов 80, 443, 22, 445 перед сканированием (-sn только для проверки, -Pn для пропуска).
- Banner grabbing и определение сервисов (`-sV`): распознает сервисы и версии по сигнатурам баннеров, а при отсутствии совпадения берет название из conf/nmap_services.json (6 520 записей).
- Гибкое указание портов: одиночные порты и диапазоны через запятую (22,80,1000-1024).

## Требования

- Python >= 3.12
- scapy >= 2.8.0 (нужен только для режима -sS; для TCP Connect хватает стандартной библиотеки)
- Права root / администратора для SYN-сканирования (-sS)
=======
![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![Poetry](https://img.shields.io/badge/Poetry-2.x-60A5FA?logo=poetry&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-2.8%2B%20(optional)-2E7D32)
![Purpose](https://img.shields.io/badge/Purpose-Educational-informational)

Многопоточный TCP-сканер портов и banner grabber на **Python 3.12+**. Поддерживает **TCP Connect** и **SYN-сканирование**, проверку доступности хоста и определение сервисов по сигнатурам баннеров с резервной базой из Nmap.

---

## Возможности

- **Многопоточное сканирование** через `ThreadPoolExecutor` с настройкой числа потоков (`-T`) и таймаута (`-t`).
- **Два режима сканирования**:
  - **TCP Connect** — режим по умолчанию, работает на стандартной библиотеке без прав `root`.
  - **TCP SYN (`-sS`)** — полуоткрытое сканирование через `scapy` (требуются права `root`; если `scapy` не установлен, автоматически переключается на TCP Connect).
- **Проверка доступности хоста**: TCP-проба портов `80`, `443`, `22`, `445` перед сканированием (`-sn` — только проверка, `-Pn` — пропустить проверку).
- **Banner grabbing и определение сервисов (`-sV`)**: распознаёт сервисы и версии по 16 регулярным выражениям из [`conf/banner.py`](conf/banner.py), а при отсутствии совпадения берёт название из [`conf/nmap_services.json`](conf/nmap_services.json) (6 520 записей).
- **Гибкое указание портов**: одиночные порты и диапазоны через запятую (например, `22,80,1000-1024`).

---

## Архитектура и связи

Ниже показан полный поток данных от запуска CLI до вывода результатов, а также офлайн-связь обновления словаря сервисов Nmap:

```mermaid
flowchart LR
    CLI["main.py<br/>CLI &amp; argparse"] --> DNS["socket.gethostbyname()<br/>DNS-резолв"]
    DNS --> PING{"ping_host()<br/>TCP 80,443,22,445"}
    PING -- "-sn" --> EXIT_PING["Вывод up/down"]
    PING -- "хост доступен<br/>или -Pn" --> PARSE["parse_ports()<br/>парсинг диапазонов"]
    PARSE --> POOL["ThreadPoolExecutor<br/>scan_host()"]

    POOL -- "по умолчанию" --> TCP["tcp_connection_scan()<br/>socket.connect_ex()"]
    POOL -- "-sS (scapy)" --> SYN["syn_scan()<br/>SYN → SYN/ACK → RST"]

    TCP & SYN -- "state == open<br/>и флаг -sV" --> GRAB["banner_grabbing()<br/>HEAD / HTTP/1.1 или CRLF"]
    GRAB --> DETECT["detect_service()"]
    DETECT -->|"1. Regex-сигнатуры"| BANNER["conf/banner.py<br/>identify_service()"]
    DETECT -->|"2. Fallback по порту"| JSON[("conf/nmap_services.json<br/>6 520 портов")]
    POOL -. "загрузка словаря" .-> JSON

    DETECT --> OUT["stdout<br/>PORT / state / service / banner"]

    NMAP_SYS[("Системный файл<br/>nmap-services")] -. "офлайн-обновление" .-> PARSER["parse_nmap/nmap_services.py<br/>parse_nmap_services()"]
    PARSER -. "генерация" .-> JSON
```

<details>
<summary><strong>Сравнение режимов сканирования (TCP Connect vs TCP SYN)</strong></summary>

| Параметр | TCP Connect (по умолчанию) | TCP SYN (`-sS`) |
| :--- | :--- | :--- |
| Функция в `main.py` | `tcp_connection_scan()` | `syn_scan()` |
| Механизм | Полное TCP-рукопожатие (`socket.connect_ex`) | Отправка `SYN` через `scapy.sr1`, при `SYN+ACK` отправляется `RST` |
| Зависимости | Только stdlib (`socket`) | `scapy >= 2.8.0` (иначе fallback на TCP Connect) |
| Права `root` | Не требуются | Требуются (`sudo`) |
| Возвращаемые статусы | `open`, `closed`, `filtered`, `error` | `open`, `closed`, `filtered`, `error` |

</details>

<details>
<summary><strong>Как определяется сервис при флаге <code>-sV</code> (16 сигнатур)</strong></summary>

Для каждого открытого порта `banner_grabbing()` устанавливает TCP-соединение, отправляет `HEAD / HTTP/1.1` на веб-порты (`80`, `443`, `8000`, `8080`, `8443`, `8888`) или `\r\n` на остальные, читает до `2048` байт и обрезает ответ до `200` символов.

Далее `detect_service()` выполняет двухуровневое определение:

1. **Сигнатуры в [`conf/banner.py`](conf/banner.py)** (`BANNER_PATTERNS`):
   - **Удалённый доступ**: `SSH` (с версией), `VNC` (версия `RFB`), `Telnet`
   - **Веб**: `HTTP` (с заголовком `Server`, если присутствует)
   - **Почта и файлы**: `SMTP`, `FTP` (`vsFTPd`, `ProFTPD`, `Pure-FTPd`, `FileZilla`), `POP3`, `IMAP`
   - **БД и кэш**: `MySQL` (с версией), `Redis` (по ошибкам и `redis_version`), `MongoDB`, `PostgreSQL`, `Memcached` (с версией)
   - **Сеть**: `SMB`
2. **Резервная база [`conf/nmap_services.json`](conf/nmap_services.json)**: если баннер не пришёл или не подошёл ни под один шаблон, сервис берётся по номеру порта (иначе `unknown`).

</details>

---

## Требования

- **Python** `>= 3.12`
- **Scapy** `>= 2.8.0` *(нужен только для режима `-sS`; для TCP Connect достаточно стандартной библиотеки)*
- Права `root` / администратора *(только для SYN-сканирования `-sS`)*

---
>>>>>>> Stashed changes

## Установка

Клонируйте репозиторий:

<<<<<<< Updated upstream
git clone https://github.com/the-wlfrm/whatport.git
cd whatport

Через Poetry:

poetry install

Или без Poetry (если нужен только базовый запуск и scapy):

pip install scapy

## Использование

Запускайте скрипт из корня репозитория, чтобы корректно загружался файл conf/nmap_services.json.

python3 main.py <target> [опции]
=======
```bash
git clone https://github.com/the-wlfrm/whatport.git
cd whatport
```

Установка через **Poetry**:

```bash
poetry install
```

Или без Poetry (если нужен только базовый запуск и `scapy`):

```bash
pip install scapy
```

---

## Использование

> [!NOTE]
> Запускайте скрипт из **корня репозитория**, чтобы корректно подгружался относительный путь `conf/nmap_services.json`.

```bash
python3 main.py <target> [опции]
```
>>>>>>> Stashed changes

### Аргументы CLI

| Флаг | По умолчанию | Описание |
<<<<<<< Updated upstream
| --- | --- | --- |
| target | обязательный | Целевой хост или IP-адрес |
| -p, --ports | 21,22,23,25,53,80,110,139,143,443,445,3306,3389,8080 | Порты и диапазоны (например, 22,80,1000-1024) |
| -T, --threads | 100 | Количество потоков (минимум 1) |
| -t, --timeout | 1.0 | Таймаут соединения в секундах (минимум 0.1) |
| -sS, --syn | выкл | SYN-сканирование через scapy (нужен root) |
| -sV | выкл | Сбор баннеров и определение сервисов |
| -sn, --ping | выкл | Только проверка доступности хоста без сканирования портов |
| -Pn, --no-ping | выкл | Пропустить проверку доступности и сканировать принудительно |

### Примеры

Сканирование стандартного набора из 14 портов:

python3 main.py 192.168.1.1

Сканирование выбранных портов и диапазона с определением сервисов:

python3 main.py 192.168.1.1 -p 22,80,443,8000-8080 -sV

SYN-сканирование с пропуском проверки доступности и увеличенным таймаутом:

sudo python3 main.py 192.168.1.1 -p 1-1024 -sS -Pn -t 2.0 -T 50

Только проверка, отвечает ли хост на TCP-порты 80, 443, 22, 445:

python3 main.py example.com -sn

### Пример вывода

В консоль попадают открытые порты и первая строка баннера (если передан -sV):

=======
| :--- | :--- | :--- |
| `target` | *обязательный* | Целевой хост или IP-адрес |
| `-p`, `--ports` | `21,22,23,25,53,80,110,139,143,443,445,3306,3389,8080` | Порты и диапазоны через запятую (например, `22,80,1000-1024`) |
| `-T`, `--threads` | `100` | Количество потоков (минимум `1`) |
| `-t`, `--timeout` | `1.0` | Таймаут соединения в секундах (минимум `0.1`) |
| `-sS`, `--syn` | выкл | SYN-сканирование через `scapy` (нужен `root`) |
| `-sV`, `--script=banner` | выкл | Сбор баннеров и определение сервисов |
| `-sn`, `--ping` | выкл | Только проверка доступности хоста без сканирования портов |
| `-Pn`, `--no-ping` | выкл | Пропустить проверку доступности и сканировать принудительно |

### Примеры запуска

Сканирование стандартного набора из 14 портов:

```bash
python3 main.py 192.168.1.1
```

Сканирование выбранных портов и диапазона с определением сервисов:

```bash
python3 main.py 192.168.1.1 -p 22,80,443,8000-8080 -sV
```

SYN-сканирование с пропуском проверки доступности и увеличенным таймаутом:

```bash
sudo python3 main.py 192.168.1.1 -p 1-1024 -sS -Pn -t 2.0 -T 50
```

Только проверка, отвечает ли хост на TCP-порты `80`, `443`, `22`, `445`:

```bash
python3 main.py example.com -sn
```

### Пример вывода

В консоль выводятся открытые порты и первая строка баннера (при переданном `-sV`):

```text
>>>>>>> Stashed changes
PORT 22/tcp open       ssh (OpenSSH_9.6p1)
└─ SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13
PORT 80/tcp open       http (nginx/1.24.0)
└─ HTTP/1.1 200 OK
<<<<<<< Updated upstream

## Как определяется сервис

При флаге -sV сканер подключается к открытому порту, отправляет HEAD / HTTP/1.1 на веб-порты (80, 443, 8000, 8080, 8443, 8888) или \r\n на остальные, после чего читает до 2048 байт ответа.

1. Сначала ответ проверяется по регулярным выражениям в conf/banner.py:
   - Удаленный доступ: SSH (с версией), VNC (версия RFB), Telnet
   - Веб: HTTP (с заголовком Server, если он есть)
   - Почта и передача файлов: SMTP, FTP (vsFTPd, ProFTPD, Pure-FTPd, FileZilla), POP3, IMAP
   - Базы данных и кэш: MySQL (с версией), Redis (с версией), MongoDB, PostgreSQL, Memcached (с версией)
   - Сеть: SMB
2. Если баннер не пришел или не подошел под сигнатуры, сервис берется по номеру порта из conf/nmap_services.json.

## Структура проекта

whatport/
├── main.py                     # Точка входа CLI, движок сканирования и banner grabbing
├── conf/
│   ├── banner.py               # Сигнатуры сервисов и функция identify_service()
│   └── nmap_services.json      # Словарь соответствия портов и сервисов из Nmap
├── parse_nmap/
│   └── nmap_services.py        # Конвертер системного nmap-services в JSON
├── pyproject.toml              # Конфигурация Poetry и зависимости
└── poetry.lock                 # Lock-файл Poetry

## Обновление базы сервисов

Если на системе установлен Nmap, словарь conf/nmap_services.json можно пересобрать скриптом parse_nmap/nmap_services.py. По умолчанию он читает /opt/homebrew/share/nmap/nmap-services (macOS Homebrew); для Linux передайте путь /usr/share/nmap/nmap-services в parse_nmap_services(filepath=...):

python3 parse_nmap/nmap_services.py

## Ограничения

- Проверка доступности хоста (-sn и стандартная предпроверка) выполняется через TCP-подключение к портам 80, 443, 22, 445, а не через ICMP. Если эти порты закрыты, используйте -Pn.
- При сборе баннеров на портах 443 и 8443 используется обычный TCP без TLS-рукопожатия.

## Дисклеймер

Учебный инструмент. Сканируйте только те хосты и сети, которыми владеете или на проверку которых получили явное разрешение.
=======
```

---

## Структура проекта

```text
whatport/
├── main.py                     # Точка входа CLI, движок сканирования и banner grabbing
├── conf/
│   ├── banner.py               # 16 regex-сигнатур сервисов и identify_service()
│   └── nmap_services.json      # Словарь соответствия портов и сервисов из Nmap (6 520 записей)
├── parse_nmap/
│   ├── __init__.py
│   └── nmap_services.py        # Конвертер системного файла nmap-services в JSON
├── pyproject.toml              # Конфигурация Poetry и зависимости
└── poetry.lock                 # Lock-файл Poetry
```

---

## Обновление базы сервисов

Если в системе установлен Nmap, словарь `conf/nmap_services.json` можно пересобрать с помощью скрипта `parse_nmap/nmap_services.py`. По умолчанию он читает `/opt/homebrew/share/nmap/nmap-services` (macOS Homebrew); для Linux передайте `/usr/share/nmap/nmap-services` в `parse_nmap_services(filepath=...)`:

```bash
python3 parse_nmap/nmap_services.py
```

---

## Ограничения

> [!WARNING]
> - Проверка доступности хоста (`-sn` и стандартная предпроверка) выполняется через TCP-подключение к портам `80`, `443`, `22`, `445`, а не через ICMP. Если эти порты закрыты или фильтруются, используйте `-Pn`.
> - При сборе баннеров на портах `443` и `8443` используется обычный TCP-сокет без TLS-рукопожатия.

---

## Дисклеймер

> [!CAUTION]
> Учебный инструмент. Сканируйте только те хосты и сети, которыми владеете или на проверку которых получили явное разрешение.
>>>>>>> Stashed changes
