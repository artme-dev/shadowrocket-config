# custom-network

Управление сетевой цепочкой для Mac и iPhone: какой трафик через какой вход и
выход идёт, как это собирается в профили Shadowrocket и чем защищено на Mac.

Текущее состояние, принятые решения и ближайшие проверки описаны в
[docs/HANDOFF.md](docs/HANDOFF.md). Правила работы с репозиторием — в
[AGENTS.md](AGENTS.md).

## Цепочка

```text
OpenAI, Claude → вход (VPN) → выход (ISP с закреплённым IP) → сервис
остальное      → вход (VPN)                                 → сайт
DIRECT         →                                              сайт
```

OpenAI и Claude должны видеть только закреплённый выходной IP. Если цепочка
недоступна, эти категории блокируются, а не уходят через другой адрес.
Подробная схема групп и правил — в [profiles/README.md](profiles/README.md).

## Что где лежит

| Папка | Назначение |
| --- | --- |
| `profiles/` | Что мы хотим получить: состав входов и маршруты, базовые правила, списки серверов подписок, локальные секреты |
| `tools/` | Обновление (`refresh.py`), отбор серверов (`survey.py`), диагностика (`netcheck.py`), сборщики и пробы |
| `.claude/skills/` | Скиллы Claude Code для этого репозитория |
| `mac-guards/` | Watcher и системный kill switch на Mac |
| `mac-status/` | AI Network — монитор в строке меню, только просмотр |
| `docs/` | Состояние, инциденты, исследования, архив измерений |
| `out/` | Не в Git: собранные профили, снимки подписок, отчёты, архив |

## Что публикуется

| | Персональный профиль | Подписки с серверами |
| --- | --- | --- |
| Для кого | свои Mac и iPhone | семья (`artem-public`), прежняя личная (`artem-personal`) |
| Содержимое | серверы, правила, цепочки через ISP | только серверы Blanc |
| Исходник | `profiles/personal.json`, `profiles/base.conf` | `profiles/subscriptions.json` |
| Сборка | `tools/build_personal.py` | `tools/build_subscriptions.py` |
| Куда | secret Gist, файл `artme.conf` | secret Gist на каждую подписку |

Обе публикации идут в гисты аккаунта `artme-dev`. Ссылки на них не меняются:
после публикации достаточно обновить Config или подписку в Shadowrocket.

## Команды

Запускать из корня репозитория.

Обновление — два разных действия:

```sh
uv run tools/refresh.py            # техническое: свежие ключи для тех же серверов; собрать, проверить, показать отличия
uv run tools/refresh.py --publish  # то же и опубликовать то, что прошло проверку
uv run tools/survey.py             # логическое: замерить все серверы подписок и предложить состав
uv run tools/survey.py --chain     # плюс цепочка через ISP для AI-входов (не чаще необходимого)
```

`refresh.py` не меняет состав серверов и правила: подписки провайдеров — это
снимки, ключи в них устаревают, и опубликованный профиль перестаёт работать без
единой правки здесь. Кандидат публикуется, только если основная AI-цепочка через
него отдаёт закреплённый IP. Каждый запуск остаётся в `out/refresh/<время>/`.

`survey.py` ничего не меняет: он даёт таблицу и предложение, а состав в
`profiles/personal.json` и `profiles/subscriptions.json` правит человек. В Claude
Code этим занимаются скиллы `/config-refresh` и `/config-tune`.

Отдельные шаги, если нужен только один:

```sh
uv run tools/build_personal.py                              # собрать out/artme.conf
uv run tools/build_subscriptions.py --dry-run               # собрать подписки в out/subscriptions/
GH_TOKEN=$(gh auth token -u artme-dev) uv run tools/build_personal.py --publish
```

Гисты принадлежат `artme-dev`. `refresh.py` берёт его токен сам; отдельным
сборщикам его передают через `GH_TOKEN`, чтобы не переключать аккаунт `gh`
глобально.

## Когда сеть не работает

```sh
python3 tools/netcheck.py            # вся лестница и вывод, какое звено сломано
python3 tools/netcheck.py live       # что приложения видят сейчас через Shadowrocket
python3 tools/netcheck.py link       # физическая сеть до VPN
python3 tools/netcheck.py entries    # каждый VPN-вход отдельно, мимо Shadowrocket
python3 tools/netcheck.py chain      # вход → ISP → сервис отдельно, мимо Shadowrocket
python3 tools/netcheck.py guards     # watcher и kill switch
python3 tools/netcheck.py history    # что и когда ломалось по журналу watcher
```

Проверка ничего не меняет и работает без Claude: нужны системный `python3`,
`curl`, `sing-box` и `xray` (`brew install sing-box xray`; xray поднимает входы
с транспортом XHTTP, которого в sing-box нет). Это важно, потому что сам Claude ходит через ту же цепочку.
`--deep` добавляет резервные ISP-входы и загрузку 1 МБ. Через `uv run`
неработающие входы дополнительно проверяются со свежими ключами из подписки —
так видно, устарел ли опубликованный профиль. В Claude Code то же делает скилл
`/net-check`, который ещё и объясняет результат.

Более узкие пробы:

```sh
python3 tools/probe_isp_exit.py --route OPENAI --target chatgpt  # выход ISP через текущий маршрут ОС
uv run tools/probe_blanc_exits.py Загреб Париж                   # откуда выходит трафик через серверы Blanc
python3 mac-guards/guard.py watch                                # фактический IP для OpenAI и Claude, без закрытия приложений
```

`tools/validate_personal.py` проверяет собранный профиль и вызывается сборщиком
автоматически. Общий код лежит в `tools/sources.py` (подписки и снимки) и
`tools/probing.py` (пробы мимо туннеля и через изолированный sing-box). Установка и проверка защиты Mac описаны в
[mac-guards/README.md](mac-guards/README.md), сборка монитора — в
[mac-status/README.md](mac-status/README.md).

## Секреты

Удалённый репозиторий на GitHub публичный. В Git нет ссылок подписок, паролей,
ключей и собранных профилей:

- `profiles/secrets.local.json` — ссылки подписок провайдеров, закреплённые узлы, реквизиты ISP;
- `profiles/publish.local.json` — владелец и гист персональной публикации;
- `out/` — всё собранное и измеренное.

Изменение исходников в Git само ничего не публикует: нужны сборка, публикация
и обновление на устройстве.
