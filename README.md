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
| `tools/` | Сборка, проверка и публикация профилей; пробы входов и выхода |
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

```sh
uv run tools/build_personal.py                              # собрать out/artme.conf
uv run tools/build_personal.py --publish                    # собрать и опубликовать
uv run tools/build_subscriptions.py --dry-run               # собрать подписки в out/subscriptions/
uv run tools/build_subscriptions.py --profile artem-public  # собрать и опубликовать одну
```

Публикация проверяет, что активный аккаунт `gh` совпадает с владельцем гистов.
Чтобы не переключать аккаунт глобально:

```sh
GH_TOKEN=$(gh auth token -u artme-dev) uv run tools/build_personal.py --publish
```

Проверки отдельных звеньев:

```sh
python3 tools/probe_isp_exit.py --route OPENAI --target chatgpt  # выход ISP через текущий маршрут ОС
uv run tools/probe_blanc_exits.py Загреб Париж                   # откуда выходит трафик через серверы Blanc
python3 mac-guards/guard.py watch                                # фактический IP для OpenAI и Claude, без закрытия приложений
```

`tools/benchmark_entries.py` сравнивает входы по снимку узлов через изолированный
sing-box; `tools/validate_personal.py` проверяет собранный профиль и вызывается
сборщиком автоматически. Установка и проверка защиты Mac описаны в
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
