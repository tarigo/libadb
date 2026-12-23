# libadb

[![CI](https://github.com/tarigo/libadb/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/tarigo/libadb/actions/workflows/ci.yml)
[![покрытие](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/tarigo/libadb/badge-data/coverage.json)](https://github.com/tarigo/libadb/actions/workflows/ci.yml)

Низкоуровневая библиотека проводного протокола ADB (Android Debug Bridge)
для Rust.

Общается с устройством напрямую по TCP или USB — без форка `adbd`, без
бинарника `adb` и без зависимости от platform-tools. Поддерживает
устройства на Android 9 и новее. Ядро `no_std + alloc`, опциональные
async-рантаймы; отдельный крейт `libadb-ffi` предоставляет C ABI.

**Статус:** pre-1.0 — публичный API может меняться несовместимо вплоть до релиза 1.0.

[English](README.md) · Русский

## Воркспейс

Репозиторий — Cargo-воркспейс с двумя публикуемыми крейтами:

| Крейт        | Тип                             | Назначение                              |
|--------------|---------------------------------|-----------------------------------------|
| `libadb`     | `rlib`                          | Ядро протокола, `no_std + alloc`        |
| `libadb-ffi` | `cdylib` / `staticlib` / `rlib` | C ABI поверх `libadb`                   |

`libadb` собирается только как `rlib`, поэтому потребитель в режиме
`no_std + alloc` не тащит требования линковки `cdylib` / `staticlib`
(глобальный аллокатор, panic handler). Эти требования живут в
`libadb-ffi`.

## Feature-флаги (`libadb`)

| Флаг    | Что включает                                                            |
|---------|-------------------------------------------------------------------------|
| `tokio` | Транспорт поверх `tokio::net::TcpStream` (по умолчанию)                 |
| `smol`  | Транспорт поверх `smol::net::TcpStream`; сочетается с `tokio`           |
| `nusb`  | USB-транспорт на базе `nusb` (чистый Rust); сочетается с `rusb`         |
| `rusb`  | USB-транспорт на базе `rusb` (libusb); сочетается с `nusb`              |
| `usb`   | Удобный алиас — включает USB-бэкенд по умолчанию (`nusb`)               |
| `split` | Полнодуплексная пара `Reader`/`Writer` без встроенного рантайма (подтягивает `std`); включается всеми фичами выше |
| `runtime` | Ставится фичами `tokio` и `smol`, а не вручную: позволяет примерам потребовать любой из двух рантаймов |
| `keys`  | Встроенный RSA-ключ хоста (`keys::AdbKey`): генерация, чтение и запись PKCS#8, кодирование публичного ключа в формате ADB; `no_std + alloc` |
| `host-keys` | `keys::store` поверх `keys`: чтение `~/.android/adbkey` либо генерация и сохранение; подтягивает `std` |
| `tls`   | ADB поверх TLS — беспроводная отладка Android 11+; включает `keys` и `split`, подтягивает `std` |
| `pairing` | `adb pair`: завести ключ на устройстве, которое его не видело; включает `tls` |

Фичи аддитивны: собирается любая комбинация. Какой рантайм открывает
сокет и какой бэкенд — USB-устройство, задаётся типами-параметрами
(`transport::runtime::Runtime`, `transport::UsbBackend`), а не фичами,
поэтому соседний крейт, включивший `smol` или `rusb`, не подменит
ничего вашему коду. Чтобы использовать libusb, отключите дефолты и
включите `rusb` напрямую:

```toml
libadb = { version = "0.10", default-features = false, features = ["tokio", "rusb"] }
```

Ядро крейта — `no_std + alloc`; любая рантайм-фича подтягивает `std`.

## Быстрый старт

```toml
[dependencies]
libadb = { version = "0.10", features = ["tokio"] }
```

Разовая команда через `shell::v2`:

```rust,ignore
use libadb::shell::v2;
use libadb::{Connection, ConnectionConfig, Feature, HostBanner, TokioTcp};

let tcp = tokio::net::TcpStream::connect("127.0.0.1:5555").await?;
tcp.set_nodelay(true)?; // ADB болтлив: Нейгл стоит round-trip на каждый обмен
let transport = TokioTcp::new(tcp);

let mut conn = Connection::connect(
    transport,
    auth, // ваша реализация `libadb::auth::Authenticator`
    HostBanner::Features(&[Feature::ShellV2]),
    ConnectionConfig::new(),
).await?;

let mut rx = [0u8; 64 * 1024];
let out = v2::exec(&mut conn, "getprop ro.product.model", &mut rx).await?;
println!("{}", core::str::from_utf8(&out.stdout)?);
```

`HostBanner` — то, что хост объявляет о себе в CNXN: список фич, как
здесь, `HostBanner::default()` — всё, что реализует библиотека, или
`HostBanner::Raw` — собственные байты. `ConnectionConfig::new()`
оставляет десктопные лимиты; как их ужать — в разделе «Бюджет памяти»
ниже.

`Authenticator` — пользовательский трейт, но с фичей `keys` крейт даёт
готовую реализацию: `keys::AdbKey` разбирает ключ, который `adb` держит
в `~/.android/adbkey`, то есть переиспользует доверие устройства, либо
генерирует собственный — установленный `adb` при этом не нужен вовсе.
С фичей `host-keys` крейт ещё и сам находит и пишет эти файлы:

```rust,ignore
use libadb::keys::{store, KeyName};

// `rng` — любой `CryptoRngCore`: `OsRng` на хосте, аппаратный TRNG на
// микроконтроллере. При загрузке из него читают один раз — засеять
// генератор, которым ключ дальше ослепляет каждую подпись; генерация
// же черпает энтропию весь перебор простых, а потом ещё и на посев.
// И там и там заимствование заканчивается вместе с конструктором.
// Переиспользовать ~/.android/adbkey либо создать его — устройство
// один раз спросит подтверждение, ровно как и для adb.
let auth = store::load_or_generate(&dir, &mut rng, KeyName::new("user@host")?)?;
```

Каталог всегда передаётся параметром: библиотека не читает окружение и
не выбирает пути сама. Существующий ключ переиспользуется нетронутым, а
нечитаемый — это ошибка, а не повод затереть ключ, которому устройство,
возможно, уже доверяет.

Без `std` — на микроконтроллере — то же самое делает `keys::AdbKey`
напрямую, оставляя сохранение вам: `generate` принимает любой CSPRNG,
`to_pkcs8_der` вместе с `encode_key_record` укладывают ключ — с
контрольной суммой — в область флеша без файловой системы, а
`public_key_line()` даёт строку `adbkey.pub`. Крейты `rsa` и `zeroize`,
чьими типами говорит это API, реэкспортированы как
`libadb::keys::{rsa, zeroize}`: версию нужно согласовать одну, а не
угадывать её в своём манифесте.

Чтобы узнать, доверяет ли устройство ключу, не вызывая на его экране
диалог «Разрешить отладку по USB?», верните `false` из
`Authenticator::offer_public_key`: устройство, которое ключа не знает,
завершит рукопожатие ошибкой `AuthError::KeyNotTrusted`, а сам ключ так
и не покинет хост.

## Бюджет памяти

`ConnectionConfig` ограничивает всё, что библиотека выделяет на одно
соединение:

| Поле                    | По умолчанию (`new()`) | `embedded()` | На что влияет                                          |
|-------------------------|------------------------|--------------|--------------------------------------------------------|
| `max_payload`           | 1 МиБ                  | 8 КиБ        | объявляется в CNXN — потолок одного входящего пакета   |
| `initial_ack_bytes`     | 32 МиБ                 | 32 КиБ       | кредит delayed-ACK, выдаваемый на канал                |
| `max_rx_per_channel`    | без лимита             | 64 КиБ       | предохранитель на буферизацию непрочитанного канала    |
| `max_channels`          | 32                     | 32           | слоты таблицы каналов, выделяемые сразу целиком        |
| `max_banner_properties` | 64                     | 64           | сколько свойств может нести баннер устройства          |

```rust,ignore
use libadb::{Connection, ConnectionConfig, Feature, HostBanner};

let conn = Connection::connect(
    transport,
    auth,
    HostBanner::Features(&[Feature::ShellV2]),
    ConnectionConfig::embedded(),
).await?;
```

Значения по умолчанию повторяют поведение `adb` на десктопе. На
микроконтроллере они не подходят: устройство вправе воспользоваться
объявленным 1 МиБ, а такой пакет приёмнику нужно удержать целиком —
при паре сотен килобайт RAM уже одиночный WRTE в 64 КиБ исчерпывает
память. Поскольку adbd никогда не превышает объявленный хостом размер,
`embedded()` (или `new().with_max_payload(…)`) удерживает расход в
заданных рамках.

## Версия протокола

Библиотека предлагает `0x0100_0001` в своём CNXN и затем принимает
`min(своя, устройства)`; результат доступен через
`Connection::protocol_version()`. Ровно с этой версии ADB отказался от
контрольных сумм полезной нагрузки, поэтому дальше исходящие пакеты
уходят с нулевым `data_check` — так же поступает и сам `adb`.

Два намеренных исключения сохраняют совместимость со старыми
устройствами: пакеты хендшейка (CNXN, AUTH) по-прежнему считаются с
суммой, поскольку версия устройства ещё неизвестна, а входящий
ненулевой `data_check` всегда проверяется. Устройство, сообщившее
`0x0100_0000`, получает трафик с контрольными суммами целиком.

Подсчёт суммы — полный проход по каждой полезной нагрузке. На
микроконтроллере он и составляет основную стоимость записи в канал:
отказ от суммы ускорил `write_stdin` на 32 КиБ примерно вчетверо.

## Поддерживаемые сервисы

| Модуль        | Имя на проводе               | Комментарий                       |
|---------------|------------------------------|-----------------------------------|
| `shell::v1`   | `shell:`                     | Смешанные stdout/stderr, без кода выхода |
| `shell::v2`   | `shell,v2,…:`                | Кадры stdout/stderr/exit, PTY и изменение размера окна |
| `exec`        | `exec:`                      | Бинарно-чистый stdout, PTY в raw-режиме, без кода выхода |
| `cmd`         | `abb_exec`/`abb`/`shell:cmd` | Автовыбор наиболее подходящего сервиса |
| `abb`         | `abb_exec:`, `abb:`          | Android Binder Bridge (Android 10+) |
| `logcat`      | `shell,v2,raw:logcat -B …`   | Бинарные записи logcat, распарсенные |
| `sync`        | `sync:`                      | `STAT`/`LIST`/`SEND`/`RECV`, v1 и v2 |
| `track_app`   | `track-app:`                 | Стриминг снапшотов debuggable-процессов |
| `reverse`     | `reverse:…`                  | Правила обратного проброса; входящие каналы — `accept_incoming` (при `Reader::run` — `Writer::listen_incoming`) |

## Ограничения

- Беспроводной отладке Android 11+ нужна фича `tls` и
  `Connection::connect_tls`; в C ABI — собственная фича `tls` у
  `libadb-ffi` и обычный `adb_connect`. Без неё устройство отвечает на
  рукопожатие пакетом `STLS`, и `connect` возвращает
  `ProtocolError::TlsRequired` (из C — `ADB_ERR_TLS_REQUIRED`).
- `connect_tls` и `adb_connect` обслуживают устройство, которое не
  просит TLS, в открытую. `Connection::connect_tls_only`, а из C —
  `ADB_CONNECT_REQUIRE_TLS` через `adb_connect_with_options`, отказывают
  такому устройству до того, как для него что-либо подписано. Подлинность
  устройства не проверяет ни тот, ни другой: из C и с
  `TlsClientConfig::adb` его сертификат принимается на веру, как и в
  `adb`. Из Rust проверить его может конфигурация `rustls` со своим
  верификатором, переданная через `TlsClientConfig::from_rustls`.
- Сопряжению `adb pair` нужна фича `pairing` — и у `libadb-ffi` тоже,
  где она добавляет `adb_pair`. Ключ, которому устройство уже доверяет,
  подтверждённый по USB, принимается по TLS и без неё: adbd сверяет оба
  с одним хранилищем.
- Порт беспроводной отладки меняется при каждом включении режима, а
  обнаружения по DNS-SD в крейте нет, так что порт задаёт вызывающий.
- При согласованном delayed ack пакет `OKAY` обязан нести 4-байтовый
  кредит, как всегда делает adbd из AOSP; операция, получившая OKAY
  без кредита, завершается ошибкой `ShortReadyPayload`, а не
  угадыванием бюджета.
- Безопасной отмены USB-чтения посреди передачи нет ни у одного
  бэкенда: `select` срабатывает между чтениями (см.
  `ReadCancelSafety`), а прерванное чтение жертвует соединением.
  `rusb` блокирует поток, на котором идёт передача, — поток пула
  рантайма либо самого вызывающего на `Inline` и на `Tokio` вне
  активного Tokio-рантайма, — пока устройство не ответит или не
  отвалится; `nusb` ждёт, не занимая поток ОС.

Сквозные примеры — в [`libadb/examples/`](libadb/examples/)
(`cargo run -p libadb --example shell_v2 -- 127.0.0.1:5555 …`).

## Транспорты

- `TokioTcp` — обёртка над `tokio::net::TcpStream`
- `SmolTcp` — обёртка над `smol::net::TcpStream`
- `transport::nusb::UsbTransport` / `transport::rusb::UsbTransport` —
  USB-транспорты с поиском устройства по VID:PID или серийнику, по
  одному на бэкенд. Оба реализуют `embedded_io_async::{Read, Write}` +
  `libadb::Splittable` и открываются одной точкой входа
  `connect::<Runtime, Backend>("usb://…")` (энумерация вынесена в blocking-пул
  рантайма, чтобы не блокировать executor). Отличаются компромиссами —
  чисто-Rust `nusb` делает асинхронные bulk-передачи через собственный
  IO-бэкенд, `rusb`/libusb оборачивает блокирующие — и enum'ами ошибок
  (`UsbError`, `UsbConnectError` содержат разные варианты и оборачивают
  разные нижележащие типы), поэтому смена бэкенда затрагивает код,
  который называет эти типы.
- Любой тип, реализующий `embedded_io_async::{Read, Write}` +
  `libadb::Splittable`, работает как свой транспорт; модулям сервисов
  нужен ещё `transport::ReadCancelSafety`, по которому `select` знает,
  можно ли бросить чтение на полпути

Рантайм и бэкенд выбираются в месте вызова, поэтому в сборке могут
жить сразу все:

```rust,ignore
use libadb::transport::{any, common::NoUsb, nusb::Nusb, rusb::Rusb};
use libadb::transport::runtime::{Smol, Tokio};

let a = any::connect::<Tokio, Nusb>("usb://18d1:4ee7").await?;
let b = any::connect::<Smol, Rusb>("usb://serial/ABC123").await?;

// `NoUsb` — это выбор, а не свойство сборки: оба бэкенда выше
// скомпилированы, и вызов всё равно падает в рантайме, потому что
// запрошен ни один из них.
let Err(err) = any::connect::<Tokio, NoUsb>("usb://").await else {
    unreachable!("NoUsb не может обслужить usb://")
};
// tcp:// работает независимо от параметра бэкенда.
let tcp = any::connect::<Tokio, NoUsb>("tcp://127.0.0.1:5555").await?;
```

`Connection::split()` возвращает полнодуплексную пару `Reader` /
`Writer` — задача-читатель и задача-писатель могут работать на одном
соединении, не блокируя друг друга. Отдайте `Reader` в `Reader::run`, и
соединение обслуживает сколько угодно каналов сразу: каждый модуль
сервисов принимает `libadb::Session` — `Connection` или `Writer`, — так
что каждая задача ведёт свой shell, logcat или sync через клон
`Writer` и не ждёт чужого трафика. По USB, где устройство допускает
одно соединение, так несколько сервисов его и делят.

```rust,ignore
let (reader, writer) = conn.split()?;
tokio::spawn(reader.run());

let mut logs = writer.clone();
tokio::spawn(async move {
    let mut rx = vec![0; 64 * 1024];
    let mut logcat = logcat::open(&mut logs, &[], &mut rx).await?;
    loop {
        match logcat.read_entry().await {
            Ok(entry) => { /* … */ }
            Err(libadb::Error::ChannelClosed) => break, // logcat вышел с кодом 0
            Err(e) => return Err(e),
        }
    }
    Ok::<_, libadb::Error<_>>(())
});

let mut shell = writer.clone();
let mut rx = vec![0; 64 * 1024];
let out = shell::v2::exec(&mut shell, "getprop ro.product.model", &mut rx).await?;
```

## C ABI (`libadb-ffi`)

`libadb-ffi` — это тонкая `cdylib`/`staticlib`-обёртка над `libadb` без
собственного async-рантайма (внутри крутится крошечный исполнитель,
прогоняющий async-транспорт), так что снаружи API полностью блокирующий.
Заголовок —
[`libadb-ffi/include/libadb.h`](libadb-ffi/include/libadb.h), в нём:

- жизненный цикл соединения и хендшейк
- ключи хоста (`adb_key_load_or_generate`) — переиспользовать
  `~/.android/adbkey` либо создать его при первом запуске, без `adb`
- пользовательские аутентификаторы (`adb_connect_with_authenticator`) —
  когда приватный ключ живёт вне процесса (HSM, удалённый подписант)
- беспроводная отладка Android 11+ (`--features tls`) — `adb_connect`
  отвечает на `STLS` устройства сессией TLS 1.3 с тем же ключом;
  `adb_connect_with_authenticator` остаётся в открытую
- сопряжение `adb pair` (`adb_pair`, `--features pairing`, влечёт
  `tls`) — положить ключ на устройство, которое его ещё не видело,
  через диалог сопряжения
- параметры соединения (`adb_connect_with_options`) —
  `ADB_CONNECT_REQUIRE_TLS` для соединения только по TLS и `timeout_ms`,
  единый дедлайн на установку TCP-соединения и всё рукопожатие;
  `adb_pair_with_options` даёт такой же дедлайн сопряжению
- открытие/чтение/запись/закрытие канала
- сессия `shell_v2` с кадрированием, stdin и ресайзом PTY
- структурированные запросы фичей (`adb_connection_has_feature`,
  `adb_feature_name`, `adb_connection_features`)

Сборка (async-рантайм не линкуется вовсе; для USB-транспорта добавьте
`--features usb` или `--features rusb`, для беспроводной отладки —
`--features tls`, для `adb_pair` — `--features pairing`):

```sh
cargo build -p libadb-ffi --features pairing
cc -I libadb-ffi/include -o ffi_shell libadb-ffi/examples/ffi_shell.c \
   -L target/debug -ladb -lpthread -ldl -lm
cc -I libadb-ffi/include -o ffi_pair libadb-ffi/examples/ffi_pair.c \
   -L target/debug -ladb -lpthread -ldl -lm
```

Интерактивный shell-клиент на C целиком — в
[`libadb-ffi/examples/ffi_shell.c`](libadb-ffi/examples/ffi_shell.c),
сопряжение из C — в
[`libadb-ffi/examples/ffi_pair.c`](libadb-ffi/examples/ffi_pair.c).

## Структура

```
libadb/                    # ядро протокола (rlib, no_std + alloc)
  src/base/                протокол, каналы, баннер, трейт аутентификации
  src/transport/           транспорты TCP (tokio/smol) и USB (nusb или rusb)
  src/shell/v{1,2}.rs      shell-сервисы
  src/{exec,cmd,abb}.rs    exec / fallback cmd / Android Binder Bridge
  src/{logcat,sync}.rs     поток logcat и протокол синхронизации файлов
  src/track_app.rs         снапшоты track-app
  src/split.rs             полнодуплексная пара Reader/Writer
  tests/                   интеграционные тесты через фикстуру fake_device
  examples/                Rust-примеры по каждому сервису
libadb-ffi/                # C ABI (cdylib + staticlib + rlib)
  src/                     точки входа C + RSA Authenticator
  include/libadb.h         C-заголовок
  examples/ffi_shell.c     интерактивный shell-клиент на C
  examples/ffi_pair.c      сопряжение adb pair на C
fuzz/                      цели cargo-fuzz (вне воркспейса)
```

## Разработка

Задачи собраны в [`justfile`](justfile); CI гоняет те же рецепты,
поэтому зелёный `just ci` локально означает те же команды и наборы
фич, что и в workflow.

```sh
just                      # список рецептов
just ci                   # fmt, clippy, тесты, доки, MSRV, no_std, all-features
just clippy-one tokio,smol   # одна конфигурация
just doc                  # доки по узким комбинациям фич
just ffi-example          # сборка C-примера поверх cdylib
just fuzz packet_decode 60
```

## Лицензия

На ваш выбор: [MIT](LICENSE-MIT) или [Apache-2.0](LICENSE-APACHE).

Если вы явно не указали иное, любой вклад, который вы намеренно передаёте
для включения в проект, как это определено в лицензии Apache-2.0,
лицензируется на тех же двойных условиях, без дополнительных требований.
