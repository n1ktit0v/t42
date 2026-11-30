# VPN-маркетплейс в кошельке 42 (проектная спецификация)

Статус: MVP-спецификация. Реализован протокольный слой `src/vpnproto.{h,cpp}`
(анонсы нод + challenge-response), дальше — транспорт (libssh), кошелёк-скан
оплат и GUI. Консенсус 42 не затрагивается вообще: весь обмен — off-chain.

Принятые решения (зафиксированы):

- Транспорт — SSH (libssh), только режим Proxy (SOCKS5 на loopback клиента).
  TUN и Xray/Reality отложены до отладки MVP.
- Оплата — родная монета 42, цена «N 42/день». Нода — сама 42-узел и видит
  входящие платежи нативно.
- Привязка «оплата → ключ» — challenge-response на механике `signmessage`.
- Каталог нод — подписанные анонсы.

## 1. Анонсы нод (каталог)

Бинарная структура `CVpnAnnounce` (`src/vpnproto.h`), сериализация —
`CDataStream(SER_NETWORK, PROTOCOL_VERSION)`:

| поле | тип | смысл |
|---|---|---|
| `nVersion` | uint8 | 1 |
| `strAddress` | string | 42-адрес приёма оплат (base58, pubkey-версия 8 mainnet / 111 testnet) |
| `strHost` | string | IPv4 или hostname SSH-эндпоинта |
| `nPort` | uint16 | порт SSH |
| `nPricePerDay` | int64 | цена в кони (1e-8 42) за день |
| `strLocation` | string | короткая метка, напр. `RU/Moscow` |
| `nTime` | int64 | время анонса, unix |
| `nTTL` | int64 | валидность, сек (3600…30 суток) |
| `nonce` | uint256 | уникален на анонс, анти-реплей |
| `vchSig` | 65 байт | compact-подпись |

Подпись — та же механика, что у RPC `signmessage`: `CKey::SignCompact` над
`Hash("42 VPN Node Announce:\n" || payload)`, где `payload` — сериализация
структуры с очищенным `vchSig`. Проверка: `CPubKey::SetCompactSignature`
восстанавливает ключ, `CBitcoinAddress(keyID)` должен совпасть с `strAddress`.
Функции: `SignAnnounce`, `VerifyAnnounceSignature`, `ValidateAnnounce`,
`SerializeAnnouncePayload`, `AnnounceSigHash`.

Текстовая форма для ретрансляции одной строкой:
`vpn42a1.` + base64(сериализация всей структуры) — функции `AnnounceToString` /
`AnnounceFromString`. Одна строка ~300 символов, помещается в лимит IRC.

Каналы дискавери (важно не раздуть до IRC-спама):

- основной — dedicated IRC-канал (`#42VPN` mainnet / `#42VPNT` testnet,
  тот же сервер, что в `src/irc.cpp`), анонс — один `PRIVMSG` строкой выше;
- нода повторяет анонс не чаще 1 раза в 300 сек;
- получатель: парсит, валидирует (`ValidateAnnounce`, допуск по часам
  ±600 сек), проверяет подпись, дедуп по `(strAddress, nonce)`, хранит до
  `nTime + nTTL`, лимит каталога — 512 записей;
- fallback без IRC: ручной ввод строки анонса в UI клиента.

## 2. Challenge-response (привязка оплаты к ключу сессии)

Прямое TCP-соединение клиента к контрольному порту ноды. Кадр:
`[uint32 size][uint8 type][payload]`, `size` считает байт типа + payload,
лимит кадра 4096 байт (`EncodeVpnCtrlMessage` / `DecodeVpnCtrlMessage`).

Сообщения (все с `nVersion = 1`):

1. `VPNCTRL_HELLO` (`CVpnHello`): клиент → нода.
   `vchSessionKey` (32 байта, ed25519 pubkey сессии), `strPaymentAddress`
   (адрес плательщика), `nonceClient`.
2. `VPNCTRL_CHALLENGE` (`CVpnChallenge`): нода → клиент.
   `nonceServer` (случайный uint256), `nPricePerDay`, `strNodeAddress`,
   `nTime` ноды.
3. `VPNCTRL_AUTH` (`CVpnAuth`): клиент → нода.
   `nonceServer` (эхо), `strPaymentAddress`, `vchSessionKey` (должны совпасть
   с HELLO), `vchSig` — compact-подпись приватным ключом адреса
   `strPaymentAddress` над
   `Hash("42 VPN Auth Challenge:\n" || nonceServer || strPaymentAddress || vchSessionKey)`
   (`SignChallenge` / `VerifyChallengeSignature` / `ChallengeSigHash`).
4. `VPNCTRL_RESULT` (`CVpnResult`): нода → клиент.
   `nStatus`: `VPN_STATUS_FAIL` (со `strReason`), `VPN_STATUS_PAID`
   (платёж поглощён, сессия активирована/продлена), `VPN_STATUS_ACTIVE`
   (сессия уже активна, новая оплата не нужна); `nPaidUntil` (unix),
   `nDays`, `payment` (`CVpnOutPoint` поглощённого выхода, null если нет).

Правила ноды:

- `nonceServer` одноразовый: выданные nonce хранятся ≤120 сек, лимит 1024,
  ответ принимается только в окне 60 сек — анти-реплей/DoS;
- подпись проверяется, восстановленный ключ → адрес == `strPaymentAddress`;
- поиск оплаты в своём кошельке: подтверждённые (minconf = 2, блок ~42 сек,
  активация ~1–2 мин) непотраченные выходы на адрес ноды, у которых
  финансирующий prevout принадлежит `strPaymentAddress`; берётся выход
  максимальной суммы; `days = floor(sum / price)`, требуется `days ≥ 1`;
- выход помечается consumed (персистентно, напр. `vpn_sessions.dat`),
  второй раз та же оплата не засчитывается;
- `paid_until = now + days * 86400` (cap 365 дней), сессия
  `(vchSessionKey → paid_until)` регистрируется; просроченные чистятся;
- реконнект: сначала проверка активной сессии по `vchSessionKey`
  (`VPN_STATUS_ACTIVE`, без списания), иначе — полный цикл с новой оплатой
  (продление тем же challenge-response).

Сессионный ключ клиента — ed25519, генерируется локально, хранится в
`wallet.dat`, по одному на ноду. SSH-сервер ноды (libssh, без системных
sshd/аккаунтов) разрешает только forwarding-каналы (direct-tcpip), shell/exec
запрещены; доступ = «есть активная сессия с таким pubkey».

Клиентская сторона: SOCKS5 на `127.0.0.1:1080` (loopback), в проводе —
только SSH.

## 3. Что реализовано сейчас / что дальше

Сейчас (ветка `vibe/vpn-marketplace-proto-81fcea`):

- `src/vpnproto.{h,cpp}` — структуры, сериализация, подписи, валидация,
  base64, кадрирование; добавлен в `src/CMakeLists.txt`;
- эта спецификация.

Дальше по порядку: (3) интеграция libssh в сборку MinGW; (4) GUI вкладок
обеих ролей (таблица нод/галочка/адрес/«Подключить» у клиента; «раздавать
VPN», цена, адрес приёма, pending-сессии у ноды); (5) юридический дисклеймер
для операторов нод — открытый вопрос.

Отк deferred: TUN-режим (wintun + tun2socks + UAC + маршруты), Xray/Reality,
оплата SOL-токеном 42 с MEMO (вариант B — опрос API explorer по HTTPS;
~150–300 строк, json_spirit/OpenSSL уже в репо), P2P-relay анонсов как
альтернатива IRC.
