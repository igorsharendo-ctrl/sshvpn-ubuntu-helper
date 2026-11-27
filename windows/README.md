# Сборки Windows x64

## Client Only

Portable ZIP содержит клиент для одного компьютера. Для работы с нативным Ubuntu-помощником откройте новое SSH-соединение под обычным пользователем.

| Версия | Скачать | Режим |
|---|---|---|
| 0.6.2 | [ZIP](client-only/0.6.2/SshVpnClient-0.6.2-win64-portable.zip) | SSHVPN2 |
| 0.6.1 | [ZIP](client-only/0.6.1/SshVpnClient-0.6.1-win64-portable.zip) | SSHVPN2 |
| 0.6.0 | [ZIP](client-only/0.6.0/SshVpnClient-0.6.0-win64-portable.zip) | SSHVPN2 |
| 0.5.11 | [ZIP](client-only/0.5.11/SshVpnClient-0.5.11-win64-portable.zip) | Архив, прежний протокол |

## Шлюз с NAT

Установщик Windows включает службу и раздачу интернета в локальную сеть. Для нескольких клиентов на одном VPS используйте 0.5.12 с включённой опцией «Несколько ПК на одном VPS».

| Версия | Скачать | Режим |
|---|---|---|
| 0.5.12 | [Установщик](gateway-nat/0.5.12/SshVpn-0.5.12-win64-setup.exe) | SSHVPN2 по выбору |
| 0.5.11 | [Установщик](gateway-nat/0.5.11/SshVpn-0.5.11-win64-setup.exe) | Архив, прежний протокол |
| 0.5.10 | [Установщик](gateway-nat/0.5.10/SshVpn-0.5.10-win64-setup.exe) | Архив, прежний протокол |
| 0.5.9 | [Установщик](gateway-nat/0.5.9/SshVpn-0.5.9-win64-setup.exe) | Архив, прежний протокол |
| 0.5.8 | [Установщик](gateway-nat/0.5.8/SshVpn-0.5.8-win64-setup.exe) | Архив, прежний протокол |
| 0.5.7 | [Установщик](gateway-nat/0.5.7/SshVpn-0.5.7-win64-setup.exe) | Архив, прежний протокол |
| 0.5.6 | [Установщик](gateway-nat/0.5.6/SshVpn-0.5.6-win64-setup.exe) | Архив, прежний протокол |
| 0.4.2 | [Установщик](gateway-nat/0.4.2/SshVpn-0.4.2-win64-setup.exe) | Архив, прежний протокол |
| 0.4.1 | [Установщик](gateway-nat/0.4.1/SshVpn-0.4.1-win64-setup.exe) | Архив, прежний протокол |
| 0.4.0 | [Установщик](gateway-nat/0.4.0/SshVpn-0.4.0-win64-setup.exe) | Архив, прежний протокол |

[SHA-256 всех дистрибутивов](SHA256SUMS). Для проверки загруженного файла используйте PowerShell `Get-FileHash -Algorithm SHA256 -LiteralPath .\имя-файла` и сравните значение с соответствующей строкой.
