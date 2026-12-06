@echo off
rem ── ME55 GUI (профиль main) + relay-VPS для авто-дозвона ──
rem Без --relay десктоп НЕ дозвонится до Android через интернет:
rem авто-дозвон берёт адреса только из этого флага (config.relay_addrs).
start "" "%~dp0target\release\ME55AGUI.exe" --profile main --relay /ip4/45.9.40.37/tcp/4001/p2p/12D3KooWQ643AEmTK2CHDmhLAgXQ1oCZ12pNZHVvGgrrUTEVcPD9
