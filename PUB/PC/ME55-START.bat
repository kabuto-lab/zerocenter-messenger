@echo off
rem ── Запуск ME55 для Windows ──
rem Скрипт сам подключает адрес relay-сервера (через него друзья находят
rem друг друга за NAT; читать сообщения он не может — сквозное шифрование)
rem и, если у вас включён VPN, добавляет точечный обход для relay
rem (Windows может спросить разрешение администратора — это нормально).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0me55-launch.ps1"
