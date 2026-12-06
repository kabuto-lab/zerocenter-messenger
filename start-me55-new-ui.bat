@echo off
rem ── Launch the freshly built ME55 desktop app (new glass UI) ──
rem Uses a clean profile "main" because the old "default" profile on disk
rem was written under a different DEK and the current build safely refuses
rem to open it. This does NOT touch the old "default" profile.
start "" "%~dp0target\release\ME55AGUI.exe" --profile main
