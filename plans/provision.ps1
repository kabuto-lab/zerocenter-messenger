# ME55 M0 — провижининг build-окружения (запускает ЧЕЛОВЕК).
# Автоматизирует scriptable части (rustup, rust targets, cargo-tools).
# GUI-инсталляторы (VS Build Tools, Android Studio SDK/NDK) — печатает инструкции.
# Идемпотентно: повторный запуск пропускает уже установленное.
#
# Запуск:  ! pwsh -ExecutionPolicy Bypass -File plans\provision.ps1
# (флаг -y делает rustup неинтерактивным)

$ErrorActionPreference = 'Stop'
function Have($n){ [bool](Get-Command $n -ErrorAction SilentlyContinue) }
function Say($m){ Write-Host "==> $m" -ForegroundColor Cyan }
function Warn($m){ Write-Host "!!  $m" -ForegroundColor Yellow }

# 1. rustup + cargo (small, scriptable, non-interactive) ----------------------
if (Have 'cargo') {
  Say "rustup/cargo уже есть: $((Get-Command cargo).Source)"
} else {
  Say "Ставлю rustup (rustup-init -y, профиль default)..."
  $ri = Join-Path $env:TEMP 'rustup-init.exe'
  Invoke-WebRequest 'https://win.rustup.rs/x86_64' -OutFile $ri
  & $ri -y --profile default
  $env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
  Warn "Открой НОВЫЙ терминал после скрипта, чтобы PATH подхватился глобально."
}

# 2. Android cross-targets ----------------------------------------------------
if (Have 'rustup') {
  Say "Добавляю Android Rust-таргеты..."
  rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
}

# 3. cargo-инструменты (нужен host C++ линкер — см. шаг 4, иначе install упадёт)
if (Have 'cargo') {
  foreach($crate in 'cargo-ndk','tauri-cli'){
    $bin = $crate -replace 'tauri-cli','cargo-tauri'
    if (Have $bin) { Say "$crate уже стоит" }
    else { Say "cargo install $crate ..."; try { cargo install $crate } catch { Warn "install $crate упал — вероятно нет MSVC build tools (шаг 4)." } }
  }
}

# 4. Ручные GUI-шаги (печать инструкций) -------------------------------------
Write-Host ""
Say "РУЧНЫЕ ШАГИ (GUI-инсталляторы, поставь сам):"
if (-not (Have 'link')) {
  Warn "Visual Studio C++ Build Tools НЕ найдены (нужны как host-линкер для cargo)."
  Write-Host "    -> https://aka.ms/vs/17/release/vs_BuildTools.exe  (workload: 'Desktop development with C++')"
}
if (-not $env:ANDROID_HOME -and -not (Have 'sdkmanager')) {
  Warn "Android SDK/NDK не найдены."
  Write-Host "    -> Android Studio: https://developer.android.com/studio"
  Write-Host "       SDK Manager -> установить: 'Android SDK Platform 34', 'NDK (Side by side)', 'CMake'."
  Write-Host "       Android Studio несёт JBR (JDK) — этого хватает для cargo tauri android."
}
Write-Host ""
Say "После установки SDK/NDK/JDK выставь переменные среды (подставь свои пути/версии):"
Write-Host '    setx ANDROID_HOME "$env:LOCALAPPDATA\Android\Sdk"'
Write-Host '    setx NDK_HOME "$env:LOCALAPPDATA\Android\Sdk\ndk\<версия>"'
Write-Host '    setx JAVA_HOME "C:\Program Files\Android\Android Studio\jbr"'
Write-Host ""

# 5. git (для коммитов; не блокирует сборку) ---------------------------------
if (-not (Have 'git')) { Warn "git не установлен (нужен для коммитов): https://git-scm.com/download/win" }

# 6. Итоговая проверка --------------------------------------------------------
Write-Host ""
Say "СТАТУС:"
foreach($t in 'cargo','rustc','cargo-ndk','cargo-tauri','link','sdkmanager','java','git'){
  "{0,-12} {1}" -f $t, $(if(Have $t){'OK'}else{'MISSING'})
}
Say "Когда cargo + cargo-tauri + NDK на месте — скажи ассистенту 'M0 готов', он добьёт M0 и пойдёт M1."
