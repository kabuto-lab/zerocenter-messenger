#!/usr/bin/env bash
# Read-only check of a Linux server for traces of a break-in.
#
# Changes nothing: no files, no packages, no network requests, no signals.
# Prints no secrets: no key contents, no environment, passwords in command lines
# are masked, clients of the relay are only counted, login addresses are cut.
#
# Meant to be piped, so that nothing is left on the server (PowerShell 7):
#   Get-Content -Raw ops/host/host-audit.sh | ssh USER@HOST "tr -d '\r' | sudo bash -s -- --me55-sha256 HEX"
#
#   --me55-sha256 HEX    published SHA-256 of the ME55 server binary (repeatable)
#   --ssh-key SHA256:... fingerprint of a key that may log in (repeatable),
#                        from `ssh-keygen -lf key.pub`
#   --days N             what counts as recently changed (default 30)
#
# Exit code: 0 nothing found, 1 something to look at, 2 traces of a break-in,
# 3 the check itself could not run.
# A clean result is NOT proof: a kernel-level rootkit can hide from any program
# that runs on the same system. An ALARM means: the server can no longer be trusted.
# Do not clean it. If it hosts other sites, move them first, do not wipe them.
set -u
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
# bash keeps very long here-strings in a file for a moment: in memory, not on the disk.
export TMPDIR=/dev/shm

main() {
local -a good_sha=() good_keys=()
local days=30
while (($#)); do
    case $1 in
    --me55-sha256) [[ ${2:-} =~ ^[A-Fa-f0-9]{64}$ ]] || { echo 'bad --me55-sha256' >&2; return 3; }; good_sha+=("${2,,}"); shift 2 ;;
    --ssh-key) [[ ${2:-} == SHA256:* ]] || { echo 'bad --ssh-key' >&2; return 3; }; good_keys+=("$2"); shift 2 ;;
    --days) [[ ${2:-} =~ ^[0-9]{1,3}$ ]] || { echo 'bad --days' >&2; return 3; }; days=$2; shift 2 ;;
    *) echo "unknown option: $1" >&2; return 3 ;;
    esac
done
[[ $EUID == 0 ]] || { echo 'run as root: without it other users and their processes are invisible' >&2; return 3; }

local worst=0 alarms=0 checks=0
step() { printf '\n== %s\n' "$*"; }
ok() { printf 'ok     %s\n' "$*"; }
info() { printf 'info   %s\n' "$*"; }
check() { printf 'CHECK  %s\n' "$*"; checks=$((checks + 1)); ((worst >= 1)) || worst=1; }
alarm() { printf 'ALARM  %s\n' "$*"; alarms=$((alarms + 1)); worst=2; }
skip() { printf 'SKIP   %s\n' "$*"; checks=$((checks + 1)); ((worst >= 1)) || worst=1; }
mask() { sed -E 's#(://)[^/@ ]+@#\1***@#g; s/((pass|passwd|password|pwd|secret|token|api_?key|auth|bearer|sshpass)[A-Za-z_-]*["'"'"']?([= :]|[= :]+["'"'"']?))[^ "'"'"']+/\1***/gI; s/( -p)[^ ]+/\1***/g' | tr -cd '[:print:]\n' | cut -c1-180; }
packaged() { # is this path owned by a package?
    local path=$1
    dpkg-query -S "$path" >/dev/null 2>&1 && return 0
    # usr-merge: /usr/bin/x may be registered as /bin/x and the other way round
    if [[ $path == /usr/* ]]; then dpkg-query -S "${path#/usr}" >/dev/null 2>&1 && return 0
    else dpkg-query -S "/usr$path" >/dev/null 2>&1 && return 0; fi
    return 1
}
# Words that have no business in cron, units, shells and process lists here.
local bad='xmrig|minerd|kinsing|kdevtmpfsi|supportxmr|nanopool|moneroocean|stratum\+|cryptonight|randomx|/dev/tcp/|/dev/udp/|base64 +(-d|--decode)|\bnc(at)? .*-e|mkfifo .*(nc|sh)|curl[^|;]*\| *(ba)?sh|wget[^|;]*\| *(ba)?sh|178\.104\.167\.80|python[0-9.]* -c .*socket|socat .*exec'

# Does this command START something from a temporary folder? Writing a log there, a lock or
# a cleanup is ordinary; only the program, the script of an interpreter or a preload counts.
from_temp() { # COMMAND LINE
    [[ $1 =~ /(tmp|var/tmp|dev/shm)(/|[[:space:]\;\&\"\']) ]] || return 1
    local text word prog='' want=1 skip=0 in_temp=0
    local temp='^/+(tmp|var/tmp|dev/shm)/' shells='^(ba|da|z|k|a)?sh$' runners='^(python|perl|ruby|node|php|lua|java|ld-linux|run-parts|source$|\.$)'
    local wrappers='^(sudo|doas|env|nohup|nice|ionice|setsid|timeout|exec|command|time|flock|chronic|stdbuf|runuser|su|busybox|xargs|eval|chrt|taskset|systemd-run|start-stop-daemon)$'
    # Quotes go away, output redirections with their targets too. What is left is split into commands.
    text=$(tr -d '"\\'"'" <<<"$1" | sed -E 's/[0-9&]*>>?[|&]?[[:space:]]*[^[:space:];|&)]+/ /g; s/<+/ /g; s/(&&|\|\||[;|&(){}`])/ ; /g')
    set -f; set -- $text; set +f
    for word; do
        case $word in
        ';' | if | then | else | elif | while | until | do | '!') want=1 prog='' skip=0; continue ;;
        -exec | -execdir | -ok) want=1 prog=''; continue ;;
        esac
        if ((skip)); then skip=0; continue; fi
        if [[ $prog == cd ]]; then [[ $word/ =~ $temp ]] && in_temp=1 || in_temp=0; prog=done; continue; fi
        ((want)) || { [[ $prog == shell && $word =~ ^-[a-z]*c$ ]] && want=1; continue; }
        case $word in
        LD_PRELOAD=* | LD_LIBRARY_PATH=* | PATH=* | SHELL=* | BASH_ENV=* | ENV=*) [[ :${word#*=} =~ :/+(tmp|var/tmp|dev/shm)(/|:|$) ]] && return 0; continue ;;
        *=*) [[ $word == /* || $word == ./* ]] || continue ;;
        --startas | --exec | --pid*) continue ;;
        -*)
            case $prog:$word in
            sudo:-[ugUCgpT] | runuser:-[ugG] | su:-[ugGs] | env:-[uC] | nice:-n | ionice:-[cnp] | timeout:-[ks] | flock:-[wE] | xargs:-[nPILsda] | exec:-a) skip=1 ;;
            shell:-[oO]) skip=1 ;;
            esac
            continue ;;
        esac
        if [[ $prog == flock ]]; then prog=locked; continue; fi # the lock file
        [[ $word =~ $temp ]] && return 0
        ((in_temp)) && [[ $word == ./* || ( $prog == @(shell|runner) && $word != /* ) ]] && return 0
        case $prog in
        shell | runner) want=0; continue ;;              # its script, not from a temporary folder
        timeout | nice | ionice | chrt | taskset) [[ ! $word =~ ^[0-9.,x]+[smhd]?$ ]] || continue ;;
        su) prog=shell want=0; continue ;;               # the user, then -c COMMAND
        esac
        word=${word##*/}
        if [[ $word == cd ]]; then prog=cd want=0
        elif [[ $word =~ $shells ]]; then prog=shell
        elif [[ $word =~ $runners ]]; then prog=runner
        elif [[ $word =~ $wrappers ]]; then prog=$word
        else want=0 prog=done; fi
    done
    return 1
}

step 'system'
. /etc/os-release 2>/dev/null
info "${PRETTY_NAME:-unknown system}, kernel $(uname -r), $(date -u +%FT%TZ), $(uptime -p 2>/dev/null)"
if [[ $(cat /proc/sys/kernel/tainted 2>/dev/null) != 0 ]]; then info "kernel taint flags: $(cat /proc/sys/kernel/tainted 2>/dev/null) (third-party modules or errors)"; fi
if command -v dpkg-query >/dev/null; then :; else skip 'not Debian/Ubuntu: package ownership cannot be checked'; packaged() { return 0; }; fi

step 'processes'
local pid exe comm user args n=0 seen_bad=0
local self=$$
for dir in /proc/[0-9]*; do
    pid=${dir#/proc/}
    [[ $pid != "$self" && -r $dir/status ]] || continue
    exe=$(readlink "$dir/exe" 2>/dev/null) || exe=''
    comm=$(tr -d '\0' 2>/dev/null <"$dir/comm") || continue
    args=$(tr '\0' ' ' 2>/dev/null <"$dir/cmdline")
    # Our own pipeline (ssh, sudo, tr, bash -s) carries the search words.
    [[ $args != *'bash -s -- '* && $args != *host-audit.sh* ]] || continue
    user=$(stat -c %U "$dir" 2>/dev/null) || continue
    n=$((n + 1))
    if [[ -z $exe ]]; then
        # Real kernel threads have no exe and an empty command line.
        [[ -z ${args// /} ]] || { [[ -d $dir ]] && [[ $(awk '/^State/{print $2}' "$dir/status" 2>/dev/null) != Z ]] && check "process $pid ($comm, $user) hides its program"; }
        continue
    fi
    if [[ $args == '['* || $comm == kworker* || $comm == ksoftirqd* || $comm == kthreadd* ]]; then
        alarm "process $pid ($user) pretends to be a kernel thread: $exe"; seen_bad=1; continue
    fi
    case $exe in
    /tmp/* | /var/tmp/* | /dev/shm/* | /run/user/* | */.*/*)
        alarm "process $pid ($comm, $user) runs from $exe"; seen_bad=1; continue ;;
    *' (deleted)')
        case $exe in
        /usr/* | /lib/* | /bin/* | /sbin/*) info "process $pid ($comm) still runs a file replaced by an update: $exe" ;;
        /memfd:*) alarm "process $pid ($comm, $user) runs from memory only"; seen_bad=1 ;;
        *) check "process $pid ($comm, $user) runs a deleted file: $exe" ;;
        esac ;;
    esac
    if grep -qiE "$bad" <<<"$args" || from_temp "$args"; then alarm "process $pid ($user): $(mask <<<"$args")"; seen_bad=1; fi
    if [[ $user == me55* && $comm != ME55* && $comm != '(sd-pam)' ]]; then
        alarm "user $user must run only ME55, but runs $pid: $exe $(mask <<<"$args")"; seen_bad=1
    fi
    if tr '\0' '\n' 2>/dev/null <"$dir/environ" | grep -q '^LD_PRELOAD='; then check "process $pid ($comm, $user) was started with LD_PRELOAD"; fi
done
((seen_bad)) || ok "$n processes, none from temporary folders, none disguised"
info 'most CPU time since start:'
ps -eo user:16,etime,time,comm --sort=-time 2>/dev/null | sed -n 2,6p | sed 's/^/         /'
# ps reads the same /proc, so this only catches a replaced ps.
local by_ps by_proc
by_proc=$(ls -d /proc/[0-9]* | wc -l) by_ps=$(ps -e --no-headers 2>/dev/null | wc -l)
if ((by_proc > by_ps + 8)); then check "ps shows $by_ps processes, /proc has $by_proc"; fi

step 'automatic start'
local file line found=0
# The commands of a file: a unit or cron line without its key, schedule and user name.
commands() { # FILE
    local time='([-0-9*,/]|[A-Za-z]{3})+[[:space:]]+' user=''
    case $1 in
    */systemd/*) sed -E ':a; /\\$/{N; s/\\\n/ /; ba}' "$1" | sed -nE 's/^[[:space:]]*Exec[A-Za-z]*=[-@:+!|]*//p; s/^[[:space:]]*Environment=//p'; return ;;
    /etc/crontab | /etc/cron.d/*) user='[^[:space:]]+[[:space:]]+' ;;
    /var/spool/cron/*) ;;
    *) grep -vE '^[[:space:]]*#' "$1"; return ;;
    esac
    grep -vE '^[[:space:]]*#' "$1" | sed -E "/^[[:space:]]*[A-Za-z_]+[[:space:]]*=/{s/[[:space:]]*=[[:space:]]*/=/;b}; s/^[[:space:]]*(@[a-z]+[[:space:]]+|($time){5})$user//"
}
while IFS= read -r file; do
    [[ -f $file ]] || continue
    while IFS= read -r line; do alarm "$file: $(mask <<<"$line")"; found=1; done < <(grep -E "$bad" "$file" 2>/dev/null | head -5)
    grep -qE '/tmp|/dev/shm' "$file" 2>/dev/null || continue
    while IFS= read -r line; do
        if from_temp "$line"; then alarm "$file starts a program from a temporary folder: $(mask <<<"$line")"; found=1; fi
    done < <(commands "$file" 2>/dev/null | grep -E '/tmp|/dev/shm' | head -200)
done < <(find /etc/cron* /var/spool/cron /etc/systemd/system /run/systemd/system /usr/local/lib/systemd /lib/systemd/system /etc/init.d /etc/rc.local /etc/profile /etc/profile.d /etc/bash.bashrc /etc/update-motd.d /etc/udev/rules.d /etc/environment /var/spool/at /root/.bashrc /root/.profile /root/.bash_profile /root/.config/systemd /home/*/.bashrc /home/*/.profile /home/*/.bash_profile /home/*/.config/systemd /var/lib/me55*/.bashrc /var/lib/me55*/.profile /var/lib/me55*/.config -type f 2>/dev/null)
((found)) || ok 'no known malicious commands in cron, services, shells'
for file in /var/spool/cron/crontabs/* /var/spool/cron/root; do
    [[ -f $file ]] || continue
    while IFS= read -r line; do
        # The user of the relay has no cron at all.
        if [[ ${file##*/} == me55* ]]; then alarm "cron of ${file##*/}: $(mask <<<"$line")"; else check "cron of ${file##*/}: $(mask <<<"$line")"; fi
    done < <(grep -vE '^\s*(#|$)' "$file" | head -20)
done
while IFS= read -r file; do
    packaged "$file" || check "cron file outside packages: $file: $(grep -vE '^\s*(#|$|[A-Z]+=)' "$file" 2>/dev/null | head -1 | mask)"
done < <(find /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly -type f ! -name .placeholder 2>/dev/null)
while IFS= read -r file; do
    packaged "$file" && continue
    line=$(grep -m1 -E '^ExecStart=.' "$file" 2>/dev/null | mask)
    case $file in
    */me55-* | */snap[.-]* | */snapd*) info "service $file: ${line:-no command}" ;;
    *) check "service outside packages: $file: ${line:-no command}" ;;
    esac
done < <(find /etc/systemd/system /usr/local/lib/systemd /run/systemd/system -type f \( -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.path' -o -name '*.conf' \) 2>/dev/null)
while IFS= read -r file; do check "personal service of a user: $file"; done < <(find /root/.config/systemd /home/*/.config/systemd /var/lib/*/.config/systemd -type f 2>/dev/null)
if [[ -s /etc/ld.so.preload ]]; then alarm '/etc/ld.so.preload is not empty: every program loads a foreign library'; else ok '/etc/ld.so.preload is absent or empty'; fi
[[ ! -s /etc/rc.local ]] || check '/etc/rc.local exists'
while IFS= read -r file; do packaged "$file" || check "login module outside packages: $file"; done < <(find /lib/*/security /usr/lib/*/security -name 'pam_*.so' 2>/dev/null | sort -u)

step 'who may log in'
while IFS=: read -r user _ uid _ _ home shell; do
    if [[ $uid == 0 && $user != root ]]; then alarm "second administrator account: $user"; fi
    case $shell in */nologin | */false | */sync | '') ;; *) info "account with a shell: $user" ;; esac
    if [[ $user == me55* && $shell != */nologin && $shell != */false ]]; then check "service account $user has a shell: $shell"; fi
    for file in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
        [[ -s $file ]] || continue
        [[ $user != me55* ]] || alarm "service account $user has SSH keys"
        while read -r _ line _; do
            [[ $line == SHA256:* ]] || continue
            if [[ " ${good_keys[*]-} " == *" $line "* ]]; then ok "$user: known key $line"
            else check "$user: key $line is not in your list"; fi
        done < <(ssh-keygen -lf "$file" 2>/dev/null)
        [[ -z $(find "$file" -mtime "-$days" 2>/dev/null) ]] || check "$file was changed in the last $days days"
    done
done </etc/passwd
line=$(awk -F: '$2 ~ /^\$|^_/ {printf "%s ", $1}' /etc/shadow 2>/dev/null)
info "accounts with a password: ${line:-none}"
line=$(awk -F: '$2 == "" {printf "%s ", $1}' /etc/shadow 2>/dev/null)
[[ -z $line ]] || alarm "accounts with an EMPTY password: $line"
if command -v sshd >/dev/null; then
    while read -r name value; do
        case $name:$value in
        permitrootlogin:yes) check 'SSH: root may log in, also with a password if it has one' ;;
        permitrootlogin:*) info "SSH: root login: $value" ;;
        passwordauthentication:yes) check 'SSH: passwords are accepted' ;;
        passwordauthentication:no) ok 'SSH: keys only' ;;
        authorizedkeyscommand:none) ;;
        authorizedkeyscommand:*) check "SSH: keys come from a program: $value" ;;
        esac
    done < <(sshd -T 2>/dev/null | grep -E '^(permitrootlogin|passwordauthentication|authorizedkeyscommand) ')
fi
while IFS= read -r file; do
    packaged "$file" || check "sudo rule outside packages: $file"
done < <(find /etc/sudoers.d -type f ! -name README 2>/dev/null)
# journalctl first: the file is absent on Debian 12 and newer.
line=$( { journalctl -q --no-pager -o cat -t sshd -t sshd-session --since "-${days} days" 2>/dev/null || cat /var/log/auth.log 2>/dev/null; } |
    sed -nE 's/^.*Accepted ([a-z-]+) for ([^ ]+) from ([0-9]+\.[0-9]+)\.[0-9.]+ .*/\2 (\1) from \3.x.x/p' | sort | uniq -c | sort -rn | head -15)
if [[ -n $line ]]; then info "successful SSH logins, $days days:"; sed 's/^/         /' <<<"$line"; else info "no successful SSH logins found in the logs"; fi

step 'network'
local ports sockets addr peer proc inbound=0 out='' open=''
sockets=$(ss -H -tunap 2>/dev/null) || skip 'ss is missing: connections were not checked'
ports=" $(awk '$2=="LISTEN" || $2=="UNCONN" {n=split($5,a,":"); print a[n]}' <<<"$sockets" | sort -un | tr '\n' ' ') "
while read -r proto state _ _ addr peer proc; do
    [[ -n ${addr:-} ]] || continue
    proc=$(sed -nE 's/.*\(\("([^"]+)",pid=([0-9]+).*/\1 pid \2/p' <<<"${proc:-}")
    case $state in
    LISTEN | UNCONN)
        case $addr in 127.* | '[::1]'* | *%lo:*) ;; *) open+="$proto ${addr##*:} ${proc:-(kernel)}"$'\n' ;; esac ;;
    ESTAB | SYN-SENT)
        case $peer in 127.* | '[::1]'* | '[::ffff:127.'*) continue ;; esac
        if [[ $ports == *" ${addr##*:} "* ]]; then inbound=$((inbound + 1)); continue; fi
        case ${proc%% *} in
        bash | sh | dash | nc | ncat | netcat | socat | telnet | perl | python* | php*) alarm "shell or interpreter with an outgoing connection: $proc -> $peer" ;;
        *) case ${peer##*:} in 3333 | 4444 | 5555 | 7777 | 14444 | 9958) alarm "connection to a port used by miners and backdoors: ${proc:-?} -> $peer" ;; *) out+="${proc:-?} -> $peer"$'\n' ;; esac ;;
        esac ;;
    esac
done <<<"$sockets"
if [[ -n $open ]]; then info 'open to everyone:'; sort -u <<<"$open" | sed '/^$/d; s/^/         /'; fi
info "incoming connections: $inbound (addresses are not shown)"
if [[ -n $out ]]; then info 'outgoing connections, every line should be explainable:'; sort -u <<<"$out" | sed '/^$/d; s/^/         /' | head -40; else ok 'no outgoing connections right now'; fi

step 'programs'
if command -v dpkg >/dev/null; then
    line=$(dpkg --verify 2>/dev/null | grep -vE ' c /' | awk '$1 ~ /5/ || $1 == "missing" {print $NF}' | grep -vE '^/usr/share/(doc|man|locale|info|lintian)/' | head -20)
    if [[ -z $line ]]; then ok 'installed packages match their checksums'; else
        while read -r file; do
            if [[ $file =~ /(s?bin|lib|security)/ && -e $file ]]; then alarm "file of a package was replaced: $file"; else check "file of a package differs or is missing: $file"; fi
        done <<<"$line"
    fi
fi
while IFS= read -r file; do packaged "$file" || check "runs as its owner (SUID/SGID) and is outside packages: $file"; done < <(find / -xdev \( -path /proc -o -path /sys -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /snap \) -prune -o -type f -perm /6000 -print 2>/dev/null | head -60)
while IFS= read -r file; do packaged "$file" || check "outside packages, changed in $days days: $file"; done < <(find /usr/bin /usr/sbin /bin/ /sbin/ /usr/lib/systemd -xdev -type f -perm /111 -mtime "-$days" 2>/dev/null | sort -u | head -200)
while IFS= read -r file; do info "in /usr/local or /opt: $file"; done < <(find /usr/local/bin /usr/local/sbin /opt -xdev -maxdepth 5 -type f -perm /111 2>/dev/null | grep -v '/src-build/' | head -30)
while IFS= read -r file; do
    # The mode alone says little: files unpacked from Windows are all "executable".
    case $(head -c4 "$file" 2>/dev/null | tr -d '\0' | tr -c '[:print:]' .) in
    .ELF)
        line=$(sha256sum "$file" 2>/dev/null | cut -d' ' -f1)
        if ((${#good_sha[@]})) && [[ " ${good_sha[*]} " == *" $line "* ]]; then info "copy of a published ME55 build, left by its installation: $file"
        else alarm "program in a temporary folder: $file"; fi ;;
    '#!'*) check "script in a temporary folder: $file" ;;
    esac
done < <(find /tmp /var/tmp /dev/shm -xdev -type f -perm /111 -size +0 2>/dev/null | head -200)
while IFS= read -r file; do check "hidden folder in a temporary folder: $file"; done < <(find /tmp /var/tmp /dev/shm -xdev -mindepth 1 -maxdepth 3 -name '.*' ! -name .X11-unix ! -name .ICE-unix ! -name .font-unix ! -name .XIM-unix ! -name .Test-unix ! -name '.X*-lock' 2>/dev/null | head -20)
# The relay writes only data to its own folder. A program there was put by somebody else.
while IFS= read -r file; do
    case $(head -c4 "$file" 2>/dev/null | tr -d '\0' | tr -c '[:print:]' .) in
    .ELF | '#!'*) alarm "program in the data folder of the relay: $file" ;;
    esac
done < <(find /var/lib/me55* -xdev -type f -size +0 2>/dev/null | head -500)
for file in /tmp/.sys /tmp/stop/run.sh; do [[ ! -e $file ]] || alarm "file known from the break-in of 45: $file"; done

step 'ME55'
local -A me55=()
for dir in /proc/[0-9]*; do
    [[ $(readlink "$dir/exe" 2>/dev/null) == */ME55* ]] && me55["$dir/exe"]="running pid ${dir#/proc/}"
done
[[ ! -e /opt/me55/current/ME55 ]] || me55[/opt/me55/current/ME55]=installed
if ((${#me55[@]} == 0)); then info 'no ME55 here'; fi
for file in "${!me55[@]}"; do
    line=$(sha256sum "$file" 2>/dev/null | cut -d' ' -f1)
    if ((${#good_sha[@]} == 0)); then check "${me55[$file]}: $line (no --me55-sha256 given, compare it yourself)"
    elif [[ " ${good_sha[*]} " == *" $line "* ]]; then ok "${me55[$file]}: $line is a published build"
    else alarm "${me55[$file]}: $line is NOT a published build"; fi
done
while IFS= read -r file; do
    line=$(stat -c '%a %U, changed %.10y' "$file")
    if [[ $line == [64]00\ * ]]; then ok "$file: $line"; else alarm "$file can be read by others: $line"; fi
done < <(find /var/lib/me55* /home/*/.local/share/ME55 /root/.local/share/ME55 -maxdepth 7 -type f \( -name identity.json -o -name dek.key \) 2>/dev/null)

step 'logs'
line=$(journalctl -q --no-pager -o short-iso 2>/dev/null | head -1 | cut -d' ' -f1)
info "journal starts at ${line:-(no journal)}"
[[ -s /var/log/wtmp || ! -e /var/log/wtmp ]] || check '/var/log/wtmp is empty: the login history was erased or rotated'
for file in /root/.bash_history /home/*/.bash_history; do [[ ! -L $file ]] || check "$file is a link to $(readlink "$file"): history is switched off"; done

step 'result'
printf 'ALARM %s, CHECK %s\n' "$alarms" "$checks"
case $worst in
0) echo 'Nothing found. This is not proof: a rootkit can hide from a check on the same system.' ;;
1) echo 'Every CHECK line needs an explanation by the person who runs this server.' ;;
2) echo 'Traces of a break-in. Do not clean and do not reinstall yet: other sites on this server would be lost. See ops/RELEASE_INFRA.md, part 1.' ;;
esac
return "$worst"
}
main "$@"
exit $?
