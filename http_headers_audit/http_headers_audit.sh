#!/usr/bin/env bash
# http_headers_audit.sh — passive HTTP(S) header fingerprinting, redirect check
# and security-header audit. Accepts a domain, an IP, or both, each with an
# optional custom port (host:port). If only one is given it can discover the
# other (IP -> domains, domain -> IPs) and ask which one to use.
# Saves ONE report file.

set -uo pipefail

VERSION="4.0"
OUTFILE=""
SAVE=""      # "" = ask (interactive) / default path (non-interactive), 1 = save, 0 = don't save
FOLLOW=0
TIMEOUT=10
DOMAIN=""; DPORT=""
IP="";     IPORT=""
DEFAULT_PORT=""
INSECURE=()
TARGETS=()   # entries are "host|port" (port may be empty)
NOTES=()     # discovery notes shown in the report

# header | risk | impact if missing
SECURITY_HEADERS=(
  "Strict-Transport-Security|Medium|HTTP downgrade, cookie interception"
  "Content-Security-Policy|Medium|Increased XSS impact, data exfiltration"
  "X-Frame-Options|Low-Medium|Clickjacking attacks"
  "X-Content-Type-Options|Low|MIME sniffing, content injection"
  "Referrer-Policy|Low|Sensitive URL leakage to third parties"
  "Permissions-Policy|Informational|Unnecessary browser API access"
  "Cross-Origin-Opener-Policy|Low|Cross-window attacks (XS-Leaks, Spectre-style)"
  "Cross-Origin-Embedder-Policy|Informational|No cross-origin isolation"
)

usage() {
  cat <<EOF
Usage: $(basename "$0") [options] [domain-or-ip[:port]]

Passive HTTP fingerprinting. Performs:
  1. Fetch HTTPS and HTTP response headers
  2. Check whether HTTP redirects to HTTPS (and how)
  3. Audit security headers (present / missing + risk and impact)
Optionally everything is saved to a single report file. In interactive mode you
are asked whether to save it, then for a directory and file name (defaults are
suggested; press Tab to complete folder names).

Custom ports:
  Append :PORT to a domain or IP, anywhere a target is accepted:
    example.com:8443      203.0.113.10:8080      [2001:db8::1]:8443
  IPv6 addresses need [brackets] when a port is given.
  If a port is given for one target, it is reused for the target discovered
  from it (e.g. 203.0.113.10:8080 -> domain found on that IP is audited on 8080).

Interactive mode (no target given):
  You are asked for a Domain and an IP. Fill in one or both.
  - Only IP     -> the tool looks up domains hosted on that IP (reverse DNS +
                   reverse-IP lookup), asks if you want to continue with a
                   domain, and lets you pick one from a numbered list.
  - Only domain -> the tool resolves the domain's IP address(es), asks if you
                   want to audit the IP too, and lets you pick if several.

Options:
  -d, --domain NAME[:PORT]  Target domain
  -i, --ip ADDR[:PORT]      Target IP address
  -p, --port PORT           Default port for targets that have none of their own
  -o, --output FILE         Save the report to FILE without asking
                            (default suggestion: raw/headers/<target>_headers_report.txt)
      --no-save             Do not save a report and do not ask
  -L, --follow              Audit the final page after following redirects
  -t, --timeout SEC         Request timeout in seconds (default: $TIMEOUT)
  -k, --insecure            Ignore TLS certificate errors (always on for IP targets)
  -h, --help                Show this help and exit
  -V, --version             Show version and exit

A bare positional argument is auto-detected as an IP or a domain.

Notes:
  - With a custom port, both http:// and https:// are tried on that same port,
    so the "HTTP -> HTTPS redirect" check only reflects that port.
  - The IP -> domain step sends the IP (no port) to api.hackertarget.com
    (free reverse-IP lookup). Shared/CDN IPs can return unrelated domains.
  - Without a terminal (piped/cron) no questions are asked; only the targets you
    supplied are audited.

Examples:
  $(basename "$0")                              # asks for domain and IP
  $(basename "$0") example.com
  $(basename "$0") 203.0.113.10:8080            # custom port, finds domains, asks which
  $(basename "$0") -d example.com:8443 -i 203.0.113.10:8443
  $(basename "$0") -p 8080 example.com
  $(basename "$0") -L -o report.txt example.com

Only run against targets you are authorized to test.
EOF
}

die() { echo "[!] $*" >&2; exit 1; }

# ─── validation / parsing helpers ──────────────────────────────────────────
is_ip() {
  local v4='^([0-9]{1,3}\.){3}[0-9]{1,3}$'
  [[ "$1" =~ $v4 ]] || [[ "$1" =~ ^[0-9A-Fa-f:]+$ && "$1" == *:*:* ]]
}
is_domain() {
  local re='^([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}$'
  [[ "$1" =~ $re ]]
}
clean_host() {
  local h="$1"
  h="${h#http://}"; h="${h#https://}"; h="${h%%/*}"; h="${h//[[:space:]]/}"
  printf '%s' "$h"
}
valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }

# parse_hostport "input" -> sets PH_HOST / PH_PORT; returns 1 on a bad port
parse_hostport() {
  local h re6p='^\[([^]]+)\]:([0-9]+)$' re6='^\[([^]]+)\]$'
  h="$(clean_host "$1")"; PH_HOST="$h"; PH_PORT=""
  if   [[ "$h" =~ $re6p ]]; then PH_HOST="${BASH_REMATCH[1]}"; PH_PORT="${BASH_REMATCH[2]}"
  elif [[ "$h" =~ $re6  ]]; then PH_HOST="${BASH_REMATCH[1]}"
  elif [[ "$h" == *:* && "$h" != *:*:* ]]; then PH_HOST="${h%:*}"; PH_PORT="${h##*:}"
  fi
  if [[ -n "$PH_PORT" ]]; then
    valid_port "$PH_PORT" || return 1
    PH_PORT=$((10#$PH_PORT))
  fi
  return 0
}

fmt_target() {   # fmt_target host port -> host, host:port or [v6]:port
  local h="$1" p="$2"
  [[ "$h" == *:* && -n "$p" ]] && h="[$h]"
  printf '%s%s' "$h" "${p:+:$p}"
}

# set_target "input" -> classifies as IP or domain and stores host/port
set_target() {
  parse_hostport "$1" || die "Invalid port in '$1' (must be 1-65535)."
  if is_ip "$PH_HOST"; then
    [[ -z "$IP" ]] || die "Only one IP allowed."
    IP="$PH_HOST"; IPORT="$PH_PORT"
  elif is_domain "$PH_HOST"; then
    [[ -z "$DOMAIN" ]] || die "Only one domain allowed."
    DOMAIN="$PH_HOST"; DPORT="$PH_PORT"
  else
    die "'$1' is not a valid domain or IP."
  fi
}

# ─── argument parsing ──────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)    usage; exit 0 ;;
    -V|--version) echo "$(basename "$0") $VERSION"; exit 0 ;;
    -d|--domain)  [[ $# -ge 2 ]] || die "$1 needs a value"
                  parse_hostport "$2" || die "Invalid port in '$2'."
                  is_domain "$PH_HOST" || die "Invalid domain: $2"
                  DOMAIN="$PH_HOST"; DPORT="$PH_PORT"; shift 2 ;;
    -i|--ip)      [[ $# -ge 2 ]] || die "$1 needs a value"
                  parse_hostport "$2" || die "Invalid port in '$2'."
                  is_ip "$PH_HOST" || die "Invalid IP: $2"
                  IP="$PH_HOST"; IPORT="$PH_PORT"; shift 2 ;;
    -p|--port)    [[ $# -ge 2 ]] || die "$1 needs a value"
                  valid_port "$2" || die "Invalid port: $2 (must be 1-65535)"
                  DEFAULT_PORT=$((10#$2)); shift 2 ;;
    -o|--output)  [[ $# -ge 2 ]] || die "$1 needs a value"; OUTFILE="$2"; SAVE=1; shift 2 ;;
    --no-save)    SAVE=0; shift ;;
    -t|--timeout) [[ $# -ge 2 ]] || die "$1 needs a value"; TIMEOUT="$2"; shift 2 ;;
    -L|--follow)  FOLLOW=1; shift ;;
    -k|--insecure) INSECURE=(-k); shift ;;
    -*) usage >&2; die "Unknown option: $1" ;;
    *)  set_target "$1"; shift ;;
  esac
done

[[ "$TIMEOUT" =~ ^[0-9]+$ ]] || die "Timeout must be an integer."
command -v curl >/dev/null || die "curl is required."

# ─── terminal styling (report file is always stripped of colors) ───────────
if [[ -t 1 ]]; then
  B=$'\e[1m'; D=$'\e[2m'; R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; C=$'\e[36m'; N=$'\e[0m'
else
  B=""; D=""; R=""; G=""; Y=""; C=""; N=""
fi
INTERACTIVE=0; [[ -t 0 && -t 1 ]] && INTERACTIVE=1

# ─── interactive helpers ───────────────────────────────────────────────────
confirm() {   # confirm "question" [y|n]  -> 0 if yes (default answer: n)
  local ans def="${2:-n}"
  if [[ "$def" == y ]]; then
    read -rp "$1 [Y/n]: " ans
    [[ ! "$ans" =~ ^[Nn] ]]
  else
    read -rp "$1 [y/N]: " ans
    [[ "$ans" =~ ^[Yy] ]]
  fi
}

# Ask for a directory and file name with readline (Tab completes folder names).
ask_output_path() {
  local dir name path
  echo "${D}Tip: type the first letters of a folder name and press Tab to complete it.${N}"
  while true; do
    read -erp "Save directory: " -i "$DEFAULT_DIR" dir
    dir="${dir/#\~/$HOME}"; dir="${dir:-.}"
    read -erp "File name: " -i "$DEFAULT_NAME" name
    if [[ -z "$name" ]]; then echo "${R}File name cannot be empty.${N}"; continue; fi
    path="${dir%/}/$name"
    if [[ -d "$path" ]]; then echo "${R}$path is a directory.${N}"; continue; fi
    if [[ -e "$path" ]] && ! confirm "$path already exists. Overwrite?"; then continue; fi
    [[ -d "$dir" ]] || echo "${D}Directory $dir will be created.${N}"
    OUTFILE="$path"
    return 0
  done
}

menu() {      # menu "title" items...  -> sets CHOICE (empty = skipped)
  local title="$1"; shift
  local items=("$@") i ans shown=${#items[@]} max=30
  (( shown > max )) && shown=$max
  CHOICE=""
  echo
  echo "${B}${title}${N}"
  for ((i = 0; i < shown; i++)); do
    printf '  %s[%d]%s %s\n' "$C" "$((i + 1))" "$N" "${items[$i]}"
  done
  if (( ${#items[@]} > shown )); then
    printf '  %s… %d more not shown — type a name from the list to pick it directly%s\n' \
      "$D" "$(( ${#items[@]} - shown ))" "$N"
  fi
  printf '  %s[0]%s Skip\n' "$D" "$N"
  while true; do
    read -rp "Choose 0-${shown}: " ans
    if [[ "$ans" =~ ^[0-9]+$ ]] && (( ans <= shown )); then
      (( ans == 0 )) || CHOICE="${items[$((ans - 1))]}"
      return 0
    fi
    for i in "${items[@]}"; do
      [[ "$ans" == "$i" ]] && { CHOICE="$i"; return 0; }
    done
    echo "${R}Invalid choice.${N}"
  done
}

# ─── discovery ─────────────────────────────────────────────────────────────
domains_for_ip() {
  local ip="$1"
  {
    command -v dig >/dev/null && dig +short -x "$ip" 2>/dev/null
    curl -s --max-time 20 "https://api.hackertarget.com/reverseiplookup/?q=${ip}" 2>/dev/null
  } | tr -d '\r' | sed 's/\.$//' | tr 'A-Z' 'a-z' \
    | grep -E '^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$' | sort -u
}

ips_for_domain() {
  local d="$1"
  {
    if command -v dig >/dev/null; then dig +short "$d" A "$d" AAAA 2>/dev/null
    else getent ahosts "$d" 2>/dev/null | awk '{print $1}'; fi
  } | tr -d '\r' | while read -r line; do is_ip "$line" && echo "$line"; done | sort -u
}

# ─── gather targets ────────────────────────────────────────────────────────
if [[ -z "$DOMAIN" && -z "$IP" ]]; then
  [[ $INTERACTIVE -eq 1 ]] || die "No target provided. Use -h for help."
  echo "${B}Enter a domain, an IP, or both (leave one empty to skip it).${N}"
  echo "${D}A custom port can be added as :PORT, e.g. example.com:8443 or 203.0.113.10:8080${N}"
  read -rp "Domain: " d_in
  read -rp "IP address: " i_in
  [[ -z "$d_in" ]] || set_target "$d_in"
  [[ -z "$i_in" ]] || set_target "$i_in"
  [[ -n "$DOMAIN" || -n "$IP" ]] || die "You must enter a domain or an IP."
fi

# Apply default port to targets without their own
if [[ -n "$DEFAULT_PORT" ]]; then
  [[ -n "$DOMAIN" && -z "$DPORT" ]] && DPORT="$DEFAULT_PORT"
  [[ -n "$IP" && -z "$IPORT" ]] && IPORT="$DEFAULT_PORT"
fi

[[ -n "$DOMAIN" ]] && TARGETS+=("$DOMAIN|$DPORT")
[[ -n "$IP" ]] && TARGETS+=("$IP|$IPORT")

if [[ -n "$IP" && -z "$DOMAIN" ]]; then
  # Only IP given -> offer to find domains on it
  if [[ $INTERACTIVE -eq 1 ]]; then
    echo
    if confirm "Look up domains registered on $IP and audit one of them?"; then
      echo "${D}Searching (reverse DNS + reverse-IP lookup)...${N}"
      mapfile -t found < <(domains_for_ip "$IP")
      if (( ${#found[@]} == 0 )); then
        echo "${Y}No domains found for $IP.${N}"
      else
        NOTES+=("Domains found on $IP: ${#found[@]}")
        if (( ${#found[@]} == 1 )); then
          echo "Found 1 domain: ${B}${found[0]}${N}"
          confirm "Audit ${found[0]} too?" && CHOICE="${found[0]}" || CHOICE=""
        else
          echo "${Y}Note: shared/CDN IPs may list unrelated domains.${N}"
          menu "Found ${#found[@]} domains on $IP — pick one to audit:" "${found[@]}"
        fi
        if [[ -n "$CHOICE" ]]; then
          DOMAIN="$CHOICE"; DPORT="$IPORT"
          TARGETS=("$DOMAIN|$DPORT" "$IP|$IPORT")
          NOTES+=("Domain selected for audit: $(fmt_target "$DOMAIN" "$DPORT")")
        fi
      fi
    fi
  else
    echo "[i] Non-interactive: skipping domain discovery for $IP." >&2
  fi
elif [[ -n "$DOMAIN" && -z "$IP" ]]; then
  # Only domain given -> offer to find its IP(s)
  if [[ $INTERACTIVE -eq 1 ]]; then
    echo
    if confirm "Resolve the IP address of $DOMAIN and audit it too?"; then
      mapfile -t found < <(ips_for_domain "$DOMAIN")
      if (( ${#found[@]} == 0 )); then
        echo "${Y}Could not resolve $DOMAIN.${N}"
      else
        NOTES+=("IPs resolved for $DOMAIN: ${found[*]}")
        if (( ${#found[@]} == 1 )); then
          echo "Resolved: ${B}${found[0]}${N}"; CHOICE="${found[0]}"
        else
          menu "$DOMAIN resolves to ${#found[@]} IPs — pick one to audit:" "${found[@]}"
        fi
        if [[ -n "$CHOICE" ]]; then
          IP="$CHOICE"; IPORT="$DPORT"
          TARGETS+=("$IP|$IPORT")
          NOTES+=("IP selected for audit: $(fmt_target "$IP" "$IPORT")")
        fi
      fi
    fi
  else
    echo "[i] Non-interactive: skipping IP resolution for $DOMAIN." >&2
  fi
fi

if [[ -n "$DOMAIN" ]]; then BASE="$DOMAIN${DPORT:+_$DPORT}"; else BASE="$IP${IPORT:+_$IPORT}"; fi
DEFAULT_DIR="raw/headers"
DEFAULT_NAME="${BASE//:/_}_headers_report.txt"

if [[ -n "$OUTFILE" ]]; then
  SAVE=1                                   # -o given: save there, no questions
elif [[ "$SAVE" == "0" ]]; then
  :                                        # --no-save
elif [[ $INTERACTIVE -eq 1 ]]; then
  echo
  if confirm "Save the report to a file?" y; then
    ask_output_path; SAVE=1
  else
    SAVE=0
  fi
else
  OUTFILE="$DEFAULT_DIR/$DEFAULT_NAME"; SAVE=1   # no terminal: keep the default save
fi

if [[ "$SAVE" == "1" ]]; then
  mkdir -p "$(dirname "$OUTFILE")" || die "Cannot create directory for $OUTFILE"
fi

# ─── report ────────────────────────────────────────────────────────────────
LINE="────────────────────────────────────────────────────────────────────────"
section() { printf '\n%s%s%s\n%s %s%s\n%s%s%s\n' "$C" "$LINE" "$N" "$B" "$1" "$N" "$C" "$LINE" "$N"; }

risk_color() {
  case "$1" in
    Medium) printf '%s' "$R" ;;
    Low-Medium) printf '%s' "$Y" ;;
    *) printf '%s' "$D" ;;
  esac
}

audit_host() {
  local host="$1" port="$2" label url_host https_hdrs http_hdrs audit_src status location code verdict
  local present=0 missing=0 opts
  label="$(fmt_target "$host" "$port")"
  url_host="$host"; [[ "$host" == *:* ]] && url_host="[$host]"
  url_host="${url_host}${port:+:$port}"
  opts=(-sI --max-time "$TIMEOUT" "${INSECURE[@]}")
  is_ip "$host" && opts+=(-k)   # IP targets rarely match the certificate

  https_hdrs=$(curl "${opts[@]}" "https://$url_host" | tr -d '\r') || true
  http_hdrs=$(curl "${opts[@]}" "http://$url_host" | tr -d '\r') || true

  printf '\n%s▶ TARGET: %s%s\n' "$B" "$label" "$N"

  section "1. Security headers audit"
  if [[ $FOLLOW -eq 1 ]]; then
    audit_src=$(curl -L "${opts[@]}" "https://$url_host" | tr -d '\r') || true
    audit_src=$(awk 'BEGIN{RS="\n\n"; ORS="\n"} NF{last=$0} END{print last}' <<<"$audit_src")
    printf '  %s(following redirects; auditing the final response)%s\n\n' "$D" "$N"
  else
    audit_src="$https_hdrs"
    printf '  %s(auditing the first HTTPS response; use -L to follow redirects)%s\n\n' "$D" "$N"
  fi

  if [[ -z "$audit_src" && -n "$http_hdrs" ]]; then
    audit_src="$http_hdrs"
    printf '  %sHTTPS unavailable — auditing the plain-HTTP response instead (HSTS only applies over HTTPS).%s\n\n' "$Y" "$N"
  fi

  if [[ -z "$audit_src" ]]; then
    printf '  %sNo HTTP(S) response — cannot audit.%s\n' "$R" "$N"
  else
    local entry name risk impact value
    for entry in "${SECURITY_HEADERS[@]}"; do
      IFS='|' read -r name risk impact <<<"$entry"
      value=$(grep -i "^${name}:" <<<"$audit_src" | head -n1)
      if [[ -n "$value" ]]; then
        printf '  %s✔ PRESENT%s  %s\n' "$G" "$N" "$value"
        present=$((present + 1))
      else
        printf '  %s✘ MISSING%s  %s%-29s%s %s%-16s%s %s\n' \
          "$R" "$N" "$B" "$name" "$N" "$(risk_color "$risk")" "[$risk]" "$N" "$impact"
        missing=$((missing + 1))
      fi
    done
    printf '\n  %s✔ Present: %d%s    %s✘ Missing: %d%s    Total checked: %d\n' \
      "$G" "$present" "$N" "$R" "$missing" "$N" "${#SECURITY_HEADERS[@]}"
  fi

  section "2. HTTPS response headers  (https://$label)"
  if [[ -n "$https_hdrs" ]]; then printf '%s\n' "$https_hdrs" | sed '/^$/d;s/^/  /'
  else printf '  %sNo response%s\n' "$R" "$N"; fi

  section "3. HTTP response headers  (http://$label)"
  if [[ -n "$http_hdrs" ]]; then printf '%s\n' "$http_hdrs" | sed '/^$/d;s/^/  /'
  else printf '  %sNo response%s\n' "$R" "$N"; fi

  section "4. HTTP → HTTPS redirect check"
  [[ -n "$port" ]] && printf '  %s(custom port %s: both schemes tried on this port only)%s\n' "$D" "$port" "$N"
  if [[ -z "$http_hdrs" ]]; then
    printf '  HTTP not reachable (no response).\n'
  else
    status=$(head -n1 <<<"$http_hdrs")
    location=$(grep -i '^location:' <<<"$http_hdrs" | head -n1)
    code=$(awk 'NR==1{print $2}' <<<"$status")
    case "$code" in
      301|308) verdict="${G}Permanent redirect (good if it points to HTTPS)${N}" ;;
      302|303|307) verdict="${Y}Temporary redirect (prefer 301/308 + HSTS)${N}" ;;
      200) verdict="${R}HTTP served without redirect (no HTTPS enforcement)${N}" ;;
      *) verdict="${Y}Unexpected status $code — review manually${N}" ;;
    esac
    printf '  Status   : %s\n  Location : %s\n  Verdict  : %s\n' "$status" "${location:-<none>}" "$verdict"
  fi
}

report() {
  local t n labels=()
  for t in "${TARGETS[@]}"; do labels+=("$(fmt_target "${t%%|*}" "${t#*|}")"); done
  printf '%s╔══════════════════════════════════════════════════════════════════════╗%s\n' "$B" "$N"
  printf '%s║  HTTP SECURITY HEADER REPORT%-41s║%s\n' "$B" "" "$N"
  printf '%s╚══════════════════════════════════════════════════════════════════════╝%s\n' "$B" "$N"
  printf '  Targets : %s\n' "${labels[*]}"
  printf '  Date    : %s\n' "$(date '+%Y-%m-%d %H:%M:%S %Z')"
  for n in "${NOTES[@]+"${NOTES[@]}"}"; do printf '  Note    : %s\n' "$n"; done

  for t in "${TARGETS[@]}"; do audit_host "${t%%|*}" "${t#*|}"; done

  section "Done"
  if [[ "$SAVE" == "1" ]]; then printf '  Report saved to: %s\n\n' "$OUTFILE"
  else printf '  Report not saved.\n\n'; fi
}

if [[ "$SAVE" == "1" ]]; then
  tmp=$(mktemp) || die "mktemp failed"
  trap 'rm -f "$tmp"' EXIT
  report | tee "$tmp"
  sed $'s/\x1b\\[[0-9;]*m//g' "$tmp" > "$OUTFILE"
else
  report
fi
