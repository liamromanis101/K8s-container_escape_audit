#!/usr/bin/env bash
# =============================================================================
# container_escape_audit.sh  —  v4.8.10
# Copyright (c) 2026 Liam Romanis
#
# Licence: Creative Commons Attribution-NonCommercial 4.0 International
#          (CC BY-NC 4.0)
#          https://creativecommons.org/licenses/by-nc/4.0/
# SPDX-License-Identifier: CC-BY-NC-4.0
#
# You are free to use, share, and adapt this tool for non-commercial purposes,
# provided you give appropriate credit and indicate any changes made.
# Commercial use requires explicit written permission from the author.
#
# Detects potential container escape vectors from within a running container.
# Intended for AUTHORISED security assessments only.
#
# Usage:
#   chmod +x container_escape_audit.sh
#   ./container_escape_audit.sh [options]
#
# Options:
#   --report <file>      Write a detailed human-readable report to <file>,
#                         used EXACTLY as given — no timestamp is appended.
#                         (default: container_escape_report_<timestamp>.txt)
#   --report-name <name> Use <name> as the report file's base name, with the
#                         same "_<timestamp>.txt" suffix the default uses —
#                         e.g. --report-name prod-node-07 produces
#                         prod-node-07_20260714_153000.txt. If --report is
#                         ALSO given, --report is used verbatim and
#                         --report-name is ignored (a warning is printed).
#                         If neither is given, the original default name
#                         (container_escape_report_<timestamp>.txt) is used
#                         unchanged.
#   --json            Also emit a machine-readable JSON summary to stdout
#   --quiet           Suppress info lines; print only WARN/CRITICAL to terminal
#   --no-report       Skip writing the report file entirely
#   --cve-conf <file> Path to CVE check config file
#                     (default: same directory as this script / cve_checks.conf)
#   --network         Opt-in ACTIVE probing for unauthenticated network services
#                     (Redis, etcd, Memcached, Docker API, Elasticsearch, Mongo)
#                     reachable from this Pod. Connect-and-identify only — no
#                     writes or exploitation. Requires the targets to be in scope.
#   --check-updates   Check github.com/liamromanis101/K8s-container_escape_audit
#                     for a newer script release (release.txt) and a newer CVE
#                     database (cve_release.txt vs. this cve_checks.conf's own
#                     "Last updated" line). Completely opt-in — no network call
#                     is made at all unless this flag is given. Prints:
#                       ## Update Check:
#                       [Script]: Yes|No
#                       [CVEs]: Yes|No
#                     If GitHub can't be reached, prints that plainly and
#                     tells you to check the repo manually — never fails or
#                     blocks the rest of the audit.
#
# Each finding in the report includes:
#   - What it is
#   - Impact
#   - Exploitability
#   - Recommendation
# =============================================================================

set -uo pipefail

# ---------------------------------------------------------------------------
# CLI flags
# ---------------------------------------------------------------------------
OUTPUT_JSON=false
QUIET=false
NO_REPORT=false
DUMP_STATE=false
CHECK_UPDATES=false
SCRIPT_VERSION="4.8.10"
REPORT_NAME_BASE="container_escape_report"   # default base name; overridable via --report-name
REPORT_FILE=""                                 # left empty until after arg parsing unless --report is given explicitly
REPORT_FILE_EXPLICIT=false                     # true only if --report set the filename verbatim
CVE_CONF_ENV="${CVE_CONF:-}"                   # capture env var BEFORE the next line clears it
CVE_CONF=""
NETWORK_PROBE=false                            # --network: opt-in unauthenticated-service probing (active)

while [[ $# -gt 0 ]]; do
  case "$1" in
    --json)          OUTPUT_JSON=true ;;
    --quiet)         QUIET=true ;;
    --no-report)     NO_REPORT=true ;;
    --report)        shift; REPORT_FILE="$1"; REPORT_FILE_EXPLICIT=true ;;
    --report-name)   shift; REPORT_NAME_BASE="$1" ;;
    --cve-conf)      shift; CVE_CONF="$1" ;;
    --dump-state)    DUMP_STATE=true ;;
    --network)       NETWORK_PROBE=true ;;
    --check-updates) CHECK_UPDATES=true ;;
    *) echo "Unknown option: $1" >&2 ;;
  esac
  shift
done

# Resolve the CVE conf path here (CLI flag > environment variable > script
# directory) rather than just before run_cve_checks — the update-check
# (below, if --check-updates is given) also needs to know which conf file's
# "Last updated" line to compare, so both need this resolved early.
if [[ -z "$CVE_CONF" ]]; then
  CVE_CONF="${CVE_CONF_ENV:-}"
fi
if [[ -z "$CVE_CONF" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  CVE_CONF="${SCRIPT_DIR}/cve_checks.conf"
fi

# --report always wins if both are given — it's a complete, verbatim filename
# and there's no sensible way to also honour a base name on top of it.
if [[ "$REPORT_FILE_EXPLICIT" == true && "$REPORT_NAME_BASE" != "container_escape_report" ]]; then
  echo "Note: --report was given a full filename; --report-name is ignored (using --report as-is)." >&2
fi

# Only compute the base-name + timestamp filename if --report did NOT already
# set one explicitly — this is what makes --report-name's "continue with the
# existing method if unset" behaviour work: an unset --report-name leaves
# REPORT_NAME_BASE at its original default, reproducing the exact filename
# the script always used, just via this variable instead of a literal.
if [[ "$REPORT_FILE_EXPLICIT" == false ]]; then
  REPORT_FILE="${REPORT_NAME_BASE}_$(date +%Y%m%d_%H%M%S).txt"
fi

# ---------------------------------------------------------------------------
# Colour helpers (disabled when JSON mode or non-TTY)
# ---------------------------------------------------------------------------
if [[ "$OUTPUT_JSON" == false && -t 1 ]]; then
  RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
  CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'
else
  RED=''; YELLOW=''; GREEN=''; CYAN=''; BOLD=''; RESET=''
fi

# ---------------------------------------------------------------------------
# Update check (opt-in via --check-updates only — this tool otherwise makes
# NO network calls at all; nothing here runs unless explicitly requested).
#
# Checks two independent things against two small files in the repo:
#   release.txt      - just the latest script version, e.g. "4.7"
#   cve_release.txt  - just the date cve_checks.conf was last updated,
#                      e.g. "2026-07-20", compared against the LOCAL conf
#                      file's own "# Last updated: YYYY-MM-DD" trailer line
#                      (so it reflects whatever cve_checks.conf is actually
#                      in use, not an assumption baked into the script).
#
# Self-contained on purpose (its own version comparator, no dependency on
# functions defined later in the file) so it can run immediately after the
# banner, before any checks, rather than waiting on the CVE engine to load.
# ---------------------------------------------------------------------------
_update_ver_lt() {
  local a="$1" b="$2"
  [[ "$a" == "$b" ]] && return 1
  [[ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | head -1)" == "$a" ]]
}

check_for_updates() {
  [[ "$CHECK_UPDATES" == false ]] && return
  [[ "$OUTPUT_JSON" == true ]] && return  # plain-text output would corrupt the JSON stream on stdout

  local repo_raw="https://raw.githubusercontent.com/liamromanis101/K8s-container_escape_audit/main"
  local have_fetch=true
  _uc_fetch() { :; }
  if command -v curl >/dev/null 2>&1; then
    _uc_fetch() { curl -fsSL --max-time 4 --connect-timeout 2 "$1" 2>/dev/null; }
  elif command -v wget >/dev/null 2>&1; then
    _uc_fetch() { wget -qO- --timeout=4 "$1" 2>/dev/null; }
  else
    have_fetch=false
  fi

  echo ""
  echo "## Update Check:"

  if [[ "$have_fetch" == false ]]; then
    echo "Could not check for updates: neither curl nor wget is available on this system."
    echo "Please check https://github.com/liamromanis101/K8s-container_escape_audit manually."
    echo ""
    return
  fi

  local remote_script_ver remote_cve_date
  remote_script_ver="$(_uc_fetch "${repo_raw}/release.txt" | tr -d '[:space:]')"
  remote_cve_date="$(_uc_fetch "${repo_raw}/cve_release.txt" | tr -d '[:space:]')"

  if [[ -z "$remote_script_ver" && -z "$remote_cve_date" ]]; then
    echo "Could not reach GitHub — no network access, blocked egress, or the"
    echo "repository was temporarily unreachable. Please check"
    echo "https://github.com/liamromanis101/K8s-container_escape_audit manually."
    echo ""
    return
  fi

  local script_status="Unknown"
  if [[ "$remote_script_ver" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
    if _update_ver_lt "$SCRIPT_VERSION" "$remote_script_ver"; then
      script_status="Yes"
    else
      script_status="No"
    fi
  fi

  local local_cve_date=""
  if [[ -f "$CVE_CONF" ]]; then
    local_cve_date="$(grep -oE '^# Last updated: [0-9]{4}-[0-9]{2}-[0-9]{2}' "$CVE_CONF" 2>/dev/null | head -1 | awk '{print $NF}')"
  fi
  local cve_status="Unknown"
  if [[ "$remote_cve_date" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
    if [[ -n "$local_cve_date" ]]; then
      if [[ "$local_cve_date" < "$remote_cve_date" ]]; then
        cve_status="Yes"
      else
        cve_status="No"
      fi
    fi
  fi

  echo "[Script]: ${script_status}"
  echo "[CVEs]: ${cve_status}"
  if [[ "$script_status" == "Yes" || "$cve_status" == "Yes" ]]; then
    echo "See: https://github.com/liamromanis101/K8s-container_escape_audit/releases"
  fi
  [[ "$script_status" == "Unknown" || "$cve_status" == "Unknown" ]] && \
    echo "(An 'Unknown' result means the corresponding remote file was missing or unreadable — check the repo manually.)"
  echo ""
}

# ---------------------------------------------------------------------------
# Findings store
# ---------------------------------------------------------------------------
declare -A FINDINGS
FINDING_ORDER=()
SEP=$'\x1f'

add_finding() {
  local id="$1" severity="$2" title="$3"
  local what="${4:-}" impact="${5:-}" exploit="${6:-}" rec="${7:-}" evidence="${8:-}"
  FINDINGS["$id"]="${severity}${SEP}${title}${SEP}${what}${SEP}${impact}${SEP}${exploit}${SEP}${rec}${SEP}${evidence}"
  FINDING_ORDER+=("$id")
}

# ---------------------------------------------------------------------------
# Generic system-state registry
# ---------------------------------------------------------------------------
# Standard checks record generic, CVE-agnostic facts about the system here so
# that later composite CVE checks can reference them instead of re-deriving the
# same signal. Keys are stable identifiers (e.g. MAC_ENFORCING, USERNS_RESTRICTED);
# values are one of: true / false / unknown  (or a short token where a boolean
# is insufficient, e.g. MAC_MODE=enforcing|permissive|disabled|none).
#
# Rationale (see design notes): a fact like "is an enforcing LSM active" or
# "are unprivileged user namespaces restricted" is a property of the system,
# not of any one CVE. Computing it once and publishing it here avoids every
# CVE check re-implementing AppArmor/SELinux/userns probing, and means adding a
# new standard signal automatically benefits every CVE that consumes it.
declare -A SYS_STATE

# set_state KEY VALUE  — publish a generic system-state fact.
set_state() {
  SYS_STATE["$1"]="$2"
}

# get_state KEY [DEFAULT]  — read a fact; prints DEFAULT (or "unknown") if unset.
get_state() {
  local key="$1" default="${2:-unknown}"
  if [[ -n "${SYS_STATE[$key]+x}" ]]; then
    printf '%s' "${SYS_STATE[$key]}"
  else
    printf '%s' "$default"
  fi
}


# ---------------------------------------------------------------------------
# Terminal logging helpers
# ---------------------------------------------------------------------------
info()  { [[ "$QUIET" == false && "$OUTPUT_JSON" == false ]] && echo -e "${CYAN}[INFO]${RESET}  $*"; }
warn()  { [[ "$OUTPUT_JSON" == false ]] && echo -e "${YELLOW}[WARN]${RESET}  $*"; }
crit()  { [[ "$OUTPUT_JSON" == false ]] && echo -e "${RED}[CRIT]${RESET}  $*"; }
ok()    { [[ "$QUIET" == false && "$OUTPUT_JSON" == false ]] && echo -e "${GREEN}[ OK ]${RESET}  $*"; }
hdr()   { [[ "$OUTPUT_JSON" == false ]] && echo -e "\n${BOLD}${CYAN}--- $* ---${RESET}"; }

# ---------------------------------------------------------------------------
# CVE evidence trail
# ---------------------------------------------------------------------------
# Each CVE check records the individual sub-tests it performs — the concrete
# observation AND the raw value behind it — into CVE_EVIDENCE. The buffer is
# reset at the start of every CVE check via _ev_reset, accumulated by _ev as
# the helpers run, and rendered both to stdout (beneath the verdict line) and
# into the finding's 7th 'evidence' field for the report and JSON.
#
# Each entry has the form "<outcome>${US}<label>${US}<detail>" where outcome is
# one of PASS / FLAG / INFO / SKIP, used only to pick a glyph/colour on stdout.
CVE_EVIDENCE=()
EUS=$'\x1e'   # unit separator between outcome/label/detail within one entry
EROW=$'\x1d'  # row separator between evidence entries when packed into a field
KVER_VERDICT=""   # set by _kernel_in_affected_range: fixed|not-affected|vulnerable|defer|unknown
LIVE_PATCH_SUFFIX=""   # set by check_live_patching: appended to version-based CVE verdicts when a live-patch agent is present

_ev_reset() { CVE_EVIDENCE=(); }

# _ev <outcome> <label> <detail>
#   outcome: PASS | FLAG | INFO | SKIP
#   label  : short name of the sub-test (e.g. "Kernel version range")
#   detail : the concrete result incl. raw values (e.g. "running=6017000 ...")
_ev() {
  local outcome="$1" label="$2" detail="${3:-}"
  CVE_EVIDENCE+=("${outcome}${EUS}${label}${EUS}${detail}")
}

# Glyph + colour for an evidence outcome (stdout only)
_ev_glyph() {
  case "$1" in
    PASS) echo -e "${GREEN}+${RESET}" ;;
    FLAG) echo -e "${YELLOW}!${RESET}" ;;
    SKIP) echo -e "${CYAN}~${RESET}" ;;
    *)    echo -e "${CYAN}.${RESET}" ;;
  esac
}

# Print the accumulated evidence to stdout as indented sub-bullets.
# Long detail lines are word-wrapped to the terminal width and continuation
# lines are hang-indented to align under the first line's text, so wrapped
# output stays in the indented column instead of falling back to column 0.
# Suppressed in --quiet and --json modes (the report/JSON still carry it).
_ev_print_stdout() {
  [[ "$OUTPUT_JSON" == true || "$QUIET" == true ]] && return
  local entry outcome label detail glyph

  # Visible prefix is: 9 spaces + 1 glyph char + 1 space = 11 columns.
  # Continuation lines are indented to that same column.
  local indent="           "   # 11 spaces

  # Determine wrap width from the terminal, default to 100, clamp to a sane min.
  local width="${COLUMNS:-0}"
  if [[ "$width" -le 0 ]]; then
    width=$(tput cols 2>/dev/null || echo 100)
  fi
  [[ "$width" -lt 40 ]] && width=100
  # Width available for the wrapped text after the 11-column indent.
  local textw=$(( width - 11 ))
  [[ "$textw" -lt 30 ]] && textw=30

  for entry in "${CVE_EVIDENCE[@]}"; do
    IFS="$EUS" read -r outcome label detail <<< "$entry"
    glyph=$(_ev_glyph "$outcome")

    local body
    if [[ -n "$detail" ]]; then
      body="${label}: ${detail}"
    else
      body="${label}"
    fi

    # Word-wrap the body, then attach the glyph prefix to the first line and
    # hang-indent every continuation line to the same column.
    local first_line=true
    while IFS= read -r wrapped; do
      if [[ "$first_line" == true ]]; then
        echo -e "         ${glyph} ${wrapped}"
        first_line=false
      else
        echo -e "${indent}${wrapped}"
      fi
    done < <(printf '%s\n' "$body" | fold -s -w "$textw")
  done
}

# Pack the current CVE_EVIDENCE buffer into a single field value (rows joined
# with EROW) for storage in the finding. Returns empty string if no evidence.
_ev_pack() {
  local out="" entry
  for entry in "${CVE_EVIDENCE[@]}"; do
    [[ -n "$out" ]] && out+="${EROW}"
    out+="${entry}"
  done
  printf '%s' "$out"
}

# ---------------------------------------------------------------------------
# Report writer
# ---------------------------------------------------------------------------
write_report() {
  [[ "$NO_REPORT" == true ]] && return
  local f="$REPORT_FILE"

  {
    echo "============================================================"
    echo " CONTAINER ESCAPE AUDIT REPORT"
    echo " Generated  : $(date)"
    echo " Hostname   : $(hostname 2>/dev/null || echo 'unknown')"
    echo " Kernel     : $(uname -r 2>/dev/null || echo 'unknown')"
    echo " UID / GID  : $(id 2>/dev/null || echo 'unknown')"
    echo " CGroup     : $(cat /proc/1/cgroup 2>/dev/null | head -1 || echo 'unknown')"
    echo "============================================================"
    echo ""

    local n_crit=0 n_high=0 n_med=0 n_info=0
    for fid in "${FINDING_ORDER[@]}"; do
      IFS="$SEP" read -r sev _ _ _ _ _ _ <<< "${FINDINGS[$fid]}"
      case "$sev" in
        CRITICAL) (( n_crit++ )) ;;
        HIGH)     (( n_high++ )) ;;
        MEDIUM)   (( n_med++  )) ;;
        INFO)     (( n_info++ )) ;;
      esac
    done

    echo "EXECUTIVE SUMMARY"
    echo "------------------------------------------------------------"
    printf "  %-12s %d\n" "CRITICAL:"  "$n_crit"
    printf "  %-12s %d\n" "HIGH:"      "$n_high"
    printf "  %-12s %d\n" "MEDIUM:"    "$n_med"
    printf "  %-12s %d\n" "INFO:"      "$n_info"
    printf "  %-12s %d\n" "TOTAL:"     "$(( n_crit + n_high + n_med + n_info ))"
    echo ""

    for pass in CRITICAL HIGH MEDIUM INFO; do
      local printed_header=false
      for fid in "${FINDING_ORDER[@]}"; do
        IFS="$SEP" read -r sev title what impact exploit rec evidence <<< "${FINDINGS[$fid]}"
        [[ "$sev" != "$pass" ]] && continue

        if [[ "$printed_header" == false ]]; then
          echo "============================================================"
          echo " $pass FINDINGS"
          echo "============================================================"
          printed_header=true
        fi

        local border="  ------------------------------------------------------------"
        echo ""
        echo "  ID           : $fid"
        echo "  Severity     : $sev"
        echo "  Title        : $title"
        echo ""
        echo "  WHAT IT IS"
        echo "$what" | fold -s -w 70 | sed 's/^/    /'
        echo ""
        if [[ -n "$evidence" ]]; then
          echo "  CHECKS PERFORMED"
          local _row _o _l _d _mark
          while IFS= read -r _row; do
            [[ -z "$_row" ]] && continue
            IFS="$EUS" read -r _o _l _d <<< "$_row"
            case "$_o" in
              PASS) _mark="[pass]" ;;
              FLAG) _mark="[FLAG]" ;;
              SKIP) _mark="[skip]" ;;
              *)    _mark="[info]" ;;
            esac
            if [[ -n "$_d" ]]; then
              printf '    %s %s: %s\n' "$_mark" "$_l" "$_d" | fold -s -w 74 | sed '2,$s/^/        /'
            else
              printf '    %s %s\n' "$_mark" "$_l"
            fi
          done <<< "$(printf '%s' "$evidence" | tr "$EROW" '\n')"
          echo ""
        fi
        echo "  IMPACT"
        echo "$impact" | fold -s -w 70 | sed 's/^/    /'
        echo ""
        echo "  EXPLOITABILITY"
        echo "$exploit" | fold -s -w 70 | sed 's/^/    /'
        echo ""
        echo "  RECOMMENDATION"
        echo "$rec" | fold -s -w 70 | sed 's/^/    /'
        echo ""
        echo "$border"
      done
    done

    echo ""
    echo "END OF REPORT"
    echo "This report was generated for authorised security assessment purposes only."

  } > "$f"

  echo -e "\n${GREEN}[REPORT]${RESET} Written to: ${BOLD}$f${RESET}"
}

# ---------------------------------------------------------------------------
# JSON emitter
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# _json_escape — escape a string for safe inclusion in JSON.
# Handles backslash, double-quote, control chars (tab/newline/CR) and any
# literal backslash-escapes carried in field text (e.g. "\0", "\n"). Without
# this, descriptions containing a backslash or a raw control char produce
# invalid JSON. Prefer python3 when present (fully correct), else fall back to
# sed for the common cases.
# ---------------------------------------------------------------------------
_json_escape() {
  local s="$1"
  if command -v python3 &>/dev/null; then
    printf '%s' "$s" | python3 -c 'import json,sys; sys.stdout.write(json.dumps(sys.stdin.read())[1:-1])'
  else
    # Fallback: backslash first, then quotes, then collapse real control chars.
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\t'/\\t}"
    s="${s//$'\r'/\\r}"
    s="${s//$'\n'/\\n}"
    printf '%s' "$s"
  fi
}

emit_json() {
  local first=true
  echo "{"
  echo "  \"tool\": \"container_escape_audit\","
  echo "  \"version\": \"${SCRIPT_VERSION}\","
  echo "  \"timestamp\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
  echo "  \"host\": \"$(hostname 2>/dev/null || echo 'unknown')\","
  echo "  \"kernel\": \"$(uname -r 2>/dev/null || echo 'unknown')\","
  echo "  \"findings\": ["
  for fid in "${FINDING_ORDER[@]}"; do
    IFS="$SEP" read -r sev title what impact exploit rec evidence <<< "${FINDINGS[$fid]}"
    [[ "$first" == false ]] && echo ","
    first=false
    printf '    {\n      "id": "%s",\n      "severity": "%s",\n      "title": "%s",\n      "what": "%s",\n      "impact": "%s",\n      "exploitability": "%s",\n      "recommendation": "%s",\n      "checks_performed": [' \
      "$(_json_escape "$fid")" "$(_json_escape "$sev")" \
      "$(_json_escape "$title")" \
      "$(_json_escape "$what")" \
      "$(_json_escape "$impact")" \
      "$(_json_escape "$exploit")" \
      "$(_json_escape "$rec")"
    if [[ -n "$evidence" ]]; then
      local _ev_first=true _row _o _l _d
      echo ""
      while IFS= read -r _row; do
        [[ -z "$_row" ]] && continue
        IFS="$EUS" read -r _o _l _d <<< "$_row"
        [[ "$_ev_first" == false ]] && echo ","
        _ev_first=false
        printf '        {"outcome": "%s", "check": "%s", "detail": "%s"}' \
          "$(_json_escape "$_o")" "$(_json_escape "$_l")" "$(_json_escape "$_d")"
      done <<< "$(printf '%s' "$evidence" | tr "$EROW" '\n')"
      printf '\n      ]'
    else
      printf ']'
    fi
    printf '\n    }'
  done
  echo ""
  echo "  ]"
  echo "}"
}

# ===========================================================================
# CHECK FUNCTIONS  —  Checks 1-23
# ===========================================================================

check_privileged() {
  hdr "1. Privileged container"
  local capeff
  capeff=$(grep CapEff /proc/self/status | awk '{print $2}')
  if [[ "$capeff" == "0000003fffffffff" || "$capeff" == "000001ffffffffff" || \
        "$capeff" == "0000001fffffffff" ]]; then
    crit "Container appears PRIVILEGED (CapEff=$capeff)"
    add_finding "privileged_container" "CRITICAL" \
      "Container is running in privileged mode" \
      "The container was started with --privileged (or equivalent), granting it every Linux capability. The effective capability bitmask is $capeff." \
      "Full host compromise is trivial. A privileged container can mount the host's raw block devices, load kernel modules, modify kernel parameters, and escape all namespace isolation. This is operationally equivalent to having a root shell on the host node with no restrictions." \
      "Trivial. No exploit required. 'mount /dev/sda1 /mnt && chroot /mnt' gives immediate host root access. Automated tools such as deepce and CDK detect this and perform the escape automatically." \
      "Never use --privileged in production. Grant only specific required capabilities via --cap-add. Enforce Pod Security Admission (PSA) at the 'restricted' or 'baseline' level to prevent privileged pods cluster-wide."
  else
    ok "Container does not appear fully privileged (CapEff=$capeff)"
  fi
}

check_capabilities() {
  hdr "2. Dangerous Linux capabilities"
  local capeff
  capeff=$(grep CapEff /proc/self/status | awk '{print $2}')

  if command -v capsh &>/dev/null; then
    info "Decoded capabilities: $(capsh --decode="$capeff" 2>/dev/null || echo 'decode failed')"
  fi

  local -A CAP_NAME CAP_WHAT CAP_IMPACT CAP_EXPLOIT CAP_REC

  CAP_NAME[21]="CAP_SYS_ADMIN"
  CAP_WHAT[21]="CAP_SYS_ADMIN grants a broad set of administrative kernel privileges: mounting filesystems, creating namespaces, loading eBPF programs, and manipulating cgroup hierarchies."
  CAP_IMPACT[21]="Near-equivalent to full host root. Enables cgroup release_agent escape, mount-based host filesystem access, namespace manipulation, and eBPF-based kernel memory writes."
  CAP_EXPLOIT[21]="High. CAP_SYS_ADMIN alone is sufficient for the cgroup release_agent escape. CDK and deepce automate this."
  CAP_REC[21]="Remove CAP_SYS_ADMIN entirely. Apply PSA restricted profile. Block mount(2) and clone(2) with namespace flags via seccomp."

  CAP_NAME[19]="CAP_SYS_PTRACE"
  CAP_WHAT[19]="CAP_SYS_PTRACE allows attaching a debugger to any visible process, reading and writing its memory, and intercepting its system calls via ptrace(2)."
  CAP_IMPACT[19]="If the host PID namespace is shared, an attacker can attach to host processes to extract secrets, inject shellcode, or take over host daemons entirely."
  CAP_EXPLOIT[19]="Medium. Requires a visible privileged target process. gdb/strace attachment is trivial once a target is identified."
  CAP_REC[19]="Remove CAP_SYS_PTRACE. Never share the host PID namespace with application workloads. Enforce ptrace_scope >= 1 via sysctl on the host."

  CAP_NAME[16]="CAP_SYS_MODULE"
  CAP_WHAT[16]="CAP_SYS_MODULE allows loading and unloading Linux kernel modules directly into the running kernel via init_module(2) and delete_module(2)."
  CAP_IMPACT[16]="Unrestricted kernel code execution. A malicious kernel module can open reverse shells from kernel space, patch LSM hooks to disable AppArmor/SELinux, or disable seccomp enforcement."
  CAP_EXPLOIT[16]="High if a compiler or pre-built module is available. A minimal reverse-shell kernel module is approximately 20 lines of C."
  CAP_REC[16]="Remove CAP_SYS_MODULE. Lock module loading with kernel.modules_disabled=1 after boot. Apply seccomp to block init_module(2) and finit_module(2) syscalls."

  CAP_NAME[17]="CAP_SYS_RAWIO"
  CAP_WHAT[17]="CAP_SYS_RAWIO allows direct read/write access to physical memory (/dev/mem, /dev/kmem) and raw block devices, bypassing all filesystem abstractions."
  CAP_IMPACT[17]="Reading /dev/mem exposes all physical RAM including kernel secrets. Writing enables kernel patching and arbitrary code execution at the physical memory level."
  CAP_EXPLOIT[17]="Medium-high. Standard tools (dd) assist. Most effective against kernels without CONFIG_STRICT_DEVMEM=y."
  CAP_REC[17]="Remove CAP_SYS_RAWIO. Ensure /dev/mem is not exposed. Build kernels with CONFIG_STRICT_DEVMEM=y."

  CAP_NAME[2]="CAP_DAC_READ_SEARCH"
  CAP_WHAT[2]="CAP_DAC_READ_SEARCH bypasses discretionary access control checks for reading files and searching directories regardless of permissions."
  CAP_IMPACT[2]="Enables the Shocker exploit: using open_by_handle_at(2) to open files on the host filesystem by inode, bypassing chroot jails. A container can read /etc/shadow, SSH private keys, or any other sensitive host file."
  CAP_EXPLOIT[2]="Medium. The Shocker PoC is publicly available. Requires brute-forcing inode numbers, feasible on ext4 filesystems."
  CAP_REC[2]="Remove CAP_DAC_READ_SEARCH. Apply a seccomp profile blocking open_by_handle_at(2)."

  CAP_NAME[12]="CAP_NET_ADMIN"
  CAP_WHAT[12]="CAP_NET_ADMIN grants control over the host's network stack: creating interfaces, modifying routing tables, adjusting iptables/nftables rules."
  CAP_IMPACT[12]="An attacker can redirect traffic, sniff packets between pods, modify firewall rules, or create tunnel interfaces for covert exfiltration."
  CAP_EXPLOIT[12]="Medium. Requires network tooling in the container. Primary risk is lateral movement and traffic interception."
  CAP_REC[12]="Remove CAP_NET_ADMIN unless the workload manages network interfaces. Use Kubernetes NetworkPolicy for traffic control."

  CAP_NAME[7]="CAP_SETUID"
  CAP_WHAT[7]="CAP_SETUID allows changing the process's user ID to any value, including UID 0 (root), via setuid(2)."
  CAP_IMPACT[7]="An attacker can call setuid(0) to become root within the container, enabling exploitation of any other misconfiguration that requires root."
  CAP_EXPLOIT[7]="Low-medium alone, High combined with other findings. setuid(0) is a single syscall."
  CAP_REC[7]="Remove CAP_SETUID. Set runAsNonRoot: true and allowPrivilegeEscalation: false in the pod security context."

  CAP_NAME[6]="CAP_SETGID"
  CAP_WHAT[6]="CAP_SETGID allows changing the process's group ID to any value, including joining privileged groups such as docker, disk, or shadow."
  CAP_IMPACT[6]="Joining the docker group allows controlling the Docker daemon. Joining the disk group gives read/write access to all block devices."
  CAP_EXPLOIT[6]="Low-medium. Impact depends on which privileged groups exist."
  CAP_REC[6]="Remove CAP_SETGID. Run as a specific non-root user and group. Set allowPrivilegeEscalation: false."

  CAP_NAME[0]="CAP_CHOWN"
  CAP_WHAT[0]="CAP_CHOWN allows changing the ownership of any file to any user/group, bypassing normal ownership restrictions."
  CAP_IMPACT[0]="An attacker can chown any file including SUID binaries, sensitive config files, or key material on host-mounted paths."
  CAP_EXPLOIT[0]="Low-medium. Most effective as a chaining capability alongside other misconfigurations."
  CAP_REC[0]="Remove CAP_CHOWN unless strictly required. Use readOnlyRootFilesystem: true."

  CAP_NAME[39]="CAP_BPF"
  CAP_WHAT[39]="CAP_BPF (split out of CAP_SYS_ADMIN in kernel 5.8) permits loading BPF programs and creating most BPF map types via bpf(2)."
  CAP_IMPACT[39]="Combined with CAP_PERFMON (or CAP_SYS_ADMIN), a container can load kernel-tracing BPF programs to read arbitrary kernel memory and, in documented cross-container attacks, escape to the host. On its own it substantially widens the kernel attack surface reachable from the container."
  CAP_EXPLOIT[39]="Medium-high. The CAP_BPF + CAP_PERFMON container-escape chain is publicly documented ('Bewildered eBPF on Clouds'). Requires the bpf(2) syscall to be reachable (see check 28)."
  CAP_REC[39]="Remove CAP_BPF unless the workload legitimately loads eBPF. Block bpf(2) via seccomp. Prefer RuntimeDefault seccomp, which denies bpf(2)."

  CAP_NAME[38]="CAP_PERFMON"
  CAP_WHAT[38]="CAP_PERFMON (split out of CAP_SYS_ADMIN in kernel 5.8) grants access to performance-monitoring and observability interfaces including perf_event_open(2) and certain BPF helpers."
  CAP_IMPACT[38]="Extends the BPF/tracing attack surface. In combination with CAP_BPF it enables kernel-memory reads used in cross-container escape research. perf subsystem bugs have historically yielded LPE."
  CAP_EXPLOIT[38]="Medium. Primarily dangerous chained with CAP_BPF or against a vulnerable perf subsystem (see check 46 perf_event hardening)."
  CAP_REC[38]="Remove CAP_PERFMON unless profiling is required. Restrict perf_event_open(2) via kernel.perf_event_paranoid and seccomp."

  CAP_NAME[1]="CAP_DAC_OVERRIDE"
  CAP_WHAT[1]="CAP_DAC_OVERRIDE bypasses all discretionary access control (read, write, and execute permission checks) on files and directories."
  CAP_IMPACT[1]="Full read/write to any file the container can see regardless of ownership or mode. On any host-mounted path this permits editing /etc/passwd, SSH keys, SUID binaries, or unit files to escalate or escape."
  CAP_EXPLOIT[1]="Low-medium alone; High when any sensitive host path is mounted (see check 4). No exploit needed — it is a direct permission bypass."
  CAP_REC[1]="Remove CAP_DAC_OVERRIDE unless strictly required. Use readOnlyRootFilesystem: true and avoid mounting host paths."

  CAP_NAME[27]="CAP_MKNOD"
  CAP_WHAT[27]="CAP_MKNOD allows creating special files (device nodes) with mknod(2), including block and character devices."
  CAP_IMPACT[27]="A container can create a device node for a host block device (e.g. the root disk) and then read/write it directly, bypassing the filesystem entirely — a classic path to host disk access and escape when device cgroup controls are permissive."
  CAP_EXPLOIT[27]="Medium. Requires that the device cgroup allow access to the created node; where it does, 'mknod' + 'dd' against the host disk is straightforward."
  CAP_REC[27]="Remove CAP_MKNOD (it is dropped by the runtime default set but often re-added). Ensure the device cgroup denies unlisted devices."

  CAP_NAME[18]="CAP_SYS_CHROOT"
  CAP_WHAT[18]="CAP_SYS_CHROOT permits calling chroot(2) to change the apparent filesystem root."
  CAP_IMPACT[18]="Enables chroot-based confinement-escape tricks (double-chroot / fchdir breakout) and assists other escapes that manipulate the root directory. Dangerous mainly in combination with host-path visibility or CAP_DAC_READ_SEARCH."
  CAP_EXPLOIT[18]="Low-medium. A chaining primitive rather than a standalone escape."
  CAP_REC[18]="Remove CAP_SYS_CHROOT unless the workload legitimately re-roots. Apply seccomp blocking chroot(2)."

  CAP_NAME[13]="CAP_NET_RAW"
  CAP_WHAT[13]="CAP_NET_RAW allows opening raw and packet sockets (AF_PACKET), enabling arbitrary packet crafting and sniffing on the container's network."
  CAP_IMPACT[13]="Permits sniffing traffic of co-located pods on a shared L2 segment, ARP/DNS spoofing, and lateral-movement traffic interception. Not a host escape but a strong pivot primitive."
  CAP_EXPLOIT[13]="Medium. Requires packet tooling in the container; ARP-spoofing co-tenants is well tooled."
  CAP_REC[13]="Drop CAP_NET_RAW (it is in the default set but rarely needed). Enforce with the PSA restricted profile and NetworkPolicy segmentation."

  CAP_NAME[34]="CAP_SYSLOG"
  CAP_WHAT[34]="CAP_SYSLOG permits privileged syslog(2) operations, including reading the kernel ring buffer and viewing kernel pointers even when kptr_restrict is set."
  CAP_IMPACT[34]="Leaks kernel addresses (defeating KASLR) via dmesg / kallsyms exposure, providing the information leak that most kernel LPE exploits require to be reliable."
  CAP_EXPLOIT[34]="Low direct impact, High as an enabler — it supplies the address leak that turns an unreliable kernel bug into a deterministic exploit (see checks 36/37 kptr/dmesg restrict)."
  CAP_REC[34]="Remove CAP_SYSLOG. Set kernel.kptr_restrict=2 and kernel.dmesg_restrict=1 on the host."

  # Optional per-capability severity override (defaults to HIGH when unset).
  local -A CAP_SEV
  CAP_SEV[13]="MEDIUM"   # CAP_NET_RAW  — lateral-movement pivot, not host escape
  CAP_SEV[18]="MEDIUM"   # CAP_SYS_CHROOT — chaining primitive
  CAP_SEV[34]="MEDIUM"   # CAP_SYSLOG   — info-leak enabler

  local cap_dec found_any=false
  cap_dec=$(printf "%d" "0x${capeff}")
  # Publish the CAP_SYS_ADMIN signal (bit 21) — a generic precondition consumed
  # by several composite CVE checks (unrestricted userns creation, /proc/sys).
  if (( (cap_dec & (1 << 21)) != 0 )); then
    set_state CAP_SYS_ADMIN "true"
  else
    set_state CAP_SYS_ADMIN "false"
  fi
  for bit in "${!CAP_NAME[@]}"; do
    local mask=$(( 1 << bit ))
    if (( (cap_dec & mask) != 0 )); then
      local cap_sev="${CAP_SEV[$bit]:-HIGH}"
      warn "Dangerous capability present: ${CAP_NAME[$bit]} (bit $bit)"
      add_finding "cap_${bit}" "$cap_sev" \
        "Dangerous capability present: ${CAP_NAME[$bit]}" \
        "${CAP_WHAT[$bit]}" "${CAP_IMPACT[$bit]}" "${CAP_EXPLOIT[$bit]}" "${CAP_REC[$bit]}"
      found_any=true
    fi
  done
  [[ "$found_any" == false ]] && ok "No individually dangerous capabilities detected"
}

check_namespaces() {
  hdr "3. Namespace isolation"

  local -A NS_WHAT NS_IMPACT NS_EXPLOIT NS_REC NS_SEV
  NS_SEV[pid]="HIGH"; NS_SEV[net]="HIGH"; NS_SEV[ipc]="MEDIUM"
  NS_SEV[uts]="MEDIUM"; NS_SEV[mnt]="HIGH"

  NS_WHAT[pid]="The container shares the host's PID namespace, meaning it can enumerate and interact with every process on the host node."
  NS_WHAT[net]="The container shares the host's network namespace and uses the host's actual network interfaces."
  NS_WHAT[ipc]="The container shares the host's IPC namespace, giving access to the host's shared memory segments, semaphores, and message queues."
  NS_WHAT[uts]="The container shares the host's UTS namespace; hostname and NIS domain changes affect the host system."
  NS_WHAT[mnt]="The container shares the host's mount namespace and can see the host's complete filesystem mount table."

  NS_IMPACT[pid]="An attacker can signal, inspect, and attach to any host process. /proc/<host_pid>/environ may expose secrets from host processes."
  NS_IMPACT[net]="The container can bind to any port on the host's IP addresses and access loopback-bound services unreachable from normal containers."
  NS_IMPACT[ipc]="Applications using POSIX shared memory or System V IPC can be read or corrupted from within the container."
  NS_IMPACT[uts]="Hostname changes may confuse monitoring, logging, and certificate validation."
  NS_IMPACT[mnt]="The container can enumerate all host mounts and interact with mount points that should be isolated."

  NS_EXPLOIT[pid]="Immediately exploitable for process enumeration and /proc-based secret extraction."
  NS_EXPLOIT[net]="Immediately exploitable for port binding and traffic interception given appropriate tooling."
  NS_EXPLOIT[ipc]="Depends on what IPC objects are present. 'ipcs' enumerates them trivially."
  NS_EXPLOIT[uts]="Low direct exploitability."
  NS_EXPLOIT[mnt]="Enumeration is trivial via /proc/mounts."

  NS_REC[pid]="Remove hostPID: true from pod specs. Audit: kubectl get pods -A -o json | jq '.items[] | select(.spec.hostPID==true)'."
  NS_REC[net]="Remove hostNetwork: true unless the workload is a node-level network daemon."
  NS_REC[ipc]="Remove hostIPC: true. Use a proper messaging or API layer for inter-process communication."
  NS_REC[uts]="Remove hostUTS: true. There are very few legitimate use cases."
  NS_REC[mnt]="Audit mount namespace configuration and ensure the container runtime is configured with correct isolation defaults."

  local self_pid=$$
  for ns in pid net ipc uts mnt; do
    if [[ -e "/proc/$self_pid/ns/$ns" && -e "/proc/1/ns/$ns" ]]; then
      local self_ns init_ns
      self_ns=$(readlink "/proc/$self_pid/ns/$ns" 2>/dev/null || echo "")
      init_ns=$(readlink "/proc/1/ns/$ns" 2>/dev/null || echo "")
      if [[ "$self_ns" == "$init_ns" && -n "$self_ns" ]]; then
        warn "Sharing host $ns namespace ($self_ns)"
        add_finding "host_ns_${ns}" "${NS_SEV[$ns]}" \
          "Host $ns namespace is shared" \
          "${NS_WHAT[$ns]}" "${NS_IMPACT[$ns]}" "${NS_EXPLOIT[$ns]}" "${NS_REC[$ns]}"
      else
        ok "$ns namespace is isolated"
      fi
    fi
  done
}

check_mounts() {
  hdr "4. Dangerous filesystem mounts"

  for sock in /var/run/docker.sock /run/docker.sock \
              /run/containerd/containerd.sock /var/run/containerd/containerd.sock \
              /run/crio/crio.sock /var/run/crio/crio.sock; do
    [[ -S "$sock" ]] || continue
    crit "Container runtime socket accessible: $sock"
    add_finding "runtime_socket_${sock//\//_}" "CRITICAL" \
      "Container runtime socket accessible: $sock" \
      "The container runtime's UNIX domain socket is bind-mounted into the container. This socket is the administrative API for the container daemon, which runs as root on the host." \
      "Full host node compromise. An attacker uses the Docker/containerd/CRI-O API to create a new privileged container with the host root filesystem mounted, exec into it, and obtain a root shell on the host." \
      "Trivial. 'docker run -v /:/host --privileged alpine chroot /host' is a single command. CDK and deepce perform this automatically on socket detection." \
      "Never mount the runtime socket into application containers. For CI/CD image building use rootless Docker, Kaniko, or Buildah."
  done

  local -A MOUNT_WHAT MOUNT_IMPACT MOUNT_EXPLOIT MOUNT_REC
  MOUNT_WHAT["/"]="The container's filesystem root is a bind-mount of the host root filesystem."
  MOUNT_IMPACT["/"]="Complete host filesystem read/write access. Add SSH keys, create SUID binaries, overwrite init scripts, install backdoors."
  MOUNT_EXPLOIT["/"]="Trivial. Standard filesystem commands are sufficient."
  MOUNT_REC["/"]="Never bind-mount the host root. Use minimal, specific volume mounts."
  MOUNT_WHAT["/etc"]="/etc contains authentication databases, network config, and service config. A bind-mount makes the host's /etc available."
  MOUNT_IMPACT["/etc"]="Writable access allows adding root accounts, granting passwordless sudo, poisoning DNS, or modifying service configs."
  MOUNT_EXPLOIT["/etc"]="'echo attacker::0:0::/root:/bin/bash >> /etc/passwd && su attacker' gives immediate root."
  MOUNT_REC["/etc"]="Use Kubernetes ConfigMaps for configuration. If bind-mount is unavoidable, use read-only mode."
  MOUNT_WHAT["/proc/sys"]="The kernel's /proc/sys filesystem is mounted, exposing kernel parameter controls."
  MOUNT_IMPACT["/proc/sys"]="Writable core_pattern allows executing arbitrary code as root. Writable sysrq-trigger allows immediate host reboot."
  MOUNT_EXPLOIT["/proc/sys"]="Writing a pipe handler to core_pattern then triggering a crash executes arbitrary code as root."
  MOUNT_REC["/proc/sys"]="Mount /proc/sys read-only. Apply seccomp to block sysctl(2)."
  MOUNT_WHAT["/sys"]="The host's sysfs is mounted, exposing kernel subsystem interfaces including cgroup controls."
  MOUNT_IMPACT["/sys"]="Writable sysfs enables the cgroup release_agent host escape and hardware state manipulation."
  MOUNT_EXPLOIT["/sys"]="The cgroup release_agent escape via /sys/fs/cgroup is extensively documented and automated."
  MOUNT_REC["/sys"]="Mount sysfs read-only or not at all for application containers."
  MOUNT_WHAT["/dev"]="The host's /dev directory is mounted, exposing raw device files including physical disks and memory."
  MOUNT_IMPACT["/dev"]="Access to /dev/sda* allows direct disk read/write bypassing filesystem permissions. /dev/mem exposes all physical RAM."
  MOUNT_EXPLOIT["/dev"]="'dd if=/dev/sda of=/tmp/disk.img' dumps the host disk. Direct disk writes modify any file on the host."
  MOUNT_REC["/dev"]="Never mount /dev. For GPU/hardware requirements use the Kubernetes device plugin framework."

  while IFS= read -r line; do
    local device mountpoint fstype options
    read -r device _ mountpoint fstype options _ <<< "$line"
    case "$fstype" in
      proc|sysfs|tmpfs|devpts|cgroup|cgroup2|mqueue|hugetlbfs|pstore|securityfs|debugfs|tracefs|bpf|overlay)
        continue ;;
    esac
    local rw_flag="read-only"
    echo "$options" | grep -q '\brw\b' && rw_flag="READ-WRITE"
    for prefix in "/" "/etc" "/proc/sys" "/sys" "/dev"; do
      if [[ "$mountpoint" == "$prefix" || "$mountpoint" == "$prefix/"* ]]; then
        local sev="HIGH"
        [[ "$rw_flag" == "READ-WRITE" ]] && sev="CRITICAL"
        warn "$rw_flag mount of sensitive path: $mountpoint ($fstype)"
        add_finding "mount_${prefix//\//_}_${rw_flag// /-}" "$sev" \
          "Sensitive host path mounted ($rw_flag): $mountpoint" \
          "${MOUNT_WHAT[$prefix]:-Sensitive path $prefix is mounted.} Mountpoint: $mountpoint, mode: $rw_flag." \
          "${MOUNT_IMPACT[$prefix]:-Sensitive host data may be accessible.}" \
          "${MOUNT_EXPLOIT[$prefix]:-Depends on path and permissions.}" \
          "${MOUNT_REC[$prefix]:-Review and restrict this mount.}"
      fi
    done
  done < /proc/mounts
}

check_proc() {
  hdr "5. /proc filesystem exposure"

  # Publish the generic "/proc/sys writable from here" signal for composite CVE
  # checks (privileged-container indicator; gates several page-cache and
  # core_pattern-based escapes). core_pattern is the canonical probe point.
  if [[ -w /proc/sys/kernel/core_pattern ]]; then
    set_state PROC_SYS_WRITABLE "true"
  else
    set_state PROC_SYS_WRITABLE "false"
  fi

  if [[ -w /proc/sys/kernel/core_pattern ]]; then
    crit "/proc/sys/kernel/core_pattern is writable"
    add_finding "proc_core_pattern_writable" "CRITICAL" \
      "Writable /proc/sys/kernel/core_pattern" \
      "This kernel parameter specifies how crash dump files are named. When the value begins with '|', the kernel executes the specified program as root when any process crashes." \
      "An attacker sets core_pattern to '|/tmp/escape.sh'. They trigger a crash. The kernel executes the script as root outside all container namespaces — a clean host escape." \
      "Widely tooled. Working PoCs exist for all major distributions. CDK implements this as an automated escape technique." \
      "Set core_pattern via sysctl on the host before launching containers. Mount /proc/sys read-only inside containers."
  fi

  if [[ -w /proc/sysrq-trigger ]]; then
    crit "/proc/sysrq-trigger is writable"
    add_finding "proc_sysrq_writable" "CRITICAL" \
      "Writable /proc/sysrq-trigger" \
      "The SysRq trigger file sends magic key commands directly to the kernel regardless of running processes." \
      "Writing 'b' causes immediate host reboot. Writing 'c' causes kernel panic. Writing 'f' invokes the OOM killer." \
      "Immediate: 'echo b > /proc/sysrq-trigger' reboots the host. No exploit required." \
      "Mount /proc read-only. Apply AppArmor profiles denying writes to this path."
  fi

  if [[ -r /proc/kcore ]]; then
    warn "/proc/kcore is readable"
    add_finding "proc_kcore_readable" "HIGH" \
      "Readable /proc/kcore (kernel memory exposure)" \
      "/proc/kcore exposes the entire host kernel virtual address space as an ELF core file, including all physical memory mapped by the kernel." \
      "An attacker can read all kernel memory to extract cryptographic keys, ASLR offsets, and sensitive data from adjacent pods' memory." \
      "Moderate. Requires tooling to parse ELF format. Volatility and custom scripts make this feasible." \
      "Ensure /proc is mounted without exposing kcore. Apply seccomp to block open(2) on /proc/kcore."
  fi

  if [[ -r /proc/kmem || -w /proc/kmem ]]; then
    crit "/proc/kmem is accessible"
    add_finding "proc_kmem_accessible" "CRITICAL" \
      "/proc/kmem accessible (direct kernel memory access)" \
      "/proc/kmem provides direct read/write access to kernel virtual memory." \
      "Writing to kernel memory enables overwriting kernel code, patching security hooks, disabling LSM enforcement, or injecting arbitrary kernel payloads." \
      "High. Overwriting a kernel function pointer gives unrestricted kernel code execution." \
      "Ensure /proc/kmem and /dev/kmem are not accessible in containers. Block with seccomp. Mount /proc read-only."
  fi

  if [[ -r /proc/1/environ ]]; then
    warn "/proc/1/environ is readable (host PID1 environment exposed)"
    add_finding "proc_1_environ_readable" "HIGH" \
      "Host PID 1 environment file readable (/proc/1/environ)" \
      "/proc/1/environ contains all environment variables set when the host init process started. This may be systemd, a container runtime, or a Kubernetes kubelet." \
      "The host init environment may contain API tokens, Kubernetes bootstrap tokens, TLS private key paths, or database connection strings." \
      "cat /proc/1/environ | tr '\\0' '\\n' displays all variables. No exploit required." \
      "Run containers as non-root (hidepid=2 on /proc mount prevents non-root from reading other processes' entries)."
  fi

  ok "/proc check complete"
}

check_k8s_serviceaccount() {
  hdr "6. Kubernetes service account"
  local sa_dir="/var/run/secrets/kubernetes.io/serviceaccount"
  [[ -d "$sa_dir" ]] || { ok "No Kubernetes service account directory found"; return; }

  local token_file="$sa_dir/token"
  [[ -r "$token_file" ]] || { ok "Token not readable"; return; }

  warn "Service account token readable"
  add_finding "sa_token_readable" "HIGH" \
    "Kubernetes service account token is readable" \
    "Kubernetes mounts a service account JWT token at $token_file in every pod unless automountServiceAccountToken: false is explicitly set." \
    "Depending on RBAC permissions, an attacker can enumerate cluster resources, read secrets, create privileged pods, modify workloads, or gain cluster-admin." \
    "Low to Critical depending on RBAC. Token is a regular file read. peirates and CDK automate Kubernetes escalation from stolen tokens." \
    "Set automountServiceAccountToken: false on pods that do not call the Kubernetes API. Follow least-privilege RBAC."

  if command -v kubectl &>/dev/null; then
    local rules
    rules=$(kubectl auth can-i --list 2>/dev/null || echo "FAILED")
    if [[ "$rules" != "FAILED" ]]; then
      if echo "$rules" | grep -qE '^\*\s+\*|cluster-admin'; then
        crit "Service account appears to have cluster-admin or wildcard permissions"
        add_finding "sa_cluster_admin" "CRITICAL" \
          "Service account has cluster-admin or wildcard RBAC permissions" \
          "The service account bound to this pod has been granted cluster-admin or wildcard (*) RBAC permissions." \
          "Full Kubernetes cluster compromise. Read all secrets across all namespaces, create privileged pods on any node, modify any workload." \
          "Trivial. 'kubectl --token=<token> get secrets -A' retrieves every secret in the cluster." \
          "Immediately revoke the cluster-admin binding. Conduct a full RBAC audit. Rotate all exposed secrets."
      fi
    fi
  fi
}

check_env_secrets() {
  hdr "7. Environment variable secret leakage"
  local patterns=(PASSWORD PASSWD SECRET TOKEN API_KEY APIKEY PRIVATE_KEY
                  ACCESS_KEY AUTH_TOKEN DATABASE_URL DB_PASS REDIS_PASS
                  AWS_SECRET GCP_KEY GITHUB_TOKEN SLACK_TOKEN STRIPE_KEY)
  local found=false
  for pat in "${patterns[@]}"; do
    while IFS= read -r envvar; do
      local varname="${envvar%%=*}"
      warn "Potentially sensitive env var: $varname"
      add_finding "env_${varname}" "MEDIUM" \
        "Sensitive environment variable present: $varname" \
        "The environment variable '$varname' matches patterns commonly associated with credentials, API keys, or secrets." \
        "Any process achieving code execution can read these values. Env vars are also visible in container inspect output, pod descriptions, and application logs." \
        "'cat /proc/self/environ | tr '\\0' '\\n'' lists all environment variables. No exploit required." \
        "Use a secrets management solution (Vault, AWS Secrets Manager) and mount secrets as files rather than environment variables."
      found=true
    done < <(env 2>/dev/null | grep -i "$pat" || true)
  done
  [[ "$found" == false ]] && ok "No obviously sensitive environment variable names found"
}

check_cron() {
  hdr "8. Cron writability"
  local paths=(/etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily
               /etc/cron.weekly /etc/cron.monthly /var/spool/cron /var/spool/cron/crontabs)
  for p in "${paths[@]}"; do
    [[ -e "$p" && -w "$p" ]] || continue
    crit "Writable cron path: $p"
    add_finding "writable_cron_${p//\//_}" "HIGH" \
      "Writable cron directory or file: $p" \
      "The cron path at $p is writable by the current process. Cron jobs placed here are executed by the system cron daemon, typically as root." \
      "An attacker writes a cron job that executes a reverse shell or creates a backdoor account. If on a host-mounted volume, the cron job executes on the host node — a host escape with automatic persistence." \
      "Writing a cron job requires only standard file write access. Execution is automatic and requires no further interaction." \
      "Mount cron directories read-only or do not mount them. Run containers as non-root."
  done
  ok "Cron writability check complete"
}

check_auth_files() {
  hdr "9. Authentication file writability"

  local -A AUTH_WHAT AUTH_IMPACT AUTH_EXPLOIT AUTH_REC
  AUTH_WHAT["/etc/passwd"]="/etc/passwd maps usernames to UIDs and specifies default login shells."
  AUTH_IMPACT["/etc/passwd"]="Adding an entry with UID 0 creates a root account. If host-mounted, this creates a root account on the host OS itself."
  AUTH_EXPLOIT["/etc/passwd"]="'echo backdoor::0:0::/root:/bin/bash >> /etc/passwd && su backdoor' gives an immediate root shell."
  AUTH_REC["/etc/passwd"]="Apply readOnlyRootFilesystem: true. Run as non-root. Do not bind-mount /etc."
  AUTH_WHAT["/etc/shadow"]="/etc/shadow stores hashed passwords for system users."
  AUTH_IMPACT["/etc/shadow"]="Replacing root's password hash enables root login. Reading enables offline hash cracking."
  AUTH_EXPLOIT["/etc/shadow"]="Replace the root password field with a known hash then 'su root' with the known password."
  AUTH_REC["/etc/shadow"]="Apply readOnlyRootFilesystem: true. Never bind-mount /etc."
  AUTH_WHAT["/etc/sudoers"]="/etc/sudoers controls which users can execute commands as root via sudo."
  AUTH_IMPACT["/etc/sudoers"]="Adding 'ALL ALL=(ALL) NOPASSWD: ALL' grants every user passwordless root sudo. If host-mounted, this affects the host OS."
  AUTH_EXPLOIT["/etc/sudoers"]="'echo ALL ALL=(ALL) NOPASSWD: ALL >> /etc/sudoers && sudo bash' gives immediate root."
  AUTH_REC["/etc/sudoers"]="Apply readOnlyRootFilesystem: true. Do not bind-mount /etc."
  AUTH_WHAT["/etc/sudoers.d"]="/etc/sudoers.d holds additional policy files automatically included by sudo."
  AUTH_IMPACT["/etc/sudoers.d"]="Same as /etc/sudoers — allows granting passwordless root sudo to any user."
  AUTH_EXPLOIT["/etc/sudoers.d"]="Write a file containing permissive sudo rules. Instant root sudo."
  AUTH_REC["/etc/sudoers.d"]="Same as /etc/sudoers recommendations."

  for f in /etc/passwd /etc/shadow /etc/sudoers /etc/sudoers.d; do
    [[ -e "$f" && -w "$f" ]] || continue
    crit "Writable auth file: $f"
    add_finding "writable_auth_${f//\//_}" "CRITICAL" \
      "Writable authentication file: $f" \
      "${AUTH_WHAT[$f]}" "${AUTH_IMPACT[$f]}" "${AUTH_EXPLOIT[$f]}" "${AUTH_REC[$f]}"
  done
  ok "Auth file writability check complete"
}

check_memory_access() {
  hdr "10. Process memory access"

  local ptrace_scope
  ptrace_scope=$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo "unknown")
  if [[ "$ptrace_scope" == "0" ]]; then
    warn "ptrace_scope=0: permissive process tracing policy"
    add_finding "ptrace_scope_0" "MEDIUM" \
      "Kernel ptrace_scope is 0 (permissive)" \
      "ptrace_scope=0 means any process owned by the same UID can attach to any other owned process via ptrace(2)." \
      "Combined with a shared host PID namespace, an attacker can attach to host processes to read their memory or inject shellcode." \
      "Moderate. gdb/strace attachment is trivial once a target is identified." \
      "Set kernel.yama.ptrace_scope=1 or higher in /etc/sysctl.d/ on the host."
  else
    ok "ptrace_scope=$ptrace_scope"
  fi

  if [[ -r /dev/mem || -w /dev/mem ]]; then
    local access="readable"; [[ -w /dev/mem ]] && access="writable"
    crit "/dev/mem is $access"
    add_finding "dev_mem_${access}" "CRITICAL" \
      "/dev/mem is $access (physical memory device)" \
      "/dev/mem is a character device providing direct access to the host's physical memory address space." \
      "Reading exposes all physical RAM — kernel code, all processes' memory, encryption keys. Writing enables kernel code patching." \
      "High. 'dd if=/dev/mem | strings' extracts readable data from all physical memory." \
      "Ensure /dev/mem is not passed via --device. Build kernels with CONFIG_STRICT_DEVMEM=y."
  fi
}

check_security_profiles() {
  hdr "11. Security profiles (Seccomp / AppArmor / SELinux)"

  local seccomp_mode
  seccomp_mode=$(grep Seccomp /proc/self/status 2>/dev/null | awk '{print $2}')
  case "$seccomp_mode" in
    0)
      warn "Seccomp: DISABLED"
      add_finding "seccomp_disabled" "MEDIUM" \
        "Seccomp is disabled for this container" \
        "Seccomp restricts the set of system calls available to a process. When disabled, all Linux syscalls are available." \
        "Many escape techniques rely on syscalls that a seccomp profile would block: unshare(2), clone(2), mount(2), init_module(2), open_by_handle_at(2), keyctl(2), bpf(2), and perf_event_open(2)." \
        "Seccomp being disabled is not itself an escape vector, but removes a critical defence-in-depth layer." \
        "Apply seccompProfile.type: RuntimeDefault to all pods. For sensitive workloads, create a custom allowlist profile." ;;
    1) ok "Seccomp: strict mode (mode 1)" ;;
    2) ok "Seccomp: BPF filter active (mode 2)" ;;
  esac

  # --- no_new_privs bit -----------------------------------------------------
  # The kernel-level control behind allowPrivilegeEscalation: false. When 0, a
  # process can gain privileges via SUID binaries or file capabilities on exec;
  # when 1, the kernel refuses those transitions for the process and its
  # children. Readable directly from /proc/self/status (NoNewPrivs: 0|1).
  local nnp
  nnp=$(grep -i '^NoNewPrivs:' /proc/self/status 2>/dev/null | awk '{print $2}')
  if [[ "$nnp" == "0" ]]; then
    warn "no_new_privs is NOT set (NoNewPrivs: 0)"
    add_finding "no_new_privs_unset" "MEDIUM" \
      "no_new_privs bit is not set (privilege escalation via SUID/file caps possible)" \
      "The no_new_privs process attribute is 0, meaning the kernel will still honour set-user-ID/set-group-ID bits and file capabilities when this process or its children call execve(2). This is the kernel primitive behind the Kubernetes allowPrivilegeEscalation setting; a value of 0 indicates allowPrivilegeEscalation was not set to false (or was explicitly true)." \
      "If a SUID-root binary (e.g. a stray sudo, mount, or ping with the SUID bit) or a file with file capabilities exists in the container image, a non-root process can execute it to gain elevated privileges, which is often the first rung of an escape chain that other findings in this report can complete." \
      "Low on its own; a force-multiplier when combined with SUID binaries (check 13) or a writable-auth-file / mount finding. It removes a kernel-enforced barrier rather than being an exploit itself." \
      "Set securityContext.allowPrivilegeEscalation: false on the container (this sets no_new_privs=1). Pair with runAsNonRoot: true and a dropped capability set, and strip SUID/SGID bits from image binaries that do not need them."
  elif [[ "$nnp" == "1" ]]; then
    ok "no_new_privs is set (NoNewPrivs: 1) — SUID/file-cap privilege gain blocked"
  fi

  if [[ -f /proc/self/attr/current ]]; then
    local aa_label
    aa_label=$(cat /proc/self/attr/current 2>/dev/null || echo "")
    if [[ -z "$aa_label" || "$aa_label" == "unconfined" ]]; then
      warn "AppArmor: UNCONFINED"
      add_finding "apparmor_unconfined" "MEDIUM" \
        "AppArmor profile is not applied (unconfined)" \
        "AppArmor applies mandatory access control based on profiles restricting file access, capabilities, and network operations." \
        "The Docker default AppArmor profile blocks writes to /proc/sys and restricts mount operations. Without it, these path-based restrictions are absent." \
        "Not a direct escape, but removes protection against file-based attack paths." \
        "Ensure the runtime applies an AppArmor profile. Apply profiles via securityContext.appArmorProfile in Kubernetes."
    else
      ok "AppArmor profile applied: $aa_label"
    fi
  fi

  # --- AppArmor enforcement-artifact inspection -----------------------------
  # The gap analysis flagged "Multiple vulnerabilities in AppArmor" (oss-security
  # 2026-05-20) as an EXTEND of the LSM status check: knowing AppArmor is
  # "applied" is not the same as knowing the userspace stack (parser, profiles
  # directory) is present and enforcing. Inspect the observable artifacts so a
  # profile that is loaded-but-stale, or a missing parser, is visible.
  local aa_enabled_file="/sys/module/apparmor/parameters/enabled"
  local aa_present=false aa_enforcing="unknown"
  if [[ -r "$aa_enabled_file" ]]; then
    aa_present=true
    case "$(cat "$aa_enabled_file" 2>/dev/null)" in
      Y|1) aa_enforcing="enabled" ;;
      N|0) aa_enforcing="disabled" ;;
      *)   aa_enforcing="unknown" ;;
    esac
  fi

  local aa_profiles_count="unknown"
  if [[ -r /sys/kernel/security/apparmor/profiles ]]; then
    aa_profiles_count=$(wc -l < /sys/kernel/security/apparmor/profiles 2>/dev/null || echo "unknown")
  fi

  local aa_parser="absent"
  command -v apparmor_parser &>/dev/null && aa_parser="present"

  if [[ "$aa_present" == true && "$aa_enforcing" == "disabled" ]]; then
    warn "AppArmor LSM present but globally disabled (${aa_enabled_file}=N)"
    add_finding "apparmor_lsm_disabled" "MEDIUM" \
      "AppArmor LSM is present in the kernel but globally disabled" \
      "The AppArmor LSM is compiled into this kernel but is disabled (${aa_enabled_file} reports disabled). Loaded profiles: ${aa_profiles_count}. apparmor_parser binary: ${aa_parser}. Per-container confinement labels are therefore not enforced regardless of any per-pod appArmorProfile setting." \
      "With the LSM globally disabled, AppArmor-based mitigations for other findings in this report (for example, the cifs.upcall confinement that mitigates CIFSwitch, or the default Docker profile blocking /proc/sys writes) are NOT in effect. Recent AppArmor advisories (multiple vulnerabilities reported on oss-security, 2026-05) further underline that AppArmor cannot be relied upon as a sole control when its stack is incomplete." \
      "Low as a standalone item; HIGH as a force-multiplier because it removes a defence-in-depth layer assumed by other mitigations." \
      "Re-enable AppArmor at the host (kernel parameter apparmor=1 security=apparmor) and ensure apparmor_parser and the profile set are installed and loaded. Verify profiles are in enforce (not complain) mode. Keep the AppArmor userspace updated to pick up fixes for the 2026-05 advisory set."
  elif [[ "$aa_present" == true ]]; then
    info "AppArmor LSM enabled=${aa_enforcing}; loaded profiles=${aa_profiles_count}; parser=${aa_parser}"
  fi

  # --- SELinux enforcement --------------------------------------------------
  # Previously only named in this check's heading with no logic behind it.
  # SELinux is a generic system-state signal: multiple CVEs (e.g. CIFSwitch's
  # cifs.upcall path, the runc maskedPaths CVEs) are mitigated by an enforcing
  # policy, so the fact is computed once here and published to SYS_STATE for any
  # composite CVE check to consume.
  local se_mode="none" se_source=""
  if command -v getenforce &>/dev/null; then
    case "$(getenforce 2>/dev/null)" in
      Enforcing)  se_mode="enforcing" ;;
      Permissive) se_mode="permissive" ;;
      Disabled)   se_mode="disabled" ;;
    esac
    se_source="getenforce"
  fi
  # Fallback / corroboration via the SELinuxfs mount (works without the userspace tool).
  if [[ "$se_mode" == "none" && -r /sys/fs/selinux/enforce ]]; then
    case "$(cat /sys/fs/selinux/enforce 2>/dev/null)" in
      1) se_mode="enforcing" ;;
      0) se_mode="permissive" ;;
    esac
    se_source="/sys/fs/selinux/enforce"
  fi
  # /etc/selinux/config tells us the configured (boot) mode even if the tool is absent.
  local se_configured="unknown"
  if [[ -r /etc/selinux/config ]]; then
    se_configured=$(awk -F= '/^SELINUX=/{print $2; exit}' /etc/selinux/config 2>/dev/null | tr -d '[:space:]')
    [[ -z "$se_configured" ]] && se_configured="unknown"
  fi

  case "$se_mode" in
    enforcing)
      ok "SELinux: enforcing (${se_source})"
      ;;
    permissive)
      warn "SELinux: permissive — policy loaded but not blocking (${se_source})"
      add_finding "selinux_permissive" "MEDIUM" \
        "SELinux is in permissive mode (not enforcing)" \
        "SELinux is present and a policy is loaded, but the mode is permissive: violations are logged, not denied (observed via ${se_source}; /etc/selinux/config SELINUX=${se_configured}). The system therefore gains SELinux's audit visibility but none of its access-control protection." \
        "Any CVE mitigation that relies on an enforcing SELinux policy — for example confinement of rootful helpers such as cifs.upcall, or LSM-label enforcement that defeats the runc maskedPaths bypass (CVE-2025-52881) — is NOT in effect while SELinux is permissive." \
        "Low as a standalone item; a force-multiplier because it removes a defence-in-depth layer other findings assume." \
        "Set SELinux to enforcing: 'setenforce 1' for the running system and SELINUX=enforcing in /etc/selinux/config to persist across reboot, after confirming the policy does not break required workloads."
      ;;
    disabled)
      warn "SELinux: disabled"
      add_finding "selinux_disabled" "MEDIUM" \
        "SELinux is disabled" \
        "SELinux is disabled on this system (observed via ${se_source}; /etc/selinux/config SELINUX=${se_configured}). No SELinux mandatory access control is in effect." \
        "SELinux-based mitigations for other findings in this report are not available. On distributions whose default protection against CVEs like CIFSwitch depends on an enforcing SELinux policy, that protection is absent." \
        "Low standalone; a force-multiplier removing a defence-in-depth layer." \
        "If the platform expects SELinux (RHEL/Fedora/CentOS family), re-enable it: SELINUX=enforcing in /etc/selinux/config, ensure a policy package is installed, relabel if required (touch /.autorelabel), and reboot."
      ;;
    none)
      # Distinguish "SELinux tooling/fs absent" (common on Debian/Ubuntu) from a finding.
      info "SELinux: not present (no getenforce, no selinuxfs) — configured mode: ${se_configured}"
      ;;
  esac

  # --- Publish consolidated MAC state to the registry -----------------------
  # MAC_MODE captures the strongest enforcing LSM observed; MAC_ENFORCING is the
  # convenience boolean most CVE checks will consume.
  local mac_mode="none" mac_enforcing="false"
  if [[ "$se_mode" == "enforcing" ]]; then
    mac_mode="selinux-enforcing"; mac_enforcing="true"
  elif [[ "$aa_present" == true && "$aa_enforcing" == "enabled" ]]; then
    mac_mode="apparmor-enabled"; mac_enforcing="true"
  elif [[ "$se_mode" == "permissive" ]]; then
    mac_mode="selinux-permissive"; mac_enforcing="false"
  elif [[ "$se_mode" == "disabled" || "$aa_enforcing" == "disabled" ]]; then
    mac_mode="present-disabled"; mac_enforcing="false"
  fi
  set_state MAC_MODE "$mac_mode"
  set_state MAC_ENFORCING "$mac_enforcing"
  set_state SELINUX_MODE "$se_mode"
  set_state APPARMOR_STATE "$aa_enforcing"
}

check_cgroup_release_agent() {
  hdr "12. cgroup v1 release_agent"
  local found=false
  while IFS= read -r agent_path; do
    [[ -w "$agent_path" ]] || continue
    crit "Writable cgroup release_agent: $agent_path"
    add_finding "cgroup_release_agent_${agent_path//\//_}" "CRITICAL" \
      "Writable cgroup v1 release_agent: $agent_path" \
      "In cgroup v1, the release_agent file specifies a binary the kernel executes on the HOST outside all container namespaces when the last process in a cgroup exits." \
      "Full host code execution as root with no namespace restrictions. Write a payload script, set release_agent to that path, fork a process into a sub-cgroup and kill it. The kernel executes the payload on the host." \
      "Well-documented. Felix Wilhelm's PoC is ~15 shell commands. CDK and deepce implement this as a one-click automated escape." \
      "Migrate to cgroup v2 (no release_agent). Mount cgroupfs read-only. Remove CAP_SYS_ADMIN. Apply seccomp to block mount(2)."
    found=true
  done < <(find /sys/fs/cgroup -name "release_agent" 2>/dev/null || true)
  [[ "$found" == false ]] && ok "No writable cgroup release_agent found"
}

check_suid() {
  hdr "13. SUID/SGID binaries"
  info "Scanning for SUID/SGID binaries (may take a moment)..."
  local bins
  bins=$(find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | head -50)
  if [[ -n "$bins" ]]; then
    while IFS= read -r bin; do
      warn "SUID/SGID: $bin"
      add_finding "suid_${bin//\//_}" "MEDIUM" \
        "SUID/SGID binary present: $bin" \
        "$bin has the setuid or setgid bit set and executes with the permissions of its owner regardless of who runs it." \
        "If exploitable via GTFOBins technique, command injection, or library loading flaw, an attacker gains a root shell." \
        "Check https://gtfobins.github.io/ for $bin. Many common binaries (find, vim, python, cp, bash) have documented one-liners." \
        "Remove unnecessary SUID/SGID bits. Set no-new-privileges: true. Use readOnlyRootFilesystem. Integrate SUID scanning into CI/CD."
    done <<< "$bins"
  else
    ok "No SUID/SGID binaries found"
  fi
}

check_kernel() {
  hdr "14. Kernel version"
  # NOTE: CVE version checks are handled by the config-driven CVE engine (run_cve_checks).
  # This check records the kernel version as an informational finding only.
  local kver
  kver=$(uname -r)
  info "Kernel version: $kver"
  add_finding "kernel_version" "INFO" \
    "Kernel version: $kver" \
    "The host kernel version is $kver. Detailed CVE version checks are performed by the config-driven CVE engine (see CVE check section below)." \
    "Outdated kernels may be vulnerable to container escape CVEs exploitable by unprivileged users inside containers." \
    "uname -r is available to any user. Version information is sufficient to identify applicable CVEs." \
    "Keep the host kernel patched. Use a container-optimised OS with automated security updates. See CVE check findings for specific vulnerabilities."
}

check_imds() {
  hdr "15. Cloud metadata service (IMDS)"
  command -v curl &>/dev/null || { info "curl not available; skipping IMDS check"; return; }

  local -A IMDS
  IMDS["http://169.254.169.254/latest/meta-data/"]="AWS EC2"
  IMDS["http://169.254.169.254/metadata/instance?api-version=2021-02-01"]="Azure IMDS"
  IMDS["http://metadata.google.internal/computeMetadata/v1/"]="GCP metadata"

  for url in "${!IMDS[@]}"; do
    local provider="${IMDS[$url]}"
    local code
    code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 3 "$url" 2>/dev/null || echo "000")
    if [[ "$code" == "200" ]]; then
      crit "Cloud IMDS reachable: $provider ($url)"
      add_finding "imds_${provider//[^a-zA-Z0-9]/_}" "CRITICAL" \
        "Cloud instance metadata service reachable: $provider" \
        "The cloud provider's IMDS at $url is reachable from within the container and provides temporary IAM credentials." \
        "An attacker retrieves IAM credentials and calls cloud APIs. Depending on instance role permissions: read S3 secrets, access other cloud services, escalate IAM, provision infrastructure, or pivot to other accounts." \
        "Trivial. A single curl command retrieves credentials as JSON. Automated tools (Pacu, CloudFox) enumerate cloud permissions from IMDS credentials." \
        "Enable IMDSv2 (AWS) with hop-limit=1 blocking container access. Use IRSA/Workload Identity. Apply NetworkPolicy to block egress to 169.254.169.254."
    else
      ok "IMDS not reachable: $provider (HTTP $code)"
    fi
  done
}

check_kubelet_api() {
  hdr "16. Kubelet API exposure"
  command -v curl &>/dev/null || { info "curl not available; skipping kubelet check"; return; }

  local gw_ip
  gw_ip=$(ip route show default 2>/dev/null | awk '/default/ {print $3}' | head -1 || echo "")

  for target in "127.0.0.1" "$gw_ip" "${KUBERNETES_SERVICE_HOST:-}"; do
    [[ -z "$target" ]] && continue

    local ro_code
    ro_code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 3 \
      "http://${target}:10255/pods" 2>/dev/null || echo "000")
    if [[ "$ro_code" == "200" ]]; then
      crit "Kubelet read-only API accessible at ${target}:10255 (unauthenticated)"
      add_finding "kubelet_readonly_${target//./_}" "HIGH" \
        "Kubelet read-only API accessible without authentication: ${target}:10255" \
        "The kubelet exposes a read-only HTTP API on port 10255 listing all pods on the node with full specifications." \
        "An attacker enumerates all pods including environment variables (which may contain credentials), volume paths, and service account tokens." \
        "A single curl command returns the complete pod list in JSON. No authentication required." \
        "Set --read-only-port=0 in kubelet configuration. Apply NetworkPolicy to block pod access to port 10255."
    fi

    local auth_code
    auth_code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 3 \
      "https://${target}:10250/pods" 2>/dev/null || echo "000")
    if [[ "$auth_code" == "200" ]]; then
      crit "Kubelet main API accessible anonymously at ${target}:10250"
      add_finding "kubelet_anon_${target//./_}" "CRITICAL" \
        "Kubelet main API accessible without authentication: ${target}:10250" \
        "The kubelet's main API on port 10250 is accessible without credentials and provides /exec, /run, and /pods endpoints." \
        "Full code execution in any pod on the node without authentication. Exploited in the Tesla cryptomining breach." \
        "Trivial. A single curl to /run/<ns>/<pod>/<container> executes commands. Automated in peirates and CDK." \
        "Set --anonymous-auth=false and --authorization-mode=Webhook in kubelet configuration. Restrict port 10250 with firewall rules."
    fi
  done
}

check_ld_preload() {
  hdr "17. Dynamic linker injection paths"
  for p in /etc/ld.so.preload /etc/ld.so.conf /etc/ld.so.conf.d; do
    [[ -e "$p" && -w "$p" ]] || continue
    crit "Writable linker config: $p"
    add_finding "writable_ld_${p//\//_}" "HIGH" \
      "Writable dynamic linker configuration: $p" \
      "/etc/ld.so.preload specifies shared libraries loaded into every process before any other library." \
      "An attacker writes a malicious shared library and adds its path to /etc/ld.so.preload. The library loads into every subsequent process including SUID binaries, executing as root." \
      "Moderate. Requires writing a shared library. Once ld.so.preload is written, any SUID binary execution triggers the payload automatically." \
      "Apply readOnlyRootFilesystem: true. Use minimal container images without compilers."
  done
  ok "Library injection path check complete"
}

check_escape_tools() {
  hdr "18. Namespace escape tooling present"
  local tools=(nsenter unshare runc ctr crictl chroot pivot_root)
  local found=false
  for t in "${tools[@]}"; do
    command -v "$t" &>/dev/null || continue
    local tpath
    tpath=$(command -v "$t")
    warn "Escape-relevant tool present: $t ($tpath)"
    add_finding "escape_tool_${t}" "MEDIUM" \
      "Namespace/runtime escape tool present: $t" \
      "$t is a Linux utility for namespace manipulation, container runtime interaction, or filesystem pivoting." \
      "'nsenter -t 1 -m -u -i -n -p -- /bin/bash' enters the host's namespaces directly when run with appropriate capabilities." \
      "Low standalone, High when combined with relevant capabilities." \
      "Use minimal base images (distroless, scratch). Remove all tools not required by the application."
    found=true
  done
  [[ "$found" == false ]] && ok "No namespace escape tooling found in PATH"
}

check_cgroupv2() {
  hdr "19. cgroup v2 writability"
  [[ -f /sys/fs/cgroup/cgroup.controllers ]] || { ok "cgroup v2 not detected"; return; }
  info "cgroup v2 unified hierarchy detected"

  if [[ -w /sys/fs/cgroup/cgroup.subtree_control ]]; then
    warn "cgroup v2 subtree_control is writable"
    add_finding "cgroupv2_subtree_writable" "MEDIUM" \
      "cgroup v2 cgroup.subtree_control is writable" \
      "cgroup.subtree_control determines which resource controllers are enabled in child cgroups." \
      "While cgroup v2 removes the release_agent escape, writable cgroup paths can be used to manipulate resource limits (DoS attacks) or in some kernel versions container escapes via devices controller or eBPF." \
      "Lower than cgroup v1. Resource manipulation attacks against co-located workloads are straightforward." \
      "Mount cgroupfs read-only. Remove CAP_SYS_ADMIN. Use cgroup v2 delegation through the container runtime."
  else
    ok "cgroup v2 subtree_control is not writable"
  fi
}

check_secret_mounts() {
  hdr "20. Secret mount directories"
  for d in /run/secrets /var/run/secrets /secrets /etc/secrets; do
    [[ -d "$d" ]] || continue
    local files
    files=$(find "$d" -type f 2>/dev/null | head -20)
    [[ -n "$files" ]] || continue
    warn "Secret mount directory found: $d"
    local flist
    flist=$(echo "$files" | tr '\n' ' ')
    add_finding "secret_mount_${d//\//_}" "HIGH" \
      "Secret mount directory accessible: $d" \
      "The directory $d contains files injected by Docker Swarm, Kubernetes, or a secrets management system (TLS certs, API tokens, passwords)." \
      "Secrets mounted as files are readable by any process in the container. Compromise may allow lateral movement to databases, APIs, or other services." \
      "ls and cat are sufficient. Files: $flist" \
      "Mount secrets with mode 0400 owned by the specific UID the application runs as. Use dynamic secrets management (Vault agent injector, External Secrets Operator)."
  done
  ok "Secret mount check complete"
}

check_ssh_keys() {
  hdr "21. SSH key exposure"
  local found=false
  for pattern in /root/.ssh /etc/ssh/ssh_host_*_key; do
    for f in $pattern; do
      [[ -e "$f" ]] || continue
      if [[ -f "$f" && -r "$f" ]]; then
        warn "Readable SSH key: $f"
        add_finding "ssh_key_${f//\//_}" "HIGH" \
          "SSH private key or host key readable: $f" \
          "An SSH private key at $f is readable from within the container." \
          "A readable host SSH private key allows direct SSH login to the host node or other nodes that trust this key, bypassing the container entirely." \
          "'ssh -i $f root@<host_ip>' — a single command. No exploit required." \
          "Never mount SSH key directories into containers. Scan images for accidentally included private keys. Rotate any exposed keys immediately."
        found=true
      fi
    done
  done
  [[ "$found" == false ]] && ok "No readable SSH private keys found"
}

check_module_loading() {
  hdr "22. Kernel module loading status"
  local md
  md=$(cat /proc/sys/kernel/modules_disabled 2>/dev/null || echo "unknown")
  case "$md" in
    0)
      info "Module loading is ENABLED (modules_disabled=0)"
      add_finding "modules_loading_enabled" "INFO" \
        "Kernel module loading is enabled (modules_disabled=0)" \
        "modules_disabled=0 means kernel modules can be loaded at runtime. Combined with CAP_SYS_MODULE, this permits loading arbitrary kernel code." \
        "If CAP_SYS_MODULE is also present, a malicious .ko module can be loaded to establish persistence, spawn reverse shells, or disable audit logging." \
        "High if CAP_SYS_MODULE is present; informational otherwise." \
        "Set kernel.modules_disabled=1 via sysctl after all necessary modules are loaded at boot." ;;
    1) ok "Kernel module loading is locked (modules_disabled=1)" ;;
    *) info "modules_disabled value unknown: $md" ;;
  esac
}

check_overlayfs() {
  hdr "23. OverlayFS container layer"
  local upper_dir
  upper_dir=$(grep overlay /proc/mounts 2>/dev/null | grep -oP 'upperdir=\K[^,]+' | head -1 || echo "")
  [[ -n "$upper_dir" ]] || { ok "OverlayFS upper directory not identifiable"; return; }

  info "OverlayFS upper directory: $upper_dir"
  if [[ -w "$upper_dir" ]]; then
    warn "OverlayFS upper directory is writable from within the container"
    add_finding "overlayfs_upper_writable" "MEDIUM" \
      "OverlayFS upper directory is writable: $upper_dir" \
      "Container filesystems use OverlayFS layering a writable upper directory over read-only image layers. If the upper path is accessible from within the container, filesystem isolation may be weaker than expected." \
      "Access to the overlay upper path may allow reading files across different image layers, including data 'deleted' in a later layer that still exists in a lower layer, potentially revealing secrets removed during image build." \
      "Low-moderate. More useful for forensic analysis and layer secret extraction than active exploitation." \
      "Ensure the container runtime correctly isolates overlay mount paths. Apply readOnlyRootFilesystem where possible."
  else
    ok "OverlayFS upper directory is not writable"
  fi
}

# ===========================================================================
# CHECK FUNCTIONS  —  Checks 24-35
# ===========================================================================

check_nvidiascape() {
  hdr "25. NVIDIAScape (CVE-2025-23266) — NVIDIA Container Toolkit"

  local nvidia_ctk_found=false nvidia_ctk_version="not found"
  local vulnerable_version=false nvidia_runtime=false
  local ld_preload_val="${LD_PRELOAD:-}" ld_preload_suspicious=false hooks_exposed=false

  if command -v nvidia-ctk &>/dev/null; then
    nvidia_ctk_found=true
    nvidia_ctk_version=$(nvidia-ctk --version 2>/dev/null | head -1 || echo "unknown")
    local ver_num
    ver_num=$(echo "$nvidia_ctk_version" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
    if [[ -n "$ver_num" ]]; then
      local major minor patch
      IFS='.' read -r major minor patch <<< "$ver_num"
      if (( major < 1 )) || (( major == 1 && minor < 17 )) || \
         (( major == 1 && minor == 17 && patch < 8 )); then
        vulnerable_version=true
      fi
    fi
  fi

  env 2>/dev/null | grep -q "NVIDIA_VISIBLE_DEVICES\|NVIDIA_DRIVER_CAPABILITIES" && nvidia_runtime=true
  grep -q "NVIDIA_VISIBLE_DEVICES\|NVIDIA_DRIVER_CAPABILITIES" /proc/1/environ 2>/dev/null && nvidia_runtime=true

  if [[ -n "$ld_preload_val" ]]; then
    echo "$ld_preload_val" | grep -qE '^(/tmp|/dev/shm|/run|/var/tmp)' && ld_preload_suspicious=true
  fi

  { [[ -d /run/oci/hooks.d ]] || [[ -d /usr/share/containers/oci/hooks.d ]]; } && hooks_exposed=true

  if [[ "$nvidia_ctk_found" == true && "$vulnerable_version" == true ]]; then
    crit "VULNERABLE: NVIDIA Container Toolkit $nvidia_ctk_version (CVE-2025-23266 NVIDIAScape)"
    add_finding "cve_2025_23266_nvidiascape" "CRITICAL" \
      "NVIDIAScape (CVE-2025-23266) — vulnerable NVIDIA Container Toolkit $nvidia_ctk_version" \
      "NVIDIA Container Toolkit version $nvidia_ctk_version is present and is <= 1.17.7. The toolkit's createContainer OCI hook inherits environment variables from the container image without sanitisation. LD_PRELOAD currently set: '${ld_preload_val:-none}'. NVIDIA runtime env vars present: $nvidia_runtime. OCI hooks directory exposed: $hooks_exposed." \
      "Full root access on the host from a three-line Dockerfile. CVSS 9.0. Particularly acute in shared GPU multi-tenant cloud environments." \
      "Trivial. A three-line Dockerfile (FROM nvidia/cuda base, ENV LD_PRELOAD=./evil.so, COPY evil.so .) is sufficient. Working PoC published by Wiz Research (July 2025)." \
      "1) Upgrade NVIDIA Container Toolkit to >= 1.17.8 and GPU Operator to >= 25.3.1 immediately. 2) Interim: set 'disable-cuda-compat-lib-hook = true' in /etc/nvidia-container-toolkit/config.toml. 3) Scan running pods for images with LD_PRELOAD set to unusual library paths."
  elif [[ "$nvidia_ctk_found" == true && "$vulnerable_version" == false ]]; then
    ok "NVIDIA Container Toolkit $nvidia_ctk_version found — version appears patched (>= 1.17.8)"
    add_finding "cve_2025_23266_nvidiascape" "INFO" \
      "NVIDIAScape (CVE-2025-23266) — NVIDIA CTK present, version appears patched" \
      "NVIDIA Container Toolkit $nvidia_ctk_version is present and appears to be >= 1.17.8 (patched)." \
      "N/A — toolkit version appears patched." "N/A" \
      "Verify with 'nvidia-ctk --version'. Ensure GPU Operator is also updated to >= 25.3.1 if used."
  elif [[ "$nvidia_runtime" == true ]]; then
    warn "NVIDIA runtime environment detected but nvidia-ctk binary not found in PATH"
    add_finding "cve_2025_23266_nvidiascape" "MEDIUM" \
      "NVIDIAScape (CVE-2025-23266) — NVIDIA runtime detected, CTK not in PATH" \
      "NVIDIA runtime environment variables are present but nvidia-ctk was not found in PATH for version verification. LD_PRELOAD: '${ld_preload_val:-none}'." \
      "If the host's NVIDIA Container Toolkit is <= 1.17.7, this environment is vulnerable." \
      "Moderate. Cannot confirm without version check, but NVIDIA runtime presence warrants investigation." \
      "Verify the NVIDIA Container Toolkit version on the host node. Upgrade to >= 1.17.8 if not already patched."
  elif [[ "$ld_preload_suspicious" == true ]]; then
    warn "LD_PRELOAD points to suspicious path: $ld_preload_val"
    add_finding "ld_preload_suspicious" "HIGH" \
      "Suspicious LD_PRELOAD value pointing to writable path: $ld_preload_val" \
      "LD_PRELOAD is set to a path in a commonly writable directory ($ld_preload_val). May indicate active exploitation or preparation for library injection." \
      "LD_PRELOAD libraries are loaded into every process before any other library, with constructor functions executing at process start." \
      "If the .so file at $ld_preload_val is attacker-controlled, it executes in every new process automatically." \
      "Investigate the source and content of $ld_preload_val. Remove LD_PRELOAD from container image ENV directives unless strictly required."
  else
    ok "No NVIDIA Container Toolkit found and no suspicious LD_PRELOAD (CVE-2025-23266 not applicable)"
  fi
}

check_runc_masked_path() {
  hdr "26. runc masked path race (CVE-2025-31133 / -52565 / -52881)"

  local runc_found=false runc_version="not found" vulnerable=false
  local runc_bin
  runc_bin=$(command -v runc 2>/dev/null || \
             ls /usr/bin/runc /usr/local/bin/runc /usr/sbin/runc 2>/dev/null | head -1 || echo "")

  if [[ -n "$runc_bin" && -x "$runc_bin" ]]; then
    runc_found=true
    runc_version=$("$runc_bin" --version 2>/dev/null | grep "^runc version" | awk '{print $3}' || echo "unknown")
  fi

  local devnull_ok=true
  [[ ! -c /dev/null ]] && devnull_ok=false
  local core_pattern_writable=false
  [[ -w /proc/sys/kernel/core_pattern ]] && core_pattern_writable=true

  if [[ "$runc_found" == true && "$runc_version" != "unknown" ]]; then
    if echo "$runc_version" | grep -qE '^1\.(0|1|2)\.[0-7]($|-)' || \
       echo "$runc_version" | grep -qE '^1\.2\.[0-7]($|[^0-9])' || \
       echo "$runc_version" | grep -qE '^1\.3\.[0-2]($|[^0-9])' || \
       echo "$runc_version" | grep -qE '^1\.4\.0-rc\.[12]$'; then
      vulnerable=true
    fi
  fi

  # Publish the LSM-bypass precondition (CVE-2025-52881) so the MAC-confinement
  # checks (57/58) can downgrade trust in an otherwise enforcing profile: a
  # vulnerable runc lets a container-spawning attacker bypass AppArmor/SELinux
  # labels regardless of how strong the loaded policy looks.
  set_state RUNC_LSM_BYPASS "$vulnerable"

  if [[ "$vulnerable" == true ]]; then
    crit "VULNERABLE: runc $runc_version (CVE-2025-31133 / CVE-2025-52565 / CVE-2025-52881)"
    add_finding "cve_2025_31133_runc_masked" "CRITICAL" \
      "Vulnerable runc $runc_version — masked path race (CVE-2025-31133 / -52565 / -52881)" \
      "runc $runc_version is vulnerable to three race condition container escape CVEs disclosed November 2025. CVE-2025-31133: runc uses /dev/null to mask sensitive host files via maskedPaths but fails to verify the /dev/null inode is genuine — an attacker can replace /dev/null with a symlink during the mount window. CVE-2025-52565: similar via /dev/console. CVE-2025-52881: bypasses LSM labels (AppArmor/SELinux). /dev/null is genuine character device: $devnull_ok. core_pattern writable: $core_pattern_writable." \
      "Full container breakout by any attacker who can spawn containers. All three CVEs allow writing to /proc/sys/kernel/core_pattern or /proc/sysrq-trigger. CVE-2025-52881 specifically bypasses AppArmor and SELinux." \
      "Moderate complexity due to race condition. No public automated PoC at time of writing, but technical details are fully public. CVE-2025-31133 CVSS 7.3." \
      "Update runc immediately to >= 1.2.8, >= 1.3.3, or >= 1.4.0-rc.3. Enable user namespaces for containers. Use rootless containers where possible."
  elif [[ "$runc_found" == true ]]; then
    ok "runc $runc_version found — version appears patched for CVE-2025-31133/-52565/-52881"
    add_finding "cve_2025_31133_runc_masked" "INFO" \
      "runc masked path CVEs — version $runc_version appears patched" \
      "runc $runc_version is present and appears to be >= 1.2.8/1.3.3 (patched). core_pattern writable: $core_pattern_writable." \
      "N/A — runc version appears patched." "N/A" \
      "Verify with 'runc --version'. Ensure containerd/Docker are also updated to use the patched runc."
  else
    ok "runc binary not found in PATH — CVE-2025-31133 direct check not possible"
    if [[ "$core_pattern_writable" == true ]]; then
      warn "core_pattern is writable — runc masked path vulnerability may still apply via the container runtime"
      add_finding "cve_2025_31133_indirect" "HIGH" \
        "core_pattern writable — runc masked path bypass may be in effect" \
        "runc was not found in PATH but /proc/sys/kernel/core_pattern is writable, suggesting maskedPaths protection may not be functioning correctly." \
        "Writable core_pattern allows arbitrary host code execution on any process crash." \
        "High — core_pattern writability is itself a confirmed escape vector." \
        "Investigate why core_pattern is writable. Update the container runtime. Mount /proc/sys read-only."
    fi
  fi
}

check_user_namespace_mapping() {
  hdr "27. User namespace UID mapping"

  local uid; uid=$(id -u)
  local uid_map; uid_map=$(cat /proc/self/uid_map 2>/dev/null || echo "")
  local user_ns_isolated=false

  if [[ -n "$uid_map" ]]; then
    local inside outside count
    read -r inside outside count <<< "$uid_map"
    if [[ "$inside" == "0" && "$outside" != "0" ]]; then
      user_ns_isolated=true
      ok "User namespace remapping active: container UID 0 maps to host UID $outside"
    fi
  fi

  if [[ "$uid" == "0" && "$user_ns_isolated" == false ]]; then
    set_state ROOT_UNMAPPED "true"
    warn "Running as UID 0 with no user namespace remapping — root-in-container = root-on-host"
    add_finding "uid_zero_no_userns" "HIGH" \
      "Running as UID 0 with no user namespace remapping" \
      "This container is running as root (UID 0) with no user namespace remapping in effect (uid_map: '$uid_map'). UID 0 inside the container corresponds directly to UID 0 on the host kernel." \
      "Any host resource accessible to the container is accessed with full root privileges. This amplifies every other finding: a mount escape, socket access, or capability exploit all lead directly to host root." \
      "Not a standalone exploit, but a force multiplier. Eliminates a key isolation layer." \
      "1) Enable user namespace remapping in Docker: set 'userns-remap: default' in /etc/docker/daemon.json. 2) Set runAsNonRoot: true and runAsUser: <non-zero> in pod security context. 3) Deploy rootless Podman or rootless containerd where possible."
  elif [[ "$uid" != "0" ]]; then
    set_state ROOT_UNMAPPED "false"
    ok "Running as non-root UID $uid — UID 0 mapping not applicable"
  else
    set_state ROOT_UNMAPPED "false"
  fi
  set_state USERNS_REMAPPED "$user_ns_isolated"
}

check_ebpf_exposure() {
  hdr "28. eBPF exposure"

  local capeff; capeff=$(grep CapEff /proc/self/status | awk '{print $2}')
  local cap_dec; cap_dec=$(printf "%d" "0x${capeff}")
  local cap_bpf=$(( (cap_dec >> 39) & 1 ))
  local cap_sys_admin=$(( (cap_dec >> 21) & 1 ))
  local bpf_syscall_available=false unprivileged_bpf=false

  if python3 -c "
import ctypes, sys
NR_BPF = 321
libc = ctypes.CDLL(None, use_errno=True)
ret = libc.syscall(NR_BPF, 5, ctypes.c_void_p(0), 0)
err = ctypes.get_errno()
sys.exit(0 if err in (1, 22) else 1)
" 2>/dev/null; then bpf_syscall_available=true; fi

  local ubpf; ubpf=$(cat /proc/sys/kernel/unprivileged_bpf_disabled 2>/dev/null || echo "unknown")
  [[ "$ubpf" == "0" ]] && unprivileged_bpf=true

  local bpf_capable=false
  [[ "$cap_bpf" == "1" || "$cap_sys_admin" == "1" ]] && bpf_capable=true

  if [[ "$bpf_capable" == true && "$bpf_syscall_available" == true ]]; then
    crit "eBPF accessible with elevated capabilities (CAP_BPF=$cap_bpf, CAP_SYS_ADMIN=$cap_sys_admin)"
    add_finding "ebpf_privileged_access" "CRITICAL" \
      "eBPF accessible with CAP_BPF/CAP_SYS_ADMIN — kernel memory inspection possible" \
      "This container has CAP_BPF ($cap_bpf) or CAP_SYS_ADMIN ($cap_sys_admin) and the bpf(2) syscall is available and not seccomp-blocked. unprivileged_bpf_disabled: $ubpf." \
      "With CAP_BPF and bpf(2) available, an attacker can: (1) Load BPF programs that inspect and exfiltrate arbitrary kernel memory. (2) In kernels < 5.15, certain BPF verifier bypasses allowed arbitrary kernel writes. (3) Attach kprobes/uprobes to monitor any function in the kernel or any host process. (4) Create covert networking channels invisible to standard monitoring tools." \
      "High for memory inspection and monitoring. Kernel version-dependent for code execution. BPF verifier exploits have been published (CVE-2021-3490, CVE-2022-2785)." \
      "Remove CAP_BPF and CAP_SYS_ADMIN from containers that do not require eBPF. Apply seccomp blocking bpf(2) syscall (321 on x86_64). Set kernel.unprivileged_bpf_disabled=1 on the host."
  elif [[ "$unprivileged_bpf" == true && "$bpf_syscall_available" == true ]]; then
    warn "Unprivileged eBPF is enabled (kernel.unprivileged_bpf_disabled=0)"
    add_finding "ebpf_unprivileged" "MEDIUM" \
      "Unprivileged eBPF is enabled on this host" \
      "kernel.unprivileged_bpf_disabled=0, meaning any unprivileged process can load BPF socket filters and use BPF maps. The bpf(2) syscall is available." \
      "Unprivileged BPF enables certain BPF verifier attacks used to achieve kernel code execution. Historical examples: CVE-2021-3490, CVE-2020-8835." \
      "Moderate. Requires a BPF verifier bug for full privilege escalation, but the attack surface is significant." \
      "Set kernel.unprivileged_bpf_disabled=1 in /etc/sysctl.d/ on all container hosts. Included in CIS benchmarks."
  else
    ok "eBPF exposure is limited (CAP_BPF=$cap_bpf, CAP_SYS_ADMIN=$cap_sys_admin, unprivileged_bpf=$ubpf)"
  fi
}

check_debugfs() {
  hdr "29. debugfs / tracefs exposure"

  local debugfs_mounted=false debugfs_writable=false tracefs_mounted=false debugfs_mp=""

  grep -q "^debugfs\|^none.*debugfs\| debugfs " /proc/mounts 2>/dev/null && {
    debugfs_mounted=true
    debugfs_mp=$(grep "debugfs" /proc/mounts 2>/dev/null | awk '{print $2}' | head -1)
  }
  if [[ -d /sys/kernel/debug ]] && ls /sys/kernel/debug &>/dev/null 2>&1; then
    debugfs_mounted=true; debugfs_mp="${debugfs_mp:-/sys/kernel/debug}"
  fi
  [[ -w /sys/kernel/debug ]] && debugfs_writable=true
  { grep -q "tracefs" /proc/mounts 2>/dev/null || [[ -d /sys/kernel/tracing ]]; } && tracefs_mounted=true

  if [[ "$debugfs_mounted" == true ]]; then
    local severity="MEDIUM" access_type="readable"
    [[ "$debugfs_writable" == true ]] && severity="HIGH" && access_type="read-write"
    warn "debugfs is mounted and $access_type: ${debugfs_mp:-/sys/kernel/debug}"
    add_finding "debugfs_exposed" "$severity" \
      "debugfs mounted and $access_type (${debugfs_mp:-/sys/kernel/debug})" \
      "The Linux kernel debug filesystem (debugfs) is mounted and accessible at ${debugfs_mp:-/sys/kernel/debug}. Access mode: $access_type. tracefs also mounted: $tracefs_mounted." \
      "Accessible debugfs provides: (1) Kernel tracing via ftrace — capture arguments including memory contents and cryptographic material from all host processes. (2) x86/pat_memtype_list exposes memory type information. (3) Driver-specific debug interfaces may expose hardware state or DMA buffers." \
      "Moderate. Simply reading ftrace ring buffer content can passively capture sensitive data from host processes. Risk increases significantly with write access." \
      "Do not mount debugfs in production containers. If required, mount read-only. Ensure /sys/kernel/debug is not included in any volume mounts."
  else
    ok "debugfs does not appear to be accessible"
  fi
}

check_k8s_rbac_escalation() {
  hdr "30. Kubernetes RBAC escalation paths"

  local sa_dir="/var/run/secrets/kubernetes.io/serviceaccount"
  [[ -d "$sa_dir" && -r "$sa_dir/token" ]] || { ok "No service account token found — RBAC check skipped"; return; }

  local api_server="https://${KUBERNETES_SERVICE_HOST:-kubernetes.default.svc}:${KUBERNETES_SERVICE_PORT:-443}"
  local token ca_cert
  token=$(cat "$sa_dir/token" 2>/dev/null || echo "")
  ca_cert="$sa_dir/ca.crt"
  [[ -n "$token" ]] || return
  command -v curl &>/dev/null || { info "curl not available — RBAC API check skipped"; return; }

  # --- API reachability pre-flight (bounds total time if the API is unreachable) ---
  local preflight
  preflight=$(curl -s --max-time 4 --cacert "$ca_cert" -H "Authorization: Bearer $token" \
    "$api_server/version" 2>/dev/null || echo "")
  if [[ -z "$preflight" ]]; then
    info "Kubernetes API server not reachable from this pod — RBAC escalation probes skipped"
    return
  fi

  local ns; ns=$(cat "$sa_dir/namespace" 2>/dev/null || echo "default")

  # Each probe is a read-only SelfSubjectAccessReview ("am I allowed to…"): it asks
  # the API server to evaluate RBAC and performs NO action. resourceAttributes:
  # group / verb / resource / subresource / namespace.
  local -A checks
  # -- node-escape / workload creation (privileged hostPath pod -> root on node) --
  checks["create_pods_kubesystem"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"namespace":"kube-system","verb":"create","resource":"pods"}}}'
  checks["create_pods_ownns"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"namespace":"'"$ns"'","verb":"create","resource":"pods"}}}'
  checks["create_daemonsets"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"group":"apps","namespace":"kube-system","verb":"create","resource":"daemonsets"}}}'
  checks["create_deployments"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"group":"apps","verb":"create","resource":"deployments"}}}'
  checks["patch_deployments"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"group":"apps","verb":"patch","resource":"deployments"}}}'
  checks["create_statefulsets"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"group":"apps","verb":"create","resource":"statefulsets"}}}'
  checks["create_replicasets"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"group":"apps","verb":"create","resource":"replicasets"}}}'
  checks["create_jobs"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"group":"batch","verb":"create","resource":"jobs"}}}'
  checks["create_cronjobs"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"group":"batch","verb":"create","resource":"cronjobs"}}}'
  checks["create_replicationcontrollers"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"verb":"create","resource":"replicationcontrollers"}}}'
  # -- RBAC self-grant / privilege escalation --
  checks["bind_clusterrolebindings"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"group":"rbac.authorization.k8s.io","verb":"bind","resource":"clusterrolebindings"}}}'
  checks["create_clusterrolebindings"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"group":"rbac.authorization.k8s.io","verb":"create","resource":"clusterrolebindings"}}}'
  checks["create_rolebindings"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"group":"rbac.authorization.k8s.io","verb":"create","resource":"rolebindings"}}}'
  checks["escalate_clusterroles"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"group":"rbac.authorization.k8s.io","verb":"escalate","resource":"clusterroles"}}}'
  checks["escalate_roles"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"group":"rbac.authorization.k8s.io","verb":"escalate","resource":"roles"}}}'
  # -- identity assumption --
  checks["impersonate_users"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"verb":"impersonate","resource":"users"}}}'
  checks["impersonate_groups"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"verb":"impersonate","resource":"groups"}}}'
  checks["impersonate_serviceaccounts"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"verb":"impersonate","resource":"serviceaccounts"}}}'
  # -- secret / credential harvesting --
  checks["get_secrets"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"verb":"get","resource":"secrets"}}}'
  checks["list_secrets_all"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"verb":"list","resource":"secrets"}}}'
  checks["get_configmaps"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"verb":"get","resource":"configmaps"}}}'
  # -- lateral movement into other workloads / node API --
  checks["exec_pods"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"verb":"create","resource":"pods","subresource":"exec"}}}'
  checks["attach_pods"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"verb":"create","resource":"pods","subresource":"attach"}}}'
  checks["portforward_pods"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"verb":"create","resource":"pods","subresource":"portforward"}}}'
  checks["get_pods_log"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"verb":"get","resource":"pods","subresource":"log"}}}'
  checks["nodes_proxy"]='{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"verb":"get","resource":"nodes","subresource":"proxy"}}}'

  local escalation_paths=()
  local check_name
  for check_name in "${!checks[@]}"; do
    local result
    result=$(curl -s --max-time 4 --cacert "$ca_cert" \
      -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
      -X POST -d "${checks[$check_name]}" \
      "$api_server/apis/authorization.k8s.io/v1/selfsubjectaccessreviews" 2>/dev/null || echo "")
    echo "$result" | grep -qE '"allowed":[[:space:]]*true' && {
      escalation_paths+=("$check_name"); warn "RBAC escalation path ALLOWED: $check_name"
    }
  done

  if [[ ${#escalation_paths[@]} -gt 0 ]]; then
    local paths_str="${escalation_paths[*]}"
    # CRITICAL if any path grants node-escape, cluster-admin self-grant, identity
    # assumption, secret harvesting, or the kubelet API; else HIGH (lateral/info only).
    local severity="HIGH"
    echo " $paths_str " | grep -qE ' (create_pods_kubesystem|create_pods_ownns|create_daemonsets|create_deployments|patch_deployments|create_statefulsets|create_replicasets|create_jobs|create_cronjobs|create_replicationcontrollers|bind_clusterrolebindings|create_clusterrolebindings|escalate_clusterroles|escalate_roles|impersonate_users|impersonate_groups|impersonate_serviceaccounts|get_secrets|list_secrets_all|nodes_proxy) ' && severity="CRITICAL"
    crit "Kubernetes RBAC escalation paths identified: ${paths_str}"
    add_finding "k8s_rbac_escalation" "$severity" \
      "Kubernetes RBAC escalation paths available: ${paths_str}" \
      "Active read-only SelfSubjectAccessReview probes against $api_server confirm this pod's service account is ALLOWED: ${paths_str}. (Each probe asks the API 'am I allowed to…' and performs no action.)" \
      "Workload creation (create_pods_*, create_deployments/statefulsets/replicasets/daemonsets/jobs/cronjobs/replicationcontrollers, patch_deployments) lets an attacker schedule a privileged hostPath pod and gain root on a node — on EVERY node for daemonsets — BUT this is gated on admission control: if Pod Security Admission is enforced at 'restricted' (or Kyverno/Gatekeeper blocks privileged/hostPath/hostPID), the privileged-pod step is prevented and the impact drops toward the workload's own SA rather than node root. RBAC self-grant (bind_/create_clusterrolebindings, create_rolebindings, escalate_roles/clusterroles) lets the SA grant itself cluster-admin — 'escalate' is the specific guardrail verb that bypasses the usual 'cannot grant more than you hold' restriction. Identity assumption (impersonate_users/groups/serviceaccounts) lets the SA act as any identity on every request — impersonating the system:masters GROUP is an instant, often-overlooked cluster-admin. Secret/credential harvesting (get_/list_secrets, get_configmaps) exposes other SAs' tokens, registry creds and TLS keys, frequently chaining to admin. Lateral movement (exec_pods/attach_pods/portforward_pods/get_pods_log) reaches other workloads' processes and data; nodes_proxy reaches the kubelet API on every node — another node-compromise route." \
      "Low-moderate complexity — only kubectl or curl with the mounted token is required. Tools such as peirates, rbac-police and kubectl-who-can automate these paths. Node-escape via workload creation additionally requires admission control to be absent or permissive." \
      "Conduct a full RBAC audit and remove every permission not strictly required — especially escalate, bind/create on *rolebindings, impersonate (all of users/groups/serviceaccounts), cluster-wide secret get/list, and workload create in shared namespaces. Enforce Pod Security Admission at 'restricted' and/or Kyverno/Gatekeeper to block privileged/hostPath/hostPID pods so that 'create pods' is not equivalent to node-root. Set automountServiceAccountToken: false on pods that do not call the API." \
      "SelfSubjectAccessReview probes allowed: ${paths_str}"
  else
    ok "No high-value RBAC escalation paths identified via API check"
  fi
}

check_additional_runtime_sockets() {
  hdr "31. Additional container runtime sockets"

  local extra_sockets=(
    /run/podman/podman.sock /var/run/podman/podman.sock
    /run/buildkit/buildkitd.sock /var/run/buildkit/buildkitd.sock
    /run/kata-containers/kata-agent.sock /run/oci-runtime/oci-runtime.sock
    /var/run/io.containerd.runtime.v1.linux/moby /run/containerd/s/default
    /tmp/containerd.sock
  )

  local found=false
  for sock in "${extra_sockets[@]}"; do
    if [[ -S "$sock" ]]; then
      warn "Additional runtime socket accessible: $sock"
      add_finding "extra_runtime_socket_${sock//\//_}" "CRITICAL" \
        "Additional container runtime socket accessible: $sock" \
        "The container runtime socket at $sock is accessible. This provides administrative API access to the container runtime (Podman, BuildKit, Kata Containers, or containerd)." \
        "Depending on the runtime: Podman socket allows creating containers with arbitrary configurations. BuildKit socket allows injecting build steps or exfiltrating secrets. All provide pathways to escape container isolation." \
        "Similar to docker.sock. Runtime API access can be used to create a new container with host filesystem access." \
        "Remove this socket from the container's mounts. Audit all volume mounts for runtime socket paths."
      found=true
    fi
  done

  local inherited_socks
  inherited_socks=$(ls -la /proc/self/fd 2>/dev/null | grep -c "socket:")
  # Sanitise to a bare integer: grep -c always prints a single number, but guard
  # against empty output (no /proc/self/fd) and any stray whitespace so the
  # arithmetic test below cannot receive a malformed token.
  inherited_socks="${inherited_socks//[!0-9]/}"
  [[ -z "$inherited_socks" ]] && inherited_socks=0
  (( inherited_socks > 10 )) && info "Unusually high number of open socket file descriptors: $inherited_socks"

  [[ "$found" == false ]] && ok "No additional runtime sockets found"
}

check_kernel_keyring() {
  hdr "32. Kernel keyring exposure"

  local capeff; capeff=$(grep CapEff /proc/self/status | awk '{print $2}')
  local cap_dec; cap_dec=$(printf "%d" "0x${capeff}")
  local cap_sys_admin=$(( (cap_dec >> 21) & 1 ))
  local keyctl_available=false; command -v keyctl &>/dev/null && keyctl_available=true
  local key_count=0
  [[ "$keyctl_available" == true ]] && key_count=$(keyctl list @s 2>/dev/null | grep -c "key:")
  key_count="${key_count//[!0-9]/}"; [[ -z "$key_count" ]] && key_count=0
  local proc_keys_count=0
  [[ -r /proc/keys ]] && proc_keys_count=$(wc -l < /proc/keys 2>/dev/null)
  proc_keys_count="${proc_keys_count//[!0-9]/}"; [[ -z "$proc_keys_count" ]] && proc_keys_count=0
  local dm_crypt_keys=false
  grep -q "logon\|user\|encrypted\|fscrypt" /proc/keys 2>/dev/null && dm_crypt_keys=true

  if [[ "$cap_sys_admin" == "1" && "$key_count" -gt 0 ]]; then
    crit "CAP_SYS_ADMIN present with $key_count accessible kernel keyring keys"
    add_finding "kernel_keyring_exposure" "HIGH" \
      "Kernel keyring accessible with CAP_SYS_ADMIN ($key_count session keys visible)" \
      "CAP_SYS_ADMIN is present and $key_count keys are visible in the process keyring. The keyring stores: LUKS/dm-crypt volume encryption keys, Kerberos tickets, SSL/TLS private keys, ecryptfs passphrase tokens, and fscrypt directory encryption keys. /proc/keys shows $proc_keys_count total visible keys. dm-crypt/filesystem encryption keys detected: $dm_crypt_keys." \
      "With CAP_SYS_ADMIN, an attacker can: (1) Read any key in the session, user, or process keyring. (2) Extract LUKS volume encryption keys. (3) Read Kerberos TGTs for lateral movement. (4) Manipulate the keyring to inject malicious keys." \
      "Moderate-high. keyctl show and keyctl print commands are trivial if the keyctl binary is available." \
      "Remove CAP_SYS_ADMIN from containers that do not require keyring management. Apply seccomp to block keyctl(2) syscall (250 on x86_64). Use application-level key management (Vault, AWS KMS) instead."
  elif [[ "$proc_keys_count" -gt 0 ]]; then
    info "Kernel keyring: $proc_keys_count keys visible in /proc/keys (read access only without CAP_SYS_ADMIN)"
    add_finding "kernel_keyring_visible" "MEDIUM" \
      "Kernel keys visible in /proc/keys ($proc_keys_count keys)" \
      "/proc/keys is readable and shows $proc_keys_count keys. Without CAP_SYS_ADMIN the keys themselves cannot generally be read, but metadata is visible." \
      "Key metadata may reveal what encryption or authentication material is stored, informing further attack planning." \
      "Low — metadata only without elevated capabilities." \
      "Audit key permissions with keyctl show. Apply seccomp to block keyctl(2) if not required."
  else
    ok "Kernel keyring exposure appears limited"
  fi
}

check_oci_hooks() {
  hdr "33. OCI hook injection paths"

  local hook_dirs=(/run/oci/hooks.d /usr/share/containers/oci/hooks.d
                   /etc/containers/oci/hooks.d /usr/libexec/oci/hooks.d)
  local found=false
  for d in "${hook_dirs[@]}"; do
    [[ -e "$d" ]] || continue
    local accessible=true writable=false
    ls "$d" &>/dev/null 2>&1 || accessible=false
    [[ -w "$d" ]] && writable=true

    if [[ "$accessible" == true ]]; then
      local hook_count; hook_count=$(find "$d" -name "*.json" 2>/dev/null | wc -l)
      hook_count="${hook_count//[!0-9]/}"; [[ -z "$hook_count" ]] && hook_count=0
      local sev="MEDIUM" access_desc="readable"
      [[ "$writable" == true ]] && sev="CRITICAL" && access_desc="WRITABLE"
      warn "OCI hooks directory $access_desc: $d ($hook_count hook files)"
      add_finding "oci_hooks_${d//\//_}" "$sev" \
        "OCI hooks directory $access_desc: $d" \
        "The OCI hooks directory at $d is $access_desc and contains $hook_count hook definition files. OCI hooks specify programs to execute during container lifecycle events and run as the user who invoked the container runtime, often root on the host side." \
        "A writable OCI hooks directory allows injecting a malicious hook that executes arbitrary code on the host during the next container creation event. Related to the NVIDIAScape class of vulnerability (CVE-2025-23266)." \
        "CRITICAL if writable: write a new .json hook file pointing to a reverse shell. Executes on the next container creation with no further interaction required." \
        "Remove OCI hook directories from container mounts. Apply AppArmor profiles denying write access. Audit all hook definitions."
      found=true
    fi
  done
  [[ "$found" == false ]] && ok "No OCI hook directories accessible"
}

check_core_pattern_deep() {
  hdr "34. Core pattern and page cache write primitives"

  local splice_check=false pipe2_check=false page_cache_writable=false

  if python3 -c "
import ctypes, sys, os
NR_SPLICE = 275
libc = ctypes.CDLL(None, use_errno=True)
r, w = os.pipe()
ret = libc.syscall(NR_SPLICE, -1, None, w, None, 0, 0)
err = ctypes.get_errno()
os.close(r); os.close(w)
sys.exit(0 if err == 9 else 1)
" 2>/dev/null; then splice_check=true; fi

  if python3 -c "
import ctypes, sys
NR_PIPE2 = 293
libc = ctypes.CDLL(None, use_errno=True)
ret = libc.syscall(NR_PIPE2, ctypes.c_void_p(0), 0)
err = ctypes.get_errno()
sys.exit(0 if err == 14 else 1)
" 2>/dev/null; then pipe2_check=true; fi

  if touch /tmp/.pcc_test 2>/dev/null; then rm -f /tmp/.pcc_test; page_cache_writable=true; fi

  if [[ "$splice_check" == true && "$pipe2_check" == true ]]; then
    warn "Page cache write primitives available: splice(2)=$splice_check, pipe2(2)=$pipe2_check"
    add_finding "page_cache_write_primitives" "HIGH" \
      "Page cache write primitives available: splice(2) and pipe2(2) not seccomp-blocked" \
      "Both splice(2) and pipe2(2) syscalls are available and not blocked by seccomp. These are the two syscalls required for the Copy Fail (CVE-2026-31431) and DirtyPipe (CVE-2022-0847) page cache write primitives." \
      "The kernel page cache write technique is not blocked at the syscall level. If the kernel is unpatched, these syscalls are the attack mechanism." \
      "Moderate. Syscalls themselves are not exploits; exploitability depends on kernel patch status (see check 14 and CVE engine checks)." \
      "Apply a seccomp profile restricting splice(2) (syscall 275) and pipe2(2) (syscall 293) if not required by the workload."
  else
    ok "splice(2)=$splice_check pipe2(2)=$pipe2_check — page cache write primitives partially restricted"
  fi
}

check_proc_ns_leakage() {
  hdr "35. Procfs namespace file descriptor leakage"

  local self_pid=$$
  local visible_pids=() host_pids_visible=false setns_possible=false

  while IFS= read -r pid_dir; do
    local pid; pid=$(basename "$pid_dir")
    [[ "$pid" =~ ^[0-9]+$ ]] || continue
    [[ "$pid" == "$self_pid" || "$pid" == "1" ]] && continue
    visible_pids+=("$pid")
  done < <(find /proc -maxdepth 1 -name '[0-9]*' -type d 2>/dev/null | head -20)

  local pid_count=${#visible_pids[@]} max_pid=0
  for pid in "${visible_pids[@]}"; do (( pid > max_pid )) && max_pid=$pid; done
  (( max_pid > 1000 && pid_count > 5 )) && host_pids_visible=true

  for pid in "${visible_pids[@]:0:5}"; do
    if [[ -r "/proc/$pid/ns/mnt" ]]; then
      if python3 -c "
import os, sys
try:
    fd = os.open('/proc/$pid/ns/mnt', os.O_RDONLY)
    os.close(fd); sys.exit(0)
except: sys.exit(1)
" 2>/dev/null; then setns_possible=true; break; fi
    fi
  done

  if [[ "$host_pids_visible" == true ]]; then
    local severity="MEDIUM"
    [[ "$setns_possible" == true ]] && severity="HIGH"
    warn "$pid_count foreign processes visible in /proc (max PID seen: $max_pid). setns fd openable: $setns_possible"
    add_finding "proc_ns_leakage" "$severity" \
      "Foreign process namespace file descriptors visible via /proc ($pid_count processes, max PID $max_pid)" \
      "$pid_count process entries visible in /proc beyond PID 1 and the current process. Maximum PID $max_pid suggests access to host processes. Namespace fd openable for setns: $setns_possible." \
      "If namespace file descriptors from host processes are openable, an attacker with CAP_SYS_ADMIN can call setns(2) to enter the host's mount, network, or PID namespace. Even without setns, /proc/<PID>/environ, cmdline, maps and fd entries may expose secrets from co-located workloads." \
      "Low-moderate for information gathering. High for setns namespace entry if CAP_SYS_ADMIN present." \
      "Mount /proc with hidepid=2. Avoid sharing host PID namespace (hostPID: false). Apply gvisor or Kata Containers for stronger /proc isolation."
  else
    ok "Foreign process visibility in /proc appears limited ($pid_count visible, max PID $max_pid)"
  fi
}
# ===========================================================================
# CHECK FUNCTIONS  —  Checks 36-47 (Kernel hardening posture)
#
# These checks are READ-ONLY. They report on the host kernel's hardening
# parameter state as visible from within the container. No sysctl writes,
# no module loads, no kernel modifications are performed.
#
# Each check reads from /proc/sys/* or /proc/modules and compares the
# current value against the hardened baseline. Findings are generated for
# parameters that are absent from or weaker than the recommended baseline.
#
# Context: values visible from inside a container reflect the HOST kernel
# configuration, not the container's own settings, making these findings
# directly applicable to the node's security posture.
# ===========================================================================

# ---------------------------------------------------------------------------
# Helper: read a sysctl value from /proc/sys
# Usage: _sysctl_read "kernel/kptr_restrict"
# Returns the trimmed value, or the string "UNREADABLE" on failure.
# ---------------------------------------------------------------------------
_sysctl_read() {
  local key="$1"
  local path="/proc/sys/${key//\.//}"
  local val
  val=$(cat "$path" 2>/dev/null | tr -d '[:space:]')
  if [[ -z "$val" ]]; then
    echo "UNREADABLE"
  else
    echo "$val"
  fi
}

# ---------------------------------------------------------------------------
# Helper: emit a kernel hardening finding
# Usage: _kh_finding <id> <sev> <title> <param> <current> <recommended>
#                    <what> <impact> <exploit> <rec>
# ---------------------------------------------------------------------------
_kh_finding() {
  local id="$1" sev="$2" title="$3"
  local param="$4" current="$5" recommended="$6"
  local what="$7" impact="$8" exploit="$9" rec="${10}"

  local full_what="Kernel parameter: ${param}. Current value: ${current}. Recommended: ${recommended}. ${what}"

  case "$sev" in
    CRITICAL) crit "$title (${param}=${current}, want ${recommended})" ;;
    HIGH)     warn "$title (${param}=${current}, want ${recommended})" ;;
    MEDIUM)   warn "$title (${param}=${current}, want ${recommended})" ;;
    INFO)     info "$title (${param}=${current})" ;;
  esac

  add_finding "$id" "$sev" "$title" \
    "$full_what" "$impact" "$exploit" "$rec"
}

# ===========================================================================
# 36. Kernel pointer restriction (kptr_restrict)
#
# Controls whether kernel symbol addresses are exposed in /proc/kallsyms,
# /proc/modules, and other kernel interfaces. Value 0 exposes all addresses;
# value 1 hides them from unprivileged users; value 2 hides them from all
# users including root.
# ===========================================================================
check_kh_kptr_restrict() {
  hdr "36. Kernel pointer restriction (kptr_restrict)"

  local val
  val=$(_sysctl_read "kernel/kptr_restrict")

  if [[ "$val" == "UNREADABLE" ]]; then
    ok "kptr_restrict: not readable from this container (restricted access is likely a good sign)"
    return
  fi

  case "$val" in
    "2")
      ok "kptr_restrict=2 — kernel pointers hidden from all users (hardened)"
      ;;
    "1")
      warn "kptr_restrict=1 — kernel pointers visible to root processes"
      add_finding "kh_kptr_restrict_1" "MEDIUM" \
        "kptr_restrict=1: kernel pointers visible to root (recommend 2)" \
        "kernel.kptr_restrict=1. Kernel symbol addresses are hidden from unprivileged users but still visible to root-level processes (UID 0 or CAP_SYSLOG). Current value: 1. Recommended: 2." \
        "Kernel Virtual Address Space Layout Randomisation (KASLR) is a primary exploit mitigation. kptr_restrict=1 means that any root-equivalent process — including processes in a privileged container — can read kernel pointer values from /proc/kallsyms, /proc/modules, and sysfs. This provides the KASLR bypass that is step one of almost every modern kernel exploitation chain. An attacker who has achieved UID 0 inside a container (e.g. via setuid binary, capability escalation, or this script's check 7) can immediately proceed to dereferencing kernel symbols." \
        "Low-moderate standalone. Combined with any kernel bug, the kernel pointer leak removes the address-space randomisation barrier. This is consistently the most valuable piece of information in a kernel exploitation attempt." \
        "Set kernel.kptr_restrict=2 in /etc/sysctl.d/99-hardening.conf on the host. This is non-breaking for all standard workloads and is included in the CIS Benchmark for Linux, DISA STIG, and ANSSI hardening guides."
      ;;
    "0")
      crit "kptr_restrict=0 — kernel pointers exposed to all users"
      _kh_finding "kh_kptr_restrict_0" "HIGH" \
        "kptr_restrict=0: kernel pointers fully exposed (KASLR defeated)" \
        "kernel.kptr_restrict" "0" "2" \
        "Kernel symbol addresses are exposed to all processes without restriction. Any unprivileged user can read the exact load address of every kernel symbol by reading /proc/kallsyms." \
        "KASLR is completely defeated. Any kernel memory corruption bug — present CVEs or future zero-days — can be exploited reliably without a separate information leak step. The attacker already has the base address of every kernel function and data structure. Combined with findings for CVE-2026-31431 (Copy Fail) or CVE-2026-43284 (Dirty Frag), this removes the primary probabilistic barrier to reliable exploitation." \
        "Trivial. 'sudo cat /proc/kallsyms | grep commit_creds' gives the exact kernel address needed for most privilege escalation exploits. No exploit code required." \
        "Set kernel.kptr_restrict=2 in /etc/sysctl.d/. This is a zero-risk change — no legitimate workload reads /proc/kallsyms at runtime. Apply immediately."
      ;;
    *)
      info "kptr_restrict=$val (unexpected value)"
      ;;
  esac
}

# ===========================================================================
# 37. Kernel log restriction (dmesg_restrict)
#
# Controls whether the kernel ring buffer (/dev/kmsg, dmesg) is readable
# by unprivileged users. Value 0 means world-readable; value 1 restricts
# to CAP_SYSLOG.
# ===========================================================================
check_kh_dmesg_restrict() {
  hdr "37. Kernel log restriction (dmesg_restrict)"

  local val
  val=$(_sysctl_read "kernel/dmesg_restrict")

  if [[ "$val" == "UNREADABLE" ]]; then
    ok "dmesg_restrict: not readable (likely already restricted)"
    return
  fi

  case "$val" in
    "1")
      ok "dmesg_restrict=1 — kernel log restricted to CAP_SYSLOG (hardened)"
      ;;
    "0")
      _kh_finding "kh_dmesg_restrict" "MEDIUM" \
        "dmesg_restrict=0: kernel log world-readable" \
        "kernel.dmesg_restrict" "0" "1" \
        "The kernel ring buffer is readable by any unprivileged process. dmesg output contains driver load addresses, hardware probe results, memory region information, boot-time cryptographic seed loading, and any kernel panic output including register dumps and stack traces." \
        "dmesg output provides: (1) hardware memory map useful for physical memory attacks; (2) driver load addresses that complement kptr_restrict bypass; (3) kernel panic backtraces with register contents, providing a complete execution context dump after a crash; (4) cryptographic subsystem initialisation messages which occasionally include key material diagnostics; (5) network driver details useful for traffic interception setup. In container contexts, dmesg reflects the host kernel's log, exposing all of the above for the host node." \
        "Zero effort. 'dmesg' is a standard command available in most container images. No privileges required when dmesg_restrict=0." \
        "Set kernel.dmesg_restrict=1 in /etc/sysctl.d/. Included in CIS Benchmark Level 1. Zero operational impact — legitimate monitoring uses journald/syslog forwarding, not raw dmesg."
      ;;
    *)
      info "dmesg_restrict=$val"
      ;;
  esac
}

# ===========================================================================
# 38. Address Space Layout Randomisation (ASLR)
#
# randomize_va_space controls ASLR depth:
#   0 = disabled entirely
#   1 = randomise stack + mmap (no heap)
#   2 = full randomisation (stack + mmap + heap + brk)
# ===========================================================================
check_kh_aslr() {
  hdr "38. Address Space Layout Randomisation (randomize_va_space)"

  local val
  val=$(_sysctl_read "kernel/randomize_va_space")

  case "$val" in
    "2")
      ok "randomize_va_space=2 — full ASLR enabled (hardened)"
      ;;
    "1")
      _kh_finding "kh_aslr_partial" "MEDIUM" \
        "randomize_va_space=1: partial ASLR (heap not randomised)" \
        "kernel.randomize_va_space" "1" "2" \
        "ASLR is partially enabled. Stack and mmap regions are randomised but heap (brk) allocation is deterministic. Heap addresses are predictable across all processes." \
        "Heap-based memory corruption attacks (use-after-free, heap overflows) are significantly easier when the heap base is predictable. Many container escape exploits that operate via user-space heap corruption are more reliable against partially-randomised address spaces. Combined with kptr_restrict=0 (check 36), both the user-space and kernel-space attack surface lose probabilistic protection simultaneously." \
        "Moderate. Heap layout is deterministic — spray attacks against heap objects have high success rates without needing an information leak." \
        "Set kernel.randomize_va_space=2 in /etc/sysctl.d/. This is the default on all modern distributions and should never be 1 or 0 in production."
      ;;
    "0")
      _kh_finding "kh_aslr_disabled" "HIGH" \
        "randomize_va_space=0: ASLR completely disabled" \
        "kernel.randomize_va_space" "0" "2" \
        "ASLR is fully disabled. All memory regions (stack, heap, mmap, shared libraries) are loaded at fixed, predictable addresses on every process invocation." \
        "Every user-space memory corruption exploit becomes deterministic and maximally reliable. No information leak or heap spray is required — the attacker can hardcode target addresses. This eliminates one of the most effective exploit mitigations in Linux and affects all processes on the host node, including the container runtime and Kubernetes system components." \
        "High. Any memory corruption vulnerability — in the container, the runtime, or a co-hosted service — becomes trivially exploitable. Address-space guessing is eliminated entirely." \
        "Set kernel.randomize_va_space=2 immediately. This setting is disabled only for debugging purposes and should never be 0 in any production or security-sensitive environment."
      ;;
    "UNREADABLE")
      info "randomize_va_space: not readable"
      ;;
    *)
      info "randomize_va_space=$val"
      ;;
  esac
}

# ===========================================================================
# 39. Symbolic link and hard link protections
#
# Protected symlinks (fs.protected_symlinks=1): prevents following symlinks
# in world-writable sticky directories unless owner matches the process UID.
# Protected hardlinks (fs.protected_hardlinks=1): prevents creating hard
# links to files the current process cannot read/write.
#
# Both are required to close the /tmp-based symlink and hardlink races that
# have been exploited in container escape and privilege escalation for decades.
# ===========================================================================
check_kh_link_protections() {
  hdr "39. Symlink and hardlink protections"

  local sym
  sym=$(_sysctl_read "fs/protected_symlinks")
  local hard
  hard=$(_sysctl_read "fs/protected_hardlinks")

  if [[ "$sym" == "1" ]]; then
    ok "protected_symlinks=1 (hardened)"
  elif [[ "$sym" != "UNREADABLE" ]]; then
    _kh_finding "kh_protected_symlinks" "HIGH" \
      "protected_symlinks=0: /tmp symlink race attacks possible" \
      "fs.protected_symlinks" "$sym" "1" \
      "Symlink following in world-writable sticky directories (like /tmp) is unrestricted. Any process can create a symlink in /tmp pointing to a sensitive target file, and a privileged service that follows that symlink will operate on the target instead." \
      "This is the classic /tmp race condition attack vector. Many system services (cron jobs, package managers, backup scripts, setuid helpers) create files in /tmp under a privileged UID. Without protected_symlinks, an attacker can race the creation to point the path at /etc/passwd, /etc/sudoers, /root/.ssh/authorized_keys, or any other sensitive target. Within containers, the shared /tmp can be used to attack co-hosted processes or the container runtime itself if it writes to a shared temporary path." \
      "Low-moderate technical complexity. Race condition timing varies. Tools like inotifywait automate the timing. Many historical CVEs (TOCTOU races) depend on this protection being absent." \
      "Set fs.protected_symlinks=1 in /etc/sysctl.d/. Default on all modern Linux distributions. Should never be 0 in production."
  fi

  if [[ "$hard" == "1" ]]; then
    ok "protected_hardlinks=1 (hardened)"
  elif [[ "$hard" != "UNREADABLE" ]]; then
    _kh_finding "kh_protected_hardlinks" "HIGH" \
      "protected_hardlinks=0: hardlink attacks against privileged files possible" \
      "fs.protected_hardlinks" "$hard" "1" \
      "Hardlinks can be created to files the current process does not own and cannot write, including SUID root binaries and sensitive configuration files. This persists the inode across filesystem operations that would otherwise remove access." \
      "An attacker creates a hardlink to a SUID binary in an attacker-writable directory before a privileged process rotates it. The hardlink preserves the old inode — including the SUID bit and root ownership — even after the original file is replaced. The attacker then triggers execution of the old binary via the hardlink. Also used to keep deleted log files open, hindering forensic analysis." \
      "Low complexity. Creating a hardlink requires only a single ln command. Exploitation of the resulting state depends on finding a vulnerable privileged operation pattern." \
      "Set fs.protected_hardlinks=1 in /etc/sysctl.d/. Default on all modern distributions."
  fi
}

# ===========================================================================
# 40. FIFO and regular file protections in sticky directories
#
# protected_fifos and protected_regular prevent privileged processes from
# following attacker-created FIFOs or regular files in world-writable
# sticky dirs (e.g. /tmp). Extends the symlink protection model.
# ===========================================================================
check_kh_fifo_regular_protections() {
  hdr "40. FIFO and regular file protections (protected_fifos / protected_regular)"

  local fifos
  fifos=$(_sysctl_read "fs/protected_fifos")
  local regular
  regular=$(_sysctl_read "fs/protected_regular")

  if [[ "$fifos" == "2" ]]; then
    ok "protected_fifos=2 (hardened)"
  elif [[ "$fifos" == "1" ]]; then
    info "protected_fifos=1 (partial — only applies when sticky bit is set)"
  elif [[ "$fifos" != "UNREADABLE" ]]; then
    _kh_finding "kh_protected_fifos" "MEDIUM" \
      "protected_fifos=0: FIFO-based privilege escalation paths open" \
      "fs.protected_fifos" "$fifos" "2" \
      "Privileged processes can be tricked into opening attacker-created named pipes (FIFOs) in world-writable directories. Protected FIFOs (value 2) prevents processes running as a different user from opening FIFOs created in sticky world-writable directories." \
      "A privileged daemon (e.g. logrotate, backup job, package postinst script) that opens files in /tmp or /var/tmp by name can be directed to an attacker-created FIFO. The daemon's write operation blocks indefinitely (or is consumed by the attacker), causing denial of service or timing attacks. Some exploitation scenarios use FIFO stalling to extend race condition windows." \
      "Moderate. Requires identification of a privileged process opening files in world-writable paths — common in legacy system scripts." \
      "Set fs.protected_fifos=2 in /etc/sysctl.d/."
  fi

  if [[ "$regular" == "2" ]]; then
    ok "protected_regular=2 (hardened)"
  elif [[ "$regular" == "1" ]]; then
    info "protected_regular=1 (partial)"
  elif [[ "$regular" != "UNREADABLE" ]]; then
    _kh_finding "kh_protected_regular" "MEDIUM" \
      "protected_regular=0: regular file confusion in sticky directories not blocked" \
      "fs.protected_regular" "$regular" "2" \
      "Privileged processes opening files in world-writable sticky directories can be directed to attacker-created regular files. Without protected_regular=2, a privileged process using O_CREAT on a path in /tmp may open an existing attacker-owned file instead." \
      "An attacker pre-creates a regular file at the path a privileged process will write to, potentially injecting malicious content into privileged file operations. This is the 'O_CREAT without O_EXCL' pattern that has appeared in numerous CVEs." \
      "Low-moderate. Requires knowing the target filename in advance — often predictable from package names or known daemons." \
      "Set fs.protected_regular=2 in /etc/sysctl.d/."
  fi
}

# ===========================================================================
# 41. SYN flood protection (tcp_syncookies)
#
# Enables SYN cookies to defend against SYN flood DoS attacks.
# Required parameter in CIS benchmarks and considered a baseline hardening
# item for any network-facing host.
# ===========================================================================
check_kh_syncookies() {
  hdr "41. TCP SYN flood protection (tcp_syncookies)"

  local val
  val=$(_sysctl_read "net/ipv4/tcp_syncookies")

  case "$val" in
    "1"|"2")
      ok "tcp_syncookies=$val — SYN flood protection enabled (hardened)"
      ;;
    "0")
      _kh_finding "kh_syncookies" "MEDIUM" \
        "tcp_syncookies=0: host vulnerable to TCP SYN flood DoS" \
        "net.ipv4.tcp_syncookies" "0" "1" \
        "TCP SYN cookie generation is disabled. The kernel accepts all SYN packets and allocates connection state for each one, without any defence against flooding." \
        "An attacker can exhaust the host's TCP connection table with a SYN flood from spoofed source addresses, causing denial of service for all TCP services on the node — including the Kubernetes API server, etcd, and container runtime communications. In a Kubernetes context, network-accessible node ports and NodePort services are exposed to this attack without packet filtering." \
        "Low-moderate. Standard SYN flood tools (hping3, scapy) perform this automatically. From within a container with network access, a SYN flood targeting the host's management interfaces is possible if network isolation is insufficient." \
        "Set net.ipv4.tcp_syncookies=1 in /etc/sysctl.d/. This is a mandatory parameter in CIS Benchmark Level 1 and has been default-on in upstream kernels for over a decade."
      ;;
    "UNREADABLE")
      info "tcp_syncookies: not readable"
      ;;
  esac
}

# ===========================================================================
# 42. ICMP redirect and source routing controls
#
# Checks a set of network hardening parameters that prevent the host from
# accepting attacker-influenced routing decisions:
#   - accept_redirects: don't follow ICMP redirects from routers
#   - send_redirects: don't emit ICMP redirects
#   - accept_source_route: don't follow source-routed packets
#   - rp_filter: enforce reverse-path filtering (anti-spoofing)
# ===========================================================================
check_kh_network_routing() {
  hdr "42. Network routing and spoofing controls"

  # accept_redirects — both IPv4 and IPv6
  for proto in "ipv4" "ipv6"; do
    for iface in "all" "default"; do
      local key="net/${proto}/conf/${iface}/accept_redirects"
      local val
      val=$(_sysctl_read "$key")
      [[ "$val" == "UNREADABLE" ]] && continue
      if [[ "$val" != "0" ]]; then
        _kh_finding "kh_${proto}_${iface}_accept_redirects" "MEDIUM" \
          "${proto}/conf/${iface}/accept_redirects=${val}: ICMP redirect acceptance enabled" \
          "net.${proto}.conf.${iface}.accept_redirects" "$val" "0" \
          "The host will accept ICMP redirect messages from routers and update its routing table accordingly. An attacker on the same network segment can send crafted ICMP redirects to redirect traffic through an attacker-controlled gateway." \
          "Man-in-the-middle attack against all traffic originating from the host, including inter-pod communication, API server calls, and external service traffic. Particularly impactful on flat container network overlays where many pods share a subnet." \
          "Moderate. Requires L2 network adjacency or the ability to inject ICMP packets. From within a container sharing the host network namespace (hostNetwork: true), this may be trivially exploitable." \
          "Set net.${proto}.conf.all.accept_redirects=0 and net.${proto}.conf.default.accept_redirects=0 in /etc/sysctl.d/."
      fi
    done
  done

  # send_redirects — IPv4 only
  for iface in "all" "default"; do
    local val
    val=$(_sysctl_read "net/ipv4/conf/${iface}/send_redirects")
    [[ "$val" == "UNREADABLE" ]] && continue
    if [[ "$val" != "0" ]]; then
      _kh_finding "kh_ipv4_${iface}_send_redirects" "MEDIUM" \
        "ipv4/conf/${iface}/send_redirects=${val}: host emitting ICMP redirects" \
        "net.ipv4.conf.${iface}.send_redirects" "$val" "0" \
        "The host will generate and send ICMP redirect messages to clients, informing them of better routes. This behaviour can be abused to redirect traffic from legitimate clients." \
        "An attacker who achieves code execution on the host can leverage send_redirects to poison the routing caches of connected clients, redirecting their traffic through an attacker-controlled host. In shared network segments this affects all pods on the same subnet." \
        "Low standalone. Relevant as a post-exploitation tool to facilitate lateral movement." \
        "Set net.ipv4.conf.all.send_redirects=0 in /etc/sysctl.d/."
    fi
  done

  # accept_source_route
  for proto in "ipv4" "ipv6"; do
    for iface in "all" "default"; do
      local val
      val=$(_sysctl_read "net/${proto}/conf/${iface}/accept_source_route")
      [[ "$val" == "UNREADABLE" ]] && continue
      if [[ "$val" != "0" ]]; then
        _kh_finding "kh_${proto}_${iface}_source_route" "MEDIUM" \
          "${proto}/conf/${iface}/accept_source_route=${val}: source routing accepted" \
          "net.${proto}.conf.${iface}.accept_source_route" "$val" "0" \
          "The host honours IP source routing options in packet headers, allowing senders to specify the exact route their packets take through the network." \
          "Source routing bypasses network-level access controls and firewalls by specifying a path that avoids filtering devices. An attacker can route packets through intermediaries that would normally be unreachable, enabling access to services protected by network topology." \
          "Low standalone. Primarily a pivot and evasion technique in post-exploitation." \
          "Set net.${proto}.conf.all.accept_source_route=0 in /etc/sysctl.d/."
      fi
    done
  done

  # rp_filter (reverse path filtering)
  for iface in "all" "default"; do
    local val
    val=$(_sysctl_read "net/ipv4/conf/${iface}/rp_filter")
    [[ "$val" == "UNREADABLE" ]] && continue
    if [[ "$val" == "0" ]]; then
      _kh_finding "kh_rp_filter_${iface}" "MEDIUM" \
        "ipv4/conf/${iface}/rp_filter=0: reverse path filtering disabled (spoofed source addresses accepted)" \
        "net.ipv4.conf.${iface}.rp_filter" "0" "1" \
        "Reverse path filtering (rp_filter) is disabled. The kernel will accept inbound packets regardless of whether the source address is reachable via the interface the packet arrived on." \
        "Spoofed-source-address attacks are uninhibited. From within a container with raw socket access (CAP_NET_RAW), an attacker can send packets with arbitrary source addresses. This facilitates reflection/amplification DoS attacks, IP address spoofing for access control bypass, and evasion of source-based network logging and intrusion detection." \
        "Low-moderate. Requires CAP_NET_RAW or access to a raw socket. Combined with host network namespace access, this becomes trivial." \
        "Set net.ipv4.conf.all.rp_filter=1 and net.ipv4.conf.default.rp_filter=1 in /etc/sysctl.d/."
    fi
  done

  ok "Network routing control check complete"
}

# ===========================================================================
# 43. IP forwarding
#
# ip_forward=1 turns the host into a router, forwarding packets between
# interfaces. Required for container networking (CNI) but should be scoped
# — containers should not be able to use it for unintended routing.
# Checking both IPv4 and IPv6. Also flags mc_forwarding (multicast).
# ===========================================================================
check_kh_ip_forwarding() {
  hdr "43. IP forwarding status"

  # Note: ip_forward=1 is expected and required on Kubernetes nodes for CNI.
  # We report it as INFO with context rather than a direct finding unless the
  # container also has CAP_NET_ADMIN (already flagged in check 2).
  local v4
  v4=$(_sysctl_read "net/ipv4/ip_forward")
  local v6
  v6=$(_sysctl_read "net/ipv6/conf/all/forwarding")

  if [[ "$v4" == "1" ]]; then
    info "net.ipv4.ip_forward=1 — host is forwarding IPv4 packets (expected on Kubernetes nodes; verify CNI policy enforces pod network isolation)"
    add_finding "kh_ipv4_forwarding_enabled" "INFO" \
      "net.ipv4.ip_forward=1 — IPv4 forwarding enabled on host" \
      "The host kernel is configured to forward IPv4 packets between network interfaces (net.ipv4.ip_forward=1). This is required and expected on Kubernetes worker nodes for CNI overlay networking. However, the presence of IP forwarding means the node will route packets between container and host networks." \
      "If a container has CAP_NET_ADMIN (see check 2) or access to the host network namespace, IP forwarding can be used to route traffic through the host node, bypassing NetworkPolicy controls and enabling man-in-the-middle positioning on the pod network. Even without extra capabilities, overly permissive CNI configuration combined with forwarding can allow containers to reach node-internal services." \
      "Low standalone. Meaningful when combined with CAP_NET_ADMIN or host network namespace access (see checks 2 and 3)." \
      "Verify CNI NetworkPolicy is enforced and that inter-pod traffic is filtered at the CNI level. Ensure iptables/nftables rules on the node restrict unexpected forwarding paths. This parameter should not be changed on Kubernetes nodes."
  fi

  if [[ "$v6" == "1" ]]; then
    info "net.ipv6.conf.all.forwarding=1 — host is forwarding IPv6 packets"
    add_finding "kh_ipv6_forwarding_enabled" "INFO" \
      "net.ipv6.conf.all.forwarding=1 — IPv6 forwarding enabled on host" \
      "IPv6 packet forwarding is enabled on the host. As with IPv4, this is often required for CNI but may allow containers with elevated network capabilities to route IPv6 traffic through the host." \
      "Same class of risk as IPv4 forwarding, but potentially less monitored. IPv6 NetworkPolicy is less consistently deployed than IPv4 policy in Kubernetes environments." \
      "Low standalone. Check whether Kubernetes NetworkPolicy covers IPv6 as well as IPv4 traffic in your CNI implementation." \
      "Audit IPv6 NetworkPolicy enforcement. If IPv6 is not used, consider disabling IPv6 at the node level via net.ipv6.conf.all.disable_ipv6=1."
  fi
}

# ===========================================================================
# 44. Unprivileged user namespace creation (unprivileged_userns_clone)
#
# User namespaces allow unprivileged users to create isolated environments
# with their own UID mappings. Required for rootless containers but
# dramatically expands the kernel attack surface available to unprivileged
# users — the majority of container escape CVEs since 2019 require user
# namespaces.
# ===========================================================================
check_kh_userns() {
  hdr "44. Unprivileged user namespace creation"

  # Kernel parameter name varies by distribution
  local val="UNREADABLE"
  local param_name=""

  # Debian/Ubuntu
  local deb_val
  deb_val=$(_sysctl_read "kernel/unprivileged_userns_clone")
  if [[ "$deb_val" != "UNREADABLE" ]]; then
    val="$deb_val"
    param_name="kernel.unprivileged_userns_clone"
  fi

  # Upstream / RHEL / Fedora (user_namespaces.max_user_namespaces)
  if [[ "$val" == "UNREADABLE" ]]; then
    local ns_max
    ns_max=$(_sysctl_read "user/max_user_namespaces")
    if [[ "$ns_max" != "UNREADABLE" ]]; then
      if [[ "$ns_max" == "0" ]]; then
        ok "user.max_user_namespaces=0 — unprivileged user namespace creation disabled (hardened)"
        set_state USERNS_RESTRICTED "true"
        return
      else
        val="$ns_max"
        param_name="user.max_user_namespaces (non-zero = enabled)"
      fi
    fi
  fi

  if [[ "$val" == "UNREADABLE" ]]; then
    info "unprivileged user namespace status not determinable from this container"
    set_state USERNS_RESTRICTED "unknown"
    return
  fi

  if [[ "$val" == "0" && "$param_name" == "kernel.unprivileged_userns_clone" ]]; then
    ok "unprivileged_userns_clone=0 — unprivileged user namespaces disabled (hardened)"
    set_state USERNS_RESTRICTED "true"
    return
  fi

  if [[ "$val" == "1" || ("$param_name" != "kernel.unprivileged_userns_clone" && "$val" != "0") ]]; then
    set_state USERNS_RESTRICTED "false"
    add_finding "kh_unprivileged_userns" "HIGH" \
      "Unprivileged user namespace creation is enabled — exposes significant kernel attack surface" \
      "Kernel parameter: ${param_name}=${val}. Unprivileged user namespace creation is enabled. Any unprivileged user can call unshare(CLONE_NEWUSER) to create a new user namespace with their own UID mappings, gaining access to capabilities within that namespace and the ability to create further namespaces." \
      "User namespaces dramatically expand the kernel attack surface accessible to unprivileged users. The following attack classes are only possible with user namespace access: (1) The majority of container escape CVEs since 2019, including cgroup release_agent escapes, overlayfs vulnerabilities, and namespace confusion attacks. (2) Copy Fail (CVE-2026-31431) is significantly easier to exploit with user namespace access. (3) Dirty Frag (CVE-2026-43284/CVE-2026-43500) uses standard sockets that are more accessible within user namespaces. (4) eBPF unprivileged access (check 28) is most dangerous when combined with user namespace creation. (5) The runc trilogy (CVE-2025-31133/-52565/-52881, check 26) is exploitable by anyone who can spawn containers — user namespaces make self-hosting containers feasible without root. Google, Red Hat, and Canonical all restrict or disable unprivileged user namespaces in hardened deployments." \
      "High. An unprivileged container user with network access can use user namespaces to access capabilities (CAP_NET_RAW, CAP_NET_BIND_SERVICE) within the namespace, enabling a wide range of subsequent attacks. Many published container escape PoCs begin with an unshare(CLONE_NEWUSER) call." \
      "1) On Debian/Ubuntu: set kernel.unprivileged_userns_clone=0 in /etc/sysctl.d/ if rootless containers are not required. 2) On RHEL/Fedora: set user.max_user_namespaces=0. 3) If rootless containers are required, restrict user namespace creation to specific users/groups via AppArmor or seccomp. 4) Ubuntu 24.04+ (Noble) and Debian 12+ support restricting user namespace creation per-process via AppArmor's 'userns' rule — use this as a middle ground."
    warn "Unprivileged user namespace creation enabled ($param_name=$val) — major kernel attack surface expansion"
  fi
}

# ===========================================================================
# 45. Perf event access (perf_event_paranoid)
#
# Controls access to the perf_event_open(2) syscall, which provides CPU
# performance counters, hardware events, and software events. Low values
# enable side-channel attacks. Also checked: kernel.perf_event_max_sample_rate.
# ===========================================================================
check_kh_perf_event() {
  hdr "45. Perf event access (perf_event_paranoid)"

  local val
  val=$(_sysctl_read "kernel/perf_event_paranoid")

  # Values:
  #  -1 = no restriction (all users, all events, kernel profiling)
  #   0 = allow CPU data but not raw tracepoints for unprivileged
  #   1 = allow CPU data only (default on many distros) — still too permissive
  #   2 = no unprivileged access to perf_event_open
  #   3 = full disabling (custom kernels; Debian ships this with nopatch)
  #  >=3 on some distros blocks even CAP_PERFMON

  case "$val" in
    "UNREADABLE")
      info "perf_event_paranoid: not readable"
      ;;
    "2"|"3"|"4")
      ok "perf_event_paranoid=$val — unprivileged perf access restricted (hardened)"
      ;;
    "1")
      _kh_finding "kh_perf_event_1" "MEDIUM" \
        "perf_event_paranoid=1: CPU performance counters accessible to unprivileged users" \
        "kernel.perf_event_paranoid" "1" "2" \
        "Unprivileged users have access to CPU-level performance counter data. At paranoid=1, unprivileged users can access CPU PMU data (Performance Monitoring Unit), cycle and instruction counts, and cache event statistics." \
        "CPU performance counters enable Spectre-class microarchitectural side-channel attacks, cache timing attacks, and FLUSH+RELOAD primitives that can recover cryptographic key material from co-located processes. In a container environment where multiple workloads share a CPU, this enables cross-container information leakage via hardware-level observations. Tools such as Flush+Reload and Prime+Probe work against perf event access." \
        "Moderate. Requires a workload with knowledge of the target's memory access patterns. Relevant on shared CPU multi-tenant nodes." \
        "Set kernel.perf_event_paranoid=2 (or higher) in /etc/sysctl.d/. Consider also setting kernel.perf_event_max_sample_rate=1 to further limit PMU sample rates."
      ;;
    "0"|"-1")
      _kh_finding "kh_perf_event_permissive" "HIGH" \
        "perf_event_paranoid=${val}: highly permissive perf event access — kernel profiling available to unprivileged users" \
        "kernel.perf_event_paranoid" "$val" "2" \
        "perf_event_paranoid=${val} grants unprivileged users access to kernel profiling data, raw hardware tracepoints, and full PMU event streams. At value -1 specifically, all access restrictions are lifted." \
        "At paranoid=0 or -1, an unprivileged user can: (1) Profile kernel execution paths, exposing kernel code addresses in profiling output (KASLR bypass without reading /proc/kallsyms). (2) Use hardware performance counters for high-precision timing of kernel operations, enabling Spectre variant exploitation without special tooling. (3) On multi-tenant CPU nodes, reconstruct memory access patterns of co-running processes to extract cryptographic material. (4) Certain perf_event_open configurations with raw PEBS events can read arbitrary kernel memory on affected microarchitectures." \
        "High. Unprivileged perf access combined with a Spectre gadget in kernel or another container's code provides a realistic cross-container information exfiltration channel. perf_event_open is the basis of most published Spectre PoC tools." \
        "Set kernel.perf_event_paranoid=2 in /etc/sysctl.d/ immediately. At minimum set to 1 — leaving it at 0 or -1 provides essentially no protection."
      ;;
    *)
      info "perf_event_paranoid=$val (unexpected value)"
      ;;
  esac
}

check_kh_dangerous_modules() {
  hdr "47. Loaded kernel module audit (dangerous/unnecessary modules)"

  # Format: <module_name> <reason> <severity> <cve_if_any>
  # Tab-separated for easy parsing
  local -A MOD_REASON MOD_SEV MOD_CVE MOD_REC

  # ── Active exploitation (in-the-wild as of May 2026) ─────────────────────
  MOD_REASON[algif_aead]="Copy Fail (CVE-2026-31431): AF_ALG AEAD crypto interface — page cache write primitive enabling LPE"
  MOD_SEV[algif_aead]="CRITICAL"; MOD_CVE[algif_aead]="CVE-2026-31431"
  MOD_REC[algif_aead]="rmmod algif_aead; echo 'install algif_aead /bin/false' > /etc/modprobe.d/copyfail.conf. On RHEL 9 with built-in algif_aead, use initcall_blacklist=algif_aead_init boot parameter."

  MOD_REASON[esp4]="Dirty Frag (CVE-2026-43284): IPsec ESP/IPv4 in-place decryption page cache write — active LPE exploit"
  MOD_SEV[esp4]="CRITICAL"; MOD_CVE[esp4]="CVE-2026-43284"
  MOD_REC[esp4]="rmmod esp4; echo 'install esp4 /bin/false' > /etc/modprobe.d/dirtyfrag.conf. WARNING: breaks IPsec if in use."

  MOD_REASON[esp6]="Dirty Frag (CVE-2026-43284): IPsec ESP/IPv6 in-place decryption page cache write — active LPE exploit"
  MOD_SEV[esp6]="CRITICAL"; MOD_CVE[esp6]="CVE-2026-43284"
  MOD_REC[esp6]="rmmod esp6; add 'install esp6 /bin/false' to /etc/modprobe.d/dirtyfrag.conf. WARNING: breaks IPv6 IPsec if in use."

  MOD_REASON[rxrpc]="Dirty Frag (CVE-2026-43500): RxRPC in-place decryption page cache write — active LPE exploit, currently unpatched on most distros"
  MOD_SEV[rxrpc]="CRITICAL"; MOD_CVE[rxrpc]="CVE-2026-43500"
  MOD_REC[rxrpc]="rmmod rxrpc; echo 'install rxrpc /bin/false' > /etc/modprobe.d/dirtyfrag.conf. NOTE: breaks AFS filesystem client if in use."

  # ── High-risk attack surface — frequently targeted ────────────────────────
  MOD_REASON[nf_conntrack_netlink]="Provides a Netlink interface for querying and modifying connection tracking state; exploited in multiple container network escape scenarios"
  MOD_SEV[nf_conntrack_netlink]="HIGH"; MOD_CVE[nf_conntrack_netlink]=""
  MOD_REC[nf_conntrack_netlink]="Blacklist if not required for NAT/firewall functionality: 'install nf_conntrack_netlink /bin/false'."

  MOD_REASON[binfmt_misc]="Registers additional binary format interpreters via a filesystem interface; if writable from a container, allows registering a handler that runs as root on the host when a container binary is executed"
  MOD_SEV[binfmt_misc]="HIGH"; MOD_CVE[binfmt_misc]=""
  MOD_REC[binfmt_misc]="Ensure /proc/sys/fs/binfmt_misc is mounted read-only or not at all in container contexts."

  MOD_REASON[udf]="UDF filesystem driver — historically vulnerable (multiple CVEs) and rarely needed; mounting UDF images from untrusted sources has caused kernel panics and LPE"
  MOD_SEV[udf]="MEDIUM"; MOD_CVE[udf]=""
  MOD_REC[udf]="Blacklist if UDF filesystems are not used: 'install udf /bin/false'."

  MOD_REASON[cifs]="CIFS/SMB client — wide attack surface, multiple historical CVEs (CVE-2022-0168, CVE-2023-38432), rarely legitimate in container workloads"
  MOD_SEV[cifs]="MEDIUM"; MOD_CVE[cifs]="CVE-2022-0168,CVE-2023-38432"
  MOD_REC[cifs]="Blacklist if SMB mounts are not required: 'install cifs /bin/false'."

  MOD_REASON[ksmbd]="In-kernel SMB3 server (ksmbd, since 5.15) — unauthenticated remote kernel RCE history (CVE-2022-47939 SMB2_TREE_DISCONNECT UAF, ZDI 10.0); large in-kernel network attack surface on port 445; almost never legitimate in container workloads. Prefer userspace Samba."
  MOD_SEV[ksmbd]="HIGH"; MOD_CVE[ksmbd]="CVE-2022-47939"
  MOD_REC[ksmbd]="Unload and blacklist unless an in-kernel SMB server is genuinely required: 'rmmod ksmbd 2>/dev/null; echo install ksmbd /bin/false > /etc/modprobe.d/ksmbd.conf'. Patch kernel to >= 5.15.61 / 5.19.2 for CVE-2022-47939. Restrict TCP/445 exposure."

  MOD_REASON[nfs]="NFS client — attack surface for server-side-confusion attacks; compromised NFS server can exploit NFS client bugs in the kernel"
  MOD_SEV[nfs]="MEDIUM"; MOD_CVE[nfs]=""
  MOD_REC[nfs]="Blacklist if NFS is not used: 'install nfs /bin/false'."

  MOD_REASON[bluetooth]="Bluetooth subsystem — large attack surface (BlueFrag, BIAS, KNOB class attacks); almost never legitimate in server/container workloads"
  MOD_SEV[bluetooth]="MEDIUM"; MOD_CVE[bluetooth]=""
  MOD_REC[bluetooth]="Blacklist: 'install bluetooth /bin/false; install btusb /bin/false'. Server workloads have no legitimate use for Bluetooth."

  MOD_REASON[dccp]="Datagram Congestion Control Protocol — no practical production use; multiple historical kernel LPE CVEs (CVE-2017-8824, CVE-2017-6074); not needed in any container workload"
  MOD_SEV[dccp]="MEDIUM"; MOD_CVE[dccp]="CVE-2017-8824,CVE-2017-6074"
  MOD_REC[dccp]="Blacklist: 'install dccp /bin/false'."

  MOD_REASON[sctp]="Stream Control Transmission Protocol — limited production use; multiple kernel CVEs (CVE-2021-3772, CVE-2022-0322); expands socket attack surface"
  MOD_SEV[sctp]="MEDIUM"; MOD_CVE[sctp]="CVE-2021-3772,CVE-2022-0322"
  MOD_REC[sctp]="Blacklist if SCTP is not used: 'install sctp /bin/false'. Verify no workloads depend on SCTP before blacklisting."

  MOD_REASON[rds]="Reliable Datagram Sockets — kernel subsystem with numerous historical vulnerabilities (CVE-2010-3904 and others); no common production use"
  MOD_SEV[rds]="MEDIUM"; MOD_CVE[rds]=""
  MOD_REC[rds]="Blacklist: 'install rds /bin/false'."

  MOD_REASON[rds_tcp]="RDS-over-TCP transport — second gate of PinTheft (CVE-2026-43494): the RDS zerocopy pin-reference bug is reached via rds/rds_tcp and chained with io_uring to overwrite the page cache. Cross-reference the io_uring reachability probe (check 48)."
  MOD_SEV[rds_tcp]="HIGH"; MOD_CVE[rds_tcp]="CVE-2026-43494"
  MOD_REC[rds_tcp]="Blacklist both RDS modules: printf 'install rds /bin/false\ninstall rds_tcp /bin/false\n' > /etc/modprobe.d/pintheft.conf; rmmod rds_tcp rds 2>/dev/null. Either this or disabling io_uring (kernel.io_uring_disabled=2) breaks the documented exploit chain."

  MOD_REASON[vsock]="Virtio/VM sockets core (AF_VSOCK) — host-guest socket transport; 'Attack of the Vsock' (CVE-2025-21756) is a use-after-free in this subsystem giving local privilege escalation. Rarely needed inside application containers."
  MOD_SEV[vsock]="HIGH"; MOD_CVE[vsock]="CVE-2025-21756"
  MOD_REC[vsock]="Blacklist if AF_VSOCK is not required (it usually is not in containers): 'install vsock /bin/false'. Patch the kernel for CVE-2025-21756."

  MOD_REASON[vmw_vsock_virtio_transport]="Virtio transport for AF_VSOCK — loads alongside vsock and exposes the same 'Attack of the Vsock' (CVE-2025-21756) UAF attack surface."
  MOD_SEV[vmw_vsock_virtio_transport]="HIGH"; MOD_CVE[vmw_vsock_virtio_transport]="CVE-2025-21756"
  MOD_REC[vmw_vsock_virtio_transport]="Blacklist with the rest of the vsock stack if AF_VSOCK is not required: 'install vmw_vsock_virtio_transport /bin/false'. Patch the kernel for CVE-2025-21756."

  MOD_REASON[atm]="Asynchronous Transfer Mode — legacy networking protocol; multiple historical kernel vulnerabilities; no production use in modern deployments"
  MOD_SEV[atm]="MEDIUM"; MOD_CVE[atm]=""
  MOD_REC[atm]="Blacklist: 'install atm /bin/false'."

  MOD_REASON[n_hdlc]="HDLC line discipline — niche serial protocol with exploitable history (CVE-2017-2636); unnecessary in container environments"
  MOD_SEV[n_hdlc]="MEDIUM"; MOD_CVE[n_hdlc]="CVE-2017-2636"
  MOD_REC[n_hdlc]="Blacklist: 'install n_hdlc /bin/false'."

  MOD_REASON[tipc]="Transparent IPC — cluster communications protocol with multiple kernel CVEs (CVE-2022-0435, CVE-2021-43267); rarely used in container deployments"
  MOD_SEV[tipc]="MEDIUM"; MOD_CVE[tipc]="CVE-2022-0435,CVE-2021-43267"
  MOD_REC[tipc]="Blacklist if TIPC is not used: 'install tipc /bin/false'."

  MOD_REASON[firewire_core]="FireWire (IEEE 1394) subsystem — DMA-capable bus; FireWire DMA allows direct physical memory read/write from the bus; no server use case"
  MOD_SEV[firewire_core]="HIGH"; MOD_CVE[firewire_core]=""
  MOD_REC[firewire_core]="Blacklist: 'install firewire_core /bin/false'. FireWire DMA is a physical-access attack vector but kernel driver vulnerabilities extend the risk."

  # ── Information on loaded vs affected ─────────────────────────────────────
  local any_dangerous=false
  local -A loaded_dangerous

  if [[ ! -r /proc/modules ]]; then
    info "/proc/modules not readable — skipping module audit"
    return
  fi

  while IFS=" " read -r modname _rest; do
    [[ -v MOD_REASON[$modname] ]] || continue
    loaded_dangerous[$modname]=true
    any_dangerous=true
  done < /proc/modules

  if [[ "$any_dangerous" == false ]]; then
    ok "No known-dangerous kernel modules detected in /proc/modules"
    return
  fi

  # Emit individual findings, critical/active-exploit modules first
  for pass in CRITICAL HIGH MEDIUM; do
    for modname in "${!loaded_dangerous[@]}"; do
      [[ "${MOD_SEV[$modname]}" != "$pass" ]] && continue
      local cve_str="${MOD_CVE[$modname]:-none}"
      local title_prefix=""
      [[ -n "${MOD_CVE[$modname]}" ]] && title_prefix="[${MOD_CVE[$modname]}] "

      case "$pass" in
        CRITICAL) crit "Dangerous module loaded: ${modname} (CVE: ${cve_str})" ;;
        HIGH|MEDIUM) warn "Dangerous module loaded: ${modname} (CVE: ${cve_str:-N/A})" ;;
      esac

      add_finding "kh_mod_${modname}" "$pass" \
        "${title_prefix}Dangerous kernel module loaded: ${modname}" \
        "Kernel module '${modname}' is currently loaded (visible in /proc/modules). Reason: ${MOD_REASON[$modname]}. Associated CVE(s): ${cve_str:-none documented in this check — see NVD for history}." \
        "Module-specific attack surface is active and exploitable. See the reason field above. For modules with active ITW CVEs (algif_aead, esp4, esp6, rxrpc), the host is exposed to current in-the-wild exploits providing local privilege escalation and container escape." \
        "Module is already loaded — no auto-load trigger needed. Exploit primitives (sockets, syscalls) are immediately accessible. Attack complexity depends on the specific module — see reasons above." \
        "${MOD_REC[$modname]:-Blacklist this module in /etc/modprobe.d/ and unload it with rmmod if not operationally required. Verify no workloads depend on it before proceeding.}"
    done
  done
}

# ===========================================================================
# CHECK FUNCTIONS  —  Checks 48-51 (gap-analysis behavioural probes, 2026-06)
#
# These checks were added to close coverage gaps identified by
# cve_monitor.py --gap-analysis. Each is a READ-ONLY / non-destructive probe:
# it tests reachability of a subsystem (syscall/socket/socket-file presence)
# without attempting to trigger any vulnerability. They complement the
# config-driven CVE engine, which handles version/module/socket detection.
# ===========================================================================

# ---------------------------------------------------------------------------
# Check 48 — io_uring exposure (CVE-2026-43121 zcrx OOB and io_uring CVE class)
# Read-only reachability probe: is io_uring_setup(2) callable from here, and
# is io_uring administratively restricted (kernel.io_uring_disabled)? Does NOT
# create rings beyond a minimal setup that is immediately closed, and never
# touches zcrx. io_uring is a recurring LPE/escape attack surface; many
# hardened container profiles disable it entirely.
# ---------------------------------------------------------------------------
check_io_uring_exposure() {
  hdr "48. io_uring exposure (CVE-2026-43121 zcrx and io_uring LPE class)"

  # Administrative restriction state (Linux >= 6.6 exposes this sysctl)
  local disabled_val="unset"
  if [[ -r /proc/sys/kernel/io_uring_disabled ]]; then
    disabled_val=$(cat /proc/sys/kernel/io_uring_disabled 2>/dev/null || echo "unset")
  fi

  # Reachability: try io_uring_setup(2). entries=1, params struct zeroed.
  # Return code convention from the probe:
  #   0 = ring created (io_uring reachable) — closed immediately
  #   1 = blocked (EPERM/EACCES/ENOSYS/EOPNOTSUPP) — not reachable
  #   2 = python3 unavailable (cannot test)
  local reach="unknown"
  if command -v python3 &>/dev/null; then
    if python3 -c "
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
# struct io_uring_params is 120 bytes on current kernels; zeroed is fine for probe.
buf = ctypes.create_string_buffer(120)
NR = 425  # __NR_io_uring_setup on x86_64/arm64 (common value)
fd = libc.syscall(NR, 1, ctypes.byref(buf))
err = ctypes.get_errno()
if fd >= 0:
    os.close(fd)
    sys.exit(0)         # reachable
# EPERM(1) EACCES(13) ENOSYS(38) EOPNOTSUPP(95) -> not reachable / disabled
sys.exit(1)
" 2>/dev/null; then
      reach="reachable"
    else
      local rc=$?
      [[ $rc -eq 2 ]] && reach="untestable" || reach="blocked"
    fi
  else
    reach="untestable (no python3)"
  fi

  if [[ "$reach" == "reachable" ]]; then
    local sev="HIGH"
    # If admin has set io_uring_disabled to a restrictive value but the ring
    # still opened, that is itself noteworthy; otherwise standard HIGH.
    warn "io_uring is reachable from this container (io_uring_disabled=${disabled_val})"
    add_finding "io_uring_exposure" "$sev" \
      "io_uring is reachable from this container (attack surface for CVE-2026-43121 and the io_uring LPE class)" \
      "io_uring_setup(2) succeeded from within this context, so the io_uring interface is reachable by unprivileged code here. kernel.io_uring_disabled=${disabled_val} (0=enabled for all, 1=disabled for unprivileged, 2=disabled for all; 'unset' means the sysctl is absent on this kernel). io_uring has a long history of kernel LPE and container-escape primitives; the most recent in this database is CVE-2026-43121 (zcrx freelist out-of-bounds write, fixed in stable 6.18.16)." \
      "io_uring reachability is a prerequisite for io_uring-based exploits. On an unpatched kernel, a reachable io_uring (and, for CVE-2026-43121 specifically, reachable zcrx zero-copy receive on an SMP host) can be leveraged for out-of-bounds kernel writes and privilege escalation. Even patched, io_uring substantially enlarges the unprivileged-reachable kernel attack surface." \
      "Reachability only — this probe does NOT attempt exploitation and does not confirm an unpatched kernel. Combine with the CVE engine's kernel-version result for CVE-2026-43121 to assess actual exploitability." \
      "1) If workloads do not require io_uring, disable it for unprivileged tasks: set kernel.io_uring_disabled=2 (all) or =1 (unprivileged) via /etc/sysctl.d/. 2) Alternatively block io_uring_setup(2), io_uring_enter(2), and io_uring_register(2) in the container seccomp profile (the RuntimeDefault profile blocks io_uring on recent runtimes). 3) Patch the kernel to >= 6.18.16 (or your distro backport) for CVE-2026-43121. 4) Disable zero-copy receive (zcrx) reachability where not needed."
  elif [[ "$reach" == "blocked" ]]; then
    ok "io_uring not reachable (blocked by seccomp/sysctl; io_uring_disabled=${disabled_val})"
  else
    info "io_uring reachability ${reach} (io_uring_disabled=${disabled_val})"
  fi
}

# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Shared kTLS probe (used by checks 49 and 77) — side-effect free
# ---------------------------------------------------------------------------
# Result in KTLS_PROBE: reachable | blocked | absent | skipped | untestable
#   reachable  setsockopt(TCP_ULP,"tls") reached the tls ULP. On a socket that
#              is not connected the kernel answers ENOTCONN from tls_init() —
#              that IS reachability (the ULP exists and was dispatched to).
#   blocked    EPERM/EACCES: seccomp/LSM denied it (a mitigation).
#   absent     ENOENT/EOPNOTSUPP: the tls ULP is not registered right now.
#   skipped    not probed, to avoid side effects (see below).
# Side-effect rule: if tls is NOT already loaded and this process holds
# CAP_NET_ADMIN, the kernel may auto-load the tls module on the probe
# (__tcp_ulp_find_autoload), which would itself create Dirty-Wrap exposure
# host-wide. In that case the probe is skipped and the result inferred.
KTLS_PROBE="" KTLS_PROBE_DETAIL="" KTLS_MODSTATE="" KTLS_NETADMIN=""
_ktls_probe() {
  [[ -n "$KTLS_PROBE" ]] && return 0
  # Module state: loaded (in /proc/modules) | builtin (/sys/module/tls without
  # a /proc/modules entry) | not-loaded | unknown
  # (CEA_PROC_MODULES / CEA_SYS_MODULE exist only so the test suite can
  #  simulate module states; they default to the real kernel interfaces.)
  local pm="${CEA_PROC_MODULES:-/proc/modules}" sm="${CEA_SYS_MODULE:-/sys/module}"
  if [[ -r "$pm" ]]; then
    if grep -qw '^tls' "$pm" 2>/dev/null; then KTLS_MODSTATE="loaded"
    elif [[ -d "$sm/tls" ]]; then KTLS_MODSTATE="builtin"
    else KTLS_MODSTATE="not-loaded"; fi
  elif [[ -d "$sm/tls" ]]; then KTLS_MODSTATE="builtin"
  else KTLS_MODSTATE="unavailable"; fi   # no loadable-module support (no /proc/modules) and not built in
  # CAP_NET_ADMIN (bit 12) in the effective set
  local capeff; capeff="$(awk '/^CapEff:/{print $2}' /proc/self/status 2>/dev/null)"
  KTLS_NETADMIN="unknown"
  [[ -n "$capeff" ]] && { (( (16#$capeff >> 12) & 1 )) && KTLS_NETADMIN="yes" || KTLS_NETADMIN="no"; }

  if [[ "$KTLS_MODSTATE" == not-loaded && "$KTLS_NETADMIN" != no ]]; then
    KTLS_PROBE="skipped"; KTLS_PROBE_DETAIL="not probed: tls not loaded and CAP_NET_ADMIN=${KTLS_NETADMIN} (probe could auto-load the module)"
    return 0
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    KTLS_PROBE="untestable"; KTLS_PROBE_DETAIL="python3 unavailable"; return 0
  fi
  local out
  out="$(python3 -I - <<'PY' 2>/dev/null
import socket
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 0)
except OSError as e:
    print("nosock:%d" % (e.errno or 0)); raise SystemExit
try:
    s.setsockopt(socket.IPPROTO_TCP, 31, b"tls")   # TCP_ULP; socket never connected
    print("ok:0")
except OSError as e:
    print("err:%d" % (e.errno or 0))
finally:
    s.close()
PY
)"
  case "$out" in
    ok:0|err:107) KTLS_PROBE="reachable" ;;          # ENOTCONN = tls ULP dispatched
    err:1|err:13) KTLS_PROBE="blocked" ;;            # EPERM / EACCES (seccomp / LSM)
    err:2|err:95) KTLS_PROBE="absent" ;;             # ENOENT / EOPNOTSUPP
    *)            KTLS_PROBE="untestable" ;;
  esac
  KTLS_PROBE_DETAIL="setsockopt(TCP_ULP,\"tls\") on an unconnected socket -> ${out:-no result}"
  return 0
}


# ---------------------------------------------------------------------------
# Check 49 — kTLS / sockmap ULP exposure
# Gap analysis: KTLS+sockmap "Reverse Order" UAF and tls_sk_proto_close() ULP
# UAF (oss-security 2026-05/06). Read-only probe: can we attach the "tls" ULP
# to a TCP socket here (setsockopt(TCP_ULP,"tls"))? The kTLS ULP code path is
# the precondition for these UAF classes. The probe attaches the ULP to a
# freshly created, never-connected socket and closes it immediately; it does
# NOT drive the close-ordering race.
# ---------------------------------------------------------------------------
check_ktls_ulp_exposure() {
  hdr "49. kTLS / sockmap ULP exposure (TLS ULP use-after-free class)"

  # v4.8.10: shared side-effect-free probe. The previous inline probe counted
  # ENOTCONN (the answer a LOADED tls ULP gives on an unconnected socket) as
  # "blocked" — a false negative on exactly the hosts that load tls at boot —
  # and could auto-load the tls module when run with CAP_NET_ADMIN.
  _ktls_probe
  local reach tls_loaded="no"
  case "$KTLS_PROBE" in
    reachable) reach="reachable" ;;
    blocked|absent) reach="blocked" ;;
    skipped) reach="untestable (${KTLS_PROBE_DETAIL})" ;;
    *) reach="untestable (${KTLS_PROBE_DETAIL})" ;;
  esac
  [[ "$KTLS_MODSTATE" == loaded || "$KTLS_MODSTATE" == builtin ]] && tls_loaded="yes (${KTLS_MODSTATE})"

  if [[ "$reach" == "reachable" ]]; then
    warn "kTLS ULP is attachable from this container (tls module loaded=${tls_loaded})"
    add_finding "ktls_ulp_exposure" "MEDIUM" \
      "kTLS / sockmap ULP (\"tls\") is attachable to sockets from this container" \
      "setsockopt(TCP_ULP, \"tls\") reached the tls ULP (success, or ENOTCONN on the unconnected probe socket), so the kernel TLS upper-layer-protocol code is reachable from this context. tls module currently loaded: ${tls_loaded}. The kTLS/sockmap ULP machinery is the precondition for the recently reported use-after-free classes: the KTLS+sockmap 'Reverse Order' UAF/data-corruption issue and the tls_sk_proto_close() ULP UAF (oss-security, 2026-05/06), neither of which had a CVE assigned at the time of the gap analysis." \
      "kTLS ULP reachability is the attack surface for these socket-close-ordering use-after-free bugs, which can lead to kernel memory corruption and potential local privilege escalation. This probe confirms reachability only, not the presence of an unpatched bug." \
      "Reachability only — no exploitation attempted and no kernel version assertion made. Track the upstream fixes for the kTLS/sockmap UAF reports and re-assess once CVEs and fixed versions are published." \
      "1) If workloads do not use in-kernel TLS offload, block the ULP attach path: deny setsockopt(TCP_ULP) for 'tls'/'espintcp' via seccomp/LSM, or blacklist the 'tls' module ('install tls /bin/false') where it is not auto-required. 2) Keep the kernel current and watch for the kTLS/sockmap UAF fixes. 3) Restrict unprivileged user-namespace creation (check 44), which is commonly the route to reaching these socket primitives."
  elif [[ "$reach" == "blocked" ]]; then
    ok "kTLS ULP not attachable (blocked or tls ULP unavailable; tls module loaded=${tls_loaded})"
  else
    info "kTLS ULP reachability ${reach} (tls module loaded=${tls_loaded})"
  fi
}

# ---------------------------------------------------------------------------
# Check 50 — Kata Containers agent socket exposure (CVE-2026-41326)
# Gap analysis: Kata CopyFile policy subversion via symlinks. The behavioural
# signal reachable from inside a workload is the presence/accessibility of the
# kata-agent communication socket and the shared-directory mount the CopyFile
# symlink trick abuses. READ-ONLY: stat/listing only; nothing is written.
# ---------------------------------------------------------------------------
check_kata_agent_socket() {
  hdr "50. Kata Containers agent socket exposure (CVE-2026-41326 CopyFile)"

  local found=false

  # Known kata-agent / shared-dir artifacts. We only stat/list (read-only).
  local agent_sockets=(
    /run/kata-containers/agent.sock
    /run/vc/sbs/*/console.sock
    /run/kata/containers/agent.sock
  )
  local shared_dirs=(
    /run/kata-containers/shared/containers
    /run/kata-containers/shared
  )

  local sock
  for sock in "${agent_sockets[@]}"; do
    # Expand globs; skip if no match
    [[ -e "$sock" ]] || continue
    found=true
    warn "Kata agent-related socket present: $sock"
    add_finding "kata_agent_socket_${sock//\//_}" "HIGH" \
      "Kata Containers agent socket reachable: $sock" \
      "A kata-agent / Kata runtime socket is present and visible from this context ($sock). The kata-agent CopyFile API (CVE-2026-41326, Kata 3.4.0–3.28.0) validates only the destination path of a write and ignores file type/payload, allowing a host-side actor with access to the agent socket to create a symlink in an allowed directory and then write through it to overwrite an arbitrary guest file." \
      "If the agent is pre-3.29.0, an untrusted host (the threat model for Confidential VMs) can subvert guest image integrity — overwriting guest binaries, injecting code, or exfiltrating data — defeating the CVM isolation guarantee. Visibility of the agent socket from a workload context is itself an isolation concern." \
      "Detection is artifact-presence based; this probe does not exercise CopyFile or write anything. Confirm the Kata version to determine whether CVE-2026-41326 applies (fixed in 3.29.0)." \
      "1) Upgrade Kata Containers to >= 3.29.0. 2) Ensure the kata-agent ttrpc/gRPC socket is reachable only by the trusted shim, never by workload code. 3) Apply a kata-agent policy that validates symlink targets and rejects CopyFile writes whose resolved path escapes the permitted directory. 4) Treat any pre-3.29.0 agent as integrity-compromised in CVM deployments."
  done

  local d
  for d in "${shared_dirs[@]}"; do
    [[ -d "$d" ]] || continue
    local writable="read-only"
    [[ -w "$d" ]] && writable="WRITABLE"
    found=true
    local sev="MEDIUM"
    [[ "$writable" == "WRITABLE" ]] && sev="HIGH"
    warn "Kata shared directory present ($writable): $d"
    add_finding "kata_shared_dir_${d//\//_}" "$sev" \
      "Kata Containers shared directory present ($writable): $d" \
      "The Kata shared-containers directory ($d, $writable) is the location the CVE-2026-41326 CopyFile symlink subversion abuses: an attacker creates a symlink here (an 'allowed' path) that points outside the directory, then writes through it. Its presence/writability from this context is the observable precondition." \
      "On a vulnerable kata-agent (3.4.0–3.28.0), a writable shared directory enables the symlink-then-write primitive to overwrite arbitrary guest files. Even read-only visibility indicates Kata shared-fs plumbing is exposed to this context." \
      "Artifact presence/writability only; no write performed by this probe." \
      "Upgrade Kata to >= 3.29.0; restrict access to the shared directory and the agent socket; enforce a symlink-target-validating agent policy."
  done

  [[ "$found" == false ]] && ok "No Kata Containers agent socket or shared directory detected"
}

# ---------------------------------------------------------------------------
# Check 51 — KVM/arm64 vGIC-ITS guest-to-host exposure (CVE-2026-46316 ITScape)
# Gap analysis: first public KVM/arm64 guest-to-host escape. The meaningful
# signal differs by vantage point:
#   - On the HOST: is this an arm64 KVM host (/dev/kvm present, arch aarch64)?
#   - In a GUEST: are we an arm64 VM with a vGIC-ITS interrupt controller
#     (the exploitable in-kernel emulation) present?
# READ-ONLY: arch detection + presence of /dev/kvm, /proc/device-tree, and
# GICv3/ITS sysfs/devicetree nodes. No KVM ioctls are issued.
# ---------------------------------------------------------------------------
check_kvm_arm64_vgic_its() {
  hdr "51. KVM/arm64 vGIC-ITS guest-to-host exposure (CVE-2026-46316 ITScape)"

  local arch
  arch=$(uname -m 2>/dev/null || echo "unknown")

  if [[ "$arch" != "aarch64" && "$arch" != "arm64" ]]; then
    ok "Host architecture is ${arch} — CVE-2026-46316 (arm64-only) not applicable"
    return
  fi

  # We are on arm64. Distinguish host-KVM vs guest vantage points.
  local kvm_dev=false
  [[ -e /dev/kvm ]] && kvm_dev=true

  # GICv3 ITS presence signals (devicetree or sysfs). Read-only listing.
  local its_dt=false its_irqchip=false
  if compgen -G "/proc/device-tree/*/*its*" >/dev/null 2>&1 || \
     compgen -G "/sys/firmware/devicetree/base/*/*its*" >/dev/null 2>&1; then
    its_dt=true
  fi
  if grep -qi 'its\|gic' /sys/kernel/irq/*/* 2>/dev/null; then
    its_irqchip=true
  fi

  if [[ "$kvm_dev" == true ]]; then
    warn "arm64 KVM host indicators present (/dev/kvm accessible)"
    add_finding "kvm_arm64_itscape_host" "HIGH" \
      "arm64 KVM host — exposed to CVE-2026-46316 (ITScape) if running untrusted guests" \
      "This is an arm64 (${arch}) system with /dev/kvm accessible from this context, indicating an arm64 KVM host (or a context with KVM access). CVE-2026-46316 (ITScape) is a use-after-free in the arm64 KVM vGIC-ITS emulation (vgic_its_invalidate_cache double-put) that lets a malicious GUEST escape to the HOST with kernel privileges. GICv3/ITS devicetree node seen: ${its_dt}; ITS/GIC irq sysfs signal: ${its_irqchip}." \
      "On an unpatched arm64 KVM host running untrusted guests (e.g. multi-tenant arm64 cloud, or VM-isolated container runtimes such as Kata on arm64), a compromised guest can corrupt host kernel memory and execute code at host kernel privilege — a full guest-to-host escape. /dev/kvm being reachable from a container context is itself a serious exposure." \
      "This probe detects platform exposure (arm64 + KVM), not an unpatched kernel; combine with the CVE engine's kernel-version result for CVE-2026-46316. Public PoC exists; exploitation needs guest EL1 (root), normally held by a tenant in their own VM." \
      "1) Patch the host kernel to include mainline commit 13031fb6b835 (and CVE-2026-46317 / follow-ups); on Rocky/RLC use the patched 9.6/9/10 kernels. 2) There is no drop-in software mitigation — until patched, restrict arm64 KVM hosts to trusted guests/tenants. 3) Do NOT expose /dev/kvm to application containers; remove the device mount. 4) Prioritise multi-tenant arm64 virtualization hosts for patching."
  elif [[ "$its_dt" == true || "$its_irqchip" == true ]]; then
    info "arm64 guest with GICv3/ITS interrupt controller present (ITScape guest-side relevance)"
    add_finding "kvm_arm64_itscape_guest" "INFO" \
      "arm64 guest with vGIC-ITS present — ITScape (CVE-2026-46316) is a host-kernel bug reachable from arm64 guests" \
      "This arm64 (${arch}) context exposes a GICv3/ITS interrupt controller (devicetree node: ${its_dt}; irq sysfs: ${its_irqchip}) but /dev/kvm is not accessible here, consistent with running inside an arm64 guest. CVE-2026-46316 (ITScape) is exploited FROM an arm64 guest against the host KVM vGIC-ITS emulation." \
      "If this guest runs on an unpatched arm64 KVM host, the vGIC-ITS UAF could be used to escape to the host. The exposure is a property of the underlying host kernel, which cannot be confirmed from inside the guest." \
      "Informational from the guest vantage point — the fix must be applied on the host." \
      "Confirm with the infrastructure/cloud provider that the arm64 KVM host kernel includes the ITScape fix (mainline commit 13031fb6b835). Avoid running sensitive workloads on unpatched multi-tenant arm64 hosts."
  else
    ok "arm64 system without KVM-host or vGIC-ITS indicators detected for CVE-2026-46316"
  fi
}

# ---------------------------------------------------------------------------
# tmpcopyup symlink races — runc CVE-2026-151720 / crun CVE-2026-133553
# (part of check 52; read-only)
# ---------------------------------------------------------------------------
# Both bugs need: (1) a container started with a tmpfs mounted 'tmpcopyup',
# (2) an attacker in ANOTHER container who can write to the directory that
# holds that mountpoint (e.g. a shared volume), (3) a won race. Docker,
# containerd (incl. Kubernetes), nerdctl and BuildKit never use tmpcopyup;
# Podman uses it by default for --tmpfs/--read-only; CRI-O for systemd
# containers and read_only=true. So the container MANAGER is the main
# mitigating factor, followed by writable shared volumes and userns remap.

# _container_manager — docker | containerd | cri-o | podman | unknown
_container_manager() {
  # (CEA_CGROUP_FILE exists only so the test suite can simulate managers.)
  local cg; cg="$(cat ${CEA_CGROUP_FILE:-/proc/self/cgroup /proc/1/cgroup} 2>/dev/null)"
  if   [[ "$cg" == *crio-* || "$cg" == *crio/* ]]; then echo cri-o
  elif [[ "$cg" == *libpod* || -e /run/.containerenv || "${container:-}" == podman ]]; then echo podman
  elif [[ "$cg" == *cri-containerd* ]]; then echo containerd
  elif [[ "$cg" == *docker* || -e /.dockerenv ]]; then echo docker
  elif [[ "$cg" == *containerd* ]]; then echo containerd
  else echo unknown; fi
}

# _writable_volume_mounts — space-separated mount points that look like
# writable volumes (not the rootfs, pseudo-filesystems, or runtime-injected
# single files such as /etc/hosts).
_writable_volume_mounts() {
  awk '{
    mp=$5; opts=$6; fs="";
    for (i=7;i<=NF;i++) if ($i=="-") { fs=$(i+1); break }
    if (mp=="/" ) next
    if (fs ~ /^(proc|sysfs|devpts|mqueue|cgroup2?|tmpfs|devtmpfs|securityfs|debugfs|tracefs|bpf|fusectl|pstore|configfs|hugetlbfs|overlay|nsfs|autofs|binfmt_misc|fuse.*)$/) next
    if (mp ~ /^\/(proc|sys|dev)(\/|$)/) next
    if (mp ~ /^\/etc\/(hosts|hostname|resolv\.conf)$/ || mp ~ /termination-log$/ || mp ~ /secrets\/kubernetes\.io/) next
    if (("," opts ",") ~ /,rw,/) printf "%s ", mp
  }' "${CEA_MOUNTINFO:-/proc/self/mountinfo}" 2>/dev/null
}

_assess_tmpcopyup_cves() {
  local runc_ver="$1" runc_bin="$2" mgr crun_bin="" crun_ver="" vols rootless roro tmpfs_list p
  mgr="$(_container_manager)"
  vols="$(_writable_volume_mounts)"; vols="${vols% }"
  rootless="$(_runtime_rootless_state)"
  roro="no"; [[ ",$(awk '$5=="/"{print $6; exit}' "${CEA_MOUNTINFO:-/proc/self/mountinfo}" 2>/dev/null)," == *",ro,"* ]] && roro="yes"
  tmpfs_list="$(awk '{for(i=7;i<=NF;i++) if($i=="-"){ if($(i+1)=="tmpfs" && $5 !~ /^\/(dev|sys|proc)(\/|$)/ && $5 !~ /secrets/) printf "%s ", $5; break}}' "${CEA_MOUNTINFO:-/proc/self/mountinfo}" 2>/dev/null)"
  for p in /usr/bin/crun /usr/local/bin/crun /usr/sbin/crun /host/usr/bin/crun /host/usr/local/bin/crun; do
    [[ -x "$p" ]] || continue
    crun_ver="$("$p" --version 2>/dev/null | grep -oiE 'crun version [0-9]+\.[0-9]+(\.[0-9]+)?' | head -1 | awk '{print $3}')"
    [[ -n "$crun_ver" ]] && { crun_bin="$p"; break; }
  done
  set_state CVE_OWNER_CVE-2026-151720 "check 52"
  set_state CVE_OWNER_CVE-2026-133553 "check 52"
  set_state CONTAINER_MANAGER "$mgr"

  local ctx="manager=${mgr} | read-only rootfs=${roro} | tmpfs mounts in this container: ${tmpfs_list:-none} | writable volume mounts: ${vols:-none} | runtime userns: ${rootless}"
  local uses_tcu="unknown"
  case "$mgr" in docker|containerd) uses_tcu="no" ;; podman|cri-o) uses_tcu="yes" ;; esac

  # verdicts
  local rv="unknown" cv="unknown" mmp
  if [[ -n "$runc_ver" ]]; then
    mmp="${runc_ver%%-*}"
    case "${mmp%.*}" in
      0.*|1.0|1.1|1.2|1.3) rv=vulnerable ;;               # unsupported branches: no fix
      1.4) _ver_lt "$mmp" 1.4.5 && rv=vulnerable || rv=fixed ;;
      1.5) _ver_lt "$mmp" 1.5.4 && rv=vulnerable || rv=fixed ;;
      1.6) if [[ "$runc_ver" == 1.6.0* ]]; then rv=vulnerable; else rv=fixed; fi ;;   # 1.6.0-rc.* and 1.6.0
      *) rv=fixed ;;
    esac
  fi
  if [[ -n "$crun_ver" ]]; then
    if _ver_lt "$crun_ver" 0.9; then cv=fixed      # predates tmpcopyup support in the affected form
    elif _ver_lt "$crun_ver" 1.32; then cv=vulnerable; else cv=fixed; fi
  fi

  # _tcu_emit ID CVE RUNTIME VERSION VERDICT FIXTXT CVSS DESC
  _tcu_emit() {
    local id="$1" cve="$2" rt="$3" ver="$4" vd="$5" fixtxt="$6" cvss="$7" desc="$8" sev title
    if [[ "$vd" == fixed ]]; then
      ok "${rt} ${ver} includes the ${cve} tmpcopyup fix"
      add_finding "$id" "INFO" "${rt} ${ver} — patched for ${cve}" "${rt} ${ver} is at or above the fix (${fixtxt})." "N/A" "N/A" "None." "$ctx"
      return
    fi
    if [[ "$uses_tcu" == no ]]; then
      sev=$([[ "$vd" == vulnerable ]] && echo LOW || echo INFO)
      title="${cve}: ${rt} ${ver:-version unknown}${ver:+ ($vd)} — not exploitable via ${mgr} (it never uses tmpcopyup)"
    elif [[ "$uses_tcu" == yes && "$vd" == vulnerable ]]; then
      sev=$([[ -n "$vols" ]] && echo HIGH || echo MEDIUM)
      [[ "$rootless" == rootless ]] && sev=$([[ "$sev" == HIGH ]] && echo MEDIUM || echo LOW)
      title="${cve}: ${rt} ${ver} vulnerable under ${mgr} (a tmpcopyup user)$([[ -n "$vols" ]] && echo ' with writable volume mounts present')"
    elif [[ "$uses_tcu" == yes ]]; then
      sev=MEDIUM; title="${cve}: ${mgr} uses tmpcopyup — ${rt} version not visible here; verify it is ${fixtxt}"
    elif [[ "$vd" == vulnerable ]]; then
      sev=MEDIUM; title="${cve}: ${rt} ${ver} vulnerable — container manager not identified, tmpcopyup use unknown"
    else
      sev=INFO; title="${cve}: ${rt} version and container manager not observable — verify ${fixtxt} if Podman/CRI-O is used"
    fi
    case "$sev" in HIGH|MEDIUM) warn "$title" ;; LOW|INFO) ok "$title" ;; esac
    add_finding "$id" "$sev" "$title" \
      "${desc} Version verdict: ${vd}${ver:+ (${rt} ${ver}${runc_bin:+ })}. Container manager: ${mgr} (tmpcopyup used: ${uses_tcu}). Writable volume mounts in this container: ${vols:-none}. Runtime user namespace: ${rootless}." \
      "Worst case: create or overwrite arbitrary host files (code execution on the node), or read host files. Requires an attacker in a container that can write to the directory holding ANOTHER container's tmpcopyup mountpoint (e.g. a shared volume), and a won race; failure at most stops the victim container starting, so it can be retried." \
      "CVSS ${cvss}. No public exploit or ITW reported at disclosure. Docker, containerd (incl. Kubernetes), nerdctl and BuildKit never use tmpcopyup." \
      "1) Upgrade ${rt} to ${fixtxt}. 2) Do not put tmpcopyup mountpoints inside volumes shared with other containers (Podman: ':notmpcopyup', e.g. --tmpfs /data/sub:notmpcopyup); for CRI-O avoid read_only=true / systemd containers on shared writable volumes until patched. 3) Do not share writable volumes with untrusted containers or images. 4) User namespaces with host root unmapped (or rootless) limit, but do not fix, the impact." \
      "$ctx"
  }

  # runc
  if [[ -n "$runc_ver" || "$uses_tcu" != no || -z "$crun_ver" ]]; then
    _tcu_emit "runc_cve_2026_151720" "CVE-2026-151720" "runc" "$runc_ver" "$rv" "1.4.5 / 1.5.4 / 1.6.1 or later (1.3.x and older unsupported — upgrade)" "7.3 (v4)" \
      "CVE-2026-151720 (GHSA-xvf6-j2xc-68w3): runc copies a tmpcopyup mountpoint's old contents with a path-based tree walk that follows symlinks, so another container that can write to the directory holding that mountpoint can redirect the copy onto the host."
  else
    ok "CVE-2026-151720 (runc): runc not visible here and crun ${crun_ver} is the visible runtime — see the crun verdict"
    add_finding "runc_cve_2026_151720" "INFO" "CVE-2026-151720 (runc tmpcopyup) — runc not visible; crun is the visible runtime" "Only crun was found on the checked paths." "N/A" "N/A" "If runc is also installed on the node, ensure it is 1.4.5 / 1.5.4 / 1.6.1 or later." "$ctx"
  fi
  # crun
  if [[ -n "$crun_ver" || "$uses_tcu" == yes ]]; then
    _tcu_emit "crun_cve_2026_133553" "CVE-2026-133553" "crun" "$crun_ver" "$cv" "1.32 or later" "7.8" \
      "CVE-2026-133553 (GHSA-pr58-cg48-f76c): crun reopens a tmpcopyup destination a second time by name, so a container sharing a writable volume with the one being created can race it into copying image files onto the host."
  else
    ok "CVE-2026-133553 (crun): crun not visible and ${mgr} does not use tmpcopyup by default — not applicable here"
    add_finding "crun_cve_2026_133553" "INFO" "CVE-2026-133553 (crun tmpcopyup) — not applicable here" "crun was not found and the container manager (${mgr}) does not use tmpcopyup by default." "N/A" "N/A" "If the node uses Podman/CRI-O with crun, ensure crun is 1.32 or later." "$ctx"
  fi
  unset -f _tcu_emit
}


# ---------------------------------------------------------------------------
# Check 52 — Container runtime versions (best-effort)
# Gives the manual-type runc CVE entries (CVE-2019-5736, CVE-2024-21626) a real
# three-state detection signal instead of inventory-only. Read-only: reads
# binaries and runs '<bin> --version'; never eval's output, never writes.
# ---------------------------------------------------------------------------
# _runtime_rootless_state — best-effort "is this a rootless/userns-remapped
# runtime?" signal from /proc/self/uid_map. Echoes: rootless | root | unknown.
# A rootless runc is unaffected by CVE-2026-119101 and many runtime escapes.
_runtime_rootless_state() {
  [[ -r /proc/self/uid_map ]] || { echo unknown; return; }
  local inside outside count
  read -r inside outside count < /proc/self/uid_map 2>/dev/null
  # empty map => init userns (real root, no remap); identity 0->0 => real root.
  if [[ -z "$inside" ]]; then echo root; return; fi
  if [[ "$inside" == "0" && "$outside" == "0" ]]; then echo root; return; fi
  # container uid 0 maps to a non-zero host uid (or no 0-mapping) => remapped/rootless
  echo rootless
}

check_runtime_versions() {
  hdr "52. Container runtime versions (best-effort)"

  # Candidate binary locations reachable from a container when host paths leak.
  local -a runc_paths=(
    /usr/bin/runc /usr/sbin/runc /usr/local/sbin/runc /usr/local/bin/runc
    /run/torcx/unpack/docker/bin/runc /host/usr/bin/runc /host/usr/sbin/runc
  )
  local -a containerd_paths=(
    /usr/bin/containerd /usr/local/bin/containerd /host/usr/bin/containerd
  )
  local -a crio_paths=(
    /usr/bin/crio /usr/local/bin/crio /host/usr/bin/crio
  )

  # Extract a semver-ish token from a `--version` string without eval.
  _rt_version_of() {
    local bin="$1" out=""
    [[ -x "$bin" ]] || return 1
    out=$("$bin" --version 2>/dev/null | head -3) || return 1
    # runc:        "runc version 1.1.12"
    # containerd:  "containerd github.com/containerd/containerd v1.7.2 <sha>"
    # crio:        "crio version 1.28.4"
    local ver
    # Prefer a token following the word "version"; fall back to any leading-v semver
    # (containerd prints "containerd github.com/... v1.7.2 <sha>" with no "version" word).
    ver=$(printf '%s\n' "$out" | grep -oiE 'version[[:space:]]+v?[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)?' \
            | head -1 | grep -oiE 'v?[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)?')
    [[ -z "$ver" ]] && ver=$(printf '%s\n' "$out" | grep -oiE '\bv[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)?' | head -1)
    [[ -z "$ver" ]] && ver=$(printf '%s\n' "$out" | grep -oiE '\b[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)?' | head -1)
    [[ -n "$ver" ]] && { printf '%s' "${ver#v}"; return 0; }
    return 1
  }

  # dpkg-style "is A < B" using sort -V. Returns 0 (true) if $1 < $2.
  _ver_lt() { [[ "$1" == "$2" ]] && return 1; [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" == "$1" ]]; }

  local found_any=false

  # --- runc ---------------------------------------------------------------
  local runc_bin="" runc_ver=""
  for p in "${runc_paths[@]}"; do
    if runc_ver=$(_rt_version_of "$p" 2>/dev/null); then runc_bin="$p"; break; fi
  done

  # Cache globally so the CVE-database 'manual' check_type dispatch (used by
  # CVE-2019-5736 and CVE-2024-21626) can consult the ALREADY-established host
  # runc version instead of independently rendering a static advisory as if
  # no detection had happened. Empty string means "not reachable here" —
  # callers must treat that as unknown, not as evidence of anything.
  RUNC_DETECTED_VERSION="$runc_ver"
  RUNC_DETECTED_PATH="$runc_bin"
  RUNC_VERDICT_CVE_2019_5736=""
  RUNC_VERDICT_CVE_2024_21626=""

  if [[ -n "$runc_ver" ]]; then
    found_any=true
    # 1.1.12 fixes CVE-2024-21626; 1.0.0-rc7 fixes CVE-2019-5736 (both < 1.1.12).
    local runc_verdicts=""
    if _ver_lt "$runc_ver" "1.1.12"; then
      runc_verdicts+="CVE-2024-21626 (Leaky Vessels, fixed 1.1.12); "
      RUNC_VERDICT_CVE_2024_21626="vulnerable"
    else
      RUNC_VERDICT_CVE_2024_21626="fixed"
    fi
    # 5736 practically only matters on ancient runc (<= 1.0.0-rc6, fixed in 1.0.0-rc7).
    # NB: `sort -V` ranks "1.0.0-rc6" ABOVE "1.0.0", so do not use _ver_lt for the rc
    # boundary — detect the pre-release/pre-1.0 case explicitly instead.
    local runc_major_minor_patch="${runc_ver%%-*}"   # strip any -rcN / -dev suffix
    RUNC_VERDICT_CVE_2019_5736="fixed"
    if _ver_lt "$runc_major_minor_patch" "1.0.0"; then
      # e.g. 0.9.x — unambiguously pre-1.0
      runc_verdicts+="CVE-2019-5736 (/proc/self/exe overwrite, fixed 1.0.0-rc7); "
      RUNC_VERDICT_CVE_2019_5736="vulnerable"
    elif [[ "$runc_major_minor_patch" == "1.0.0" && "$runc_ver" =~ -rc([0-6])([^0-9]|$) ]]; then
      # 1.0.0-rc0 .. 1.0.0-rc6 are vulnerable; 1.0.0-rc7+ and 1.0.0 are fixed
      runc_verdicts+="CVE-2019-5736 (/proc/self/exe overwrite, fixed 1.0.0-rc7); "
      RUNC_VERDICT_CVE_2019_5736="vulnerable"
    fi
    if [[ -n "$runc_verdicts" ]]; then
      crit "runc ${runc_ver} at ${runc_bin} is affected by: ${runc_verdicts%; }"
      add_finding "runtime_runc_vulnerable" "CRITICAL" \
        "Vulnerable runc detected: ${runc_ver} (${runc_bin})" \
        "A runc binary reachable from this context reports version ${runc_ver}. This version predates fixes for: ${runc_verdicts%; }. Because the binary was reachable, this is a definitive VERIFY-ON-HOST verdict rather than an inventory-only advisory." \
        "These are container-to-host escape vulnerabilities: an attacker able to run a malicious image or exec into a container can break out to root on the node, compromising the host and co-located workloads." \
        "Definitive where the reachable binary is the one the node actually uses to run containers. If this binary is a leaked/host-mounted copy, confirm it matches the active runtime." \
        "Upgrade runc to >= 1.1.12 (and ensure Docker/containerd/CRI-O invoke the patched binary). Re-pull/rebuild node images. Verify with 'runc --version' on the node."
    else
      ok "runc ${runc_ver} (${runc_bin}) is at or above 1.1.12 — past the runc escape fixes tracked here"
    fi

    # CVE-2026-119101 — CRIU checkpoint/restore external-mount symlink.
    # Fixed per branch: 1.3.7 / 1.4.4 / 1.5.3 / 1.6.0-rc.2 (1.1.x/1.2.x: no backport).
    # sort -V mis-ranks 1.6.0 below 1.6.0-rc.2, so the 1.6 branch is handled explicitly.
    local _mmp119="${runc_ver%%-*}" _mm119 _v119101=no _cb _criu119=""
    _mm119=$(printf '%s' "$_mmp119" | cut -d. -f1,2)
    case "$_mm119" in
      0.*|1.0|1.1|1.2) _v119101=yes ;;                       # pre-1.3: no backport -> vulnerable
      1.3) _ver_lt "$_mmp119" "1.3.7" && _v119101=yes ;;
      1.4) _ver_lt "$_mmp119" "1.4.4" && _v119101=yes ;;
      1.5) _ver_lt "$_mmp119" "1.5.3" && _v119101=yes ;;
      1.6) [[ "$runc_ver" =~ ^1\.6\.0-rc\.?1$ ]] && _v119101=yes ;;   # only rc.1; rc.2+/release fixed
      *) _v119101=no ;;                                       # 1.7+ fixed
    esac
    if [[ "$_v119101" == yes ]]; then
      RUNC_VERDICT_CVE_2026_119101="vulnerable"
      local _rootless119; _rootless119="$(_runtime_rootless_state)"
      local _rootless_note=""
      [[ "$_rootless119" == rootless ]] && _rootless_note=" MITIGATION: /proc/self/uid_map suggests a rootless/userns-remapped runtime — rootless runc is NOT affected by CVE-2026-119101, so this is likely a false positive (confirm the node's runc runs rootless)."
      for _cb in /usr/sbin/criu /usr/bin/criu /usr/local/sbin/criu /usr/local/bin/criu; do
        [[ -x "$_cb" ]] && { _criu119="$_cb"; break; }
      done
      [[ -z "$_criu119" ]] && command -v criu >/dev/null 2>&1 && _criu119="$(command -v criu)"
      if [[ -n "$_criu119" ]]; then
        crit "runc ${runc_ver} is vulnerable to CVE-2026-119101 (CRIU restore host-path bind-mount) AND CRIU is present (${_criu119})"
        add_finding "runc_cve_2026_119101" "HIGH" \
          "Vulnerable runc ${runc_ver} + CRIU present — CVE-2026-119101 (checkpoint-restore container isolation break)" \
          "The reachable runc (${runc_ver} at ${runc_bin}) predates the CVE-2026-119101 fix for its branch (1.3.7 / 1.4.4 / 1.5.3 / 1.6.0-rc.2; 1.1.x/1.2.x have no backport). CRIU is installed (${_criu119}), so the checkpoint/restore path is available. A malicious image whose symlink name embeds ']:' shifts runc's mnt[KEY]:VAL CRIU boundary so a restore bind-mounts an attacker-chosen host path read-write with runc running as root." \
          "Container isolation break to host filesystem access: restoring a checkpointed container built from an untrusted image mounts a host path read-write into the container as root. Needs a checkpoint restore (runc restore / docker start --checkpoint / podman restore / containerd/CRI-O restore) of an untrusted-image container; rootless runc unaffected." \
          "Definitive version match on a reachable runc with CRIU present; exposure is realised on a checkpoint restore of an untrusted-image container.${_rootless_note}" \
          "Upgrade runc to 1.3.7 / 1.4.4 / 1.5.3 / 1.6.0-rc.2 (1.1.x/1.2.x -> 1.3.7+). Until patched, do not checkpoint/restore containers from untrusted images. Verify with 'runc --version'. Rootless runc is unaffected (rootless-runtime state here: ${_rootless119})."
      else
        warn "runc ${runc_ver} is vulnerable to CVE-2026-119101, but CRIU was not found on the checked paths (lower exposure — the restore path needs CRIU)"
        add_finding "runc_cve_2026_119101" "MEDIUM" \
          "Vulnerable runc ${runc_ver} — CVE-2026-119101 (CRIU restore); CRIU not detected here" \
          "The reachable runc (${runc_ver} at ${runc_bin}) predates the CVE-2026-119101 fix (1.3.7 / 1.4.4 / 1.5.3 / 1.6.0-rc.2). CRIU was not found on the paths checked, so the checkpoint/restore attack path is not available from this context — but CRIU may be installed on the node outside this view." \
          "If CRIU is used for checkpoint/restore, a restore of an untrusted-image container bind-mounts an attacker-chosen host path read-write as root. Without CRIU the bug is not reachable." \
          "Definitive version match; severity reduced because CRIU was not detected (confirm on the node).${_rootless_note}" \
          "Upgrade runc to 1.3.7 / 1.4.4 / 1.5.3 / 1.6.0-rc.2 regardless. If CRIU/checkpoint-restore is unused, exposure is minimal. Rootless runc is unaffected (rootless-runtime state here: ${_rootless119})."
      fi
    else
      RUNC_VERDICT_CVE_2026_119101="fixed-or-na"
      ok "runc ${runc_ver} is at/above the CVE-2026-119101 fix for its branch (1.3.7 / 1.4.4 / 1.5.3 / 1.6.0-rc.2)"
    fi
  fi

  # --- containerd ---------------------------------------------------------
  local ctr_bin="" ctr_ver=""
  for p in "${containerd_paths[@]}"; do
    if ctr_ver=$(_rt_version_of "$p" 2>/dev/null); then ctr_bin="$p"; break; fi
  done
  # Cache globally so the CVE-database 'manual' dispatch for the 2026-06
  # containerd CRI cluster (CVE-2026-50195/53488/53492/53489/47262) and for
  # CVE-2026-46680 can consult the ALREADY-detected containerd version rather
  # than rendering a static advisory. Empty = not reachable here = UNKNOWN
  # (callers must treat that as verify-required, not as evidence of safety).
  CONTAINERD_DETECTED_VERSION="$ctr_ver"
  CONTAINERD_DETECTED_PATH="$ctr_bin"
  CONTAINERD_CRI_VERDICT=""
  if [[ -n "$ctr_ver" ]]; then
    found_any=true
    # Branch-appropriate fix for the 2026-06 CRI cluster:
    #   1.7 -> 1.7.33   2.0 -> 2.0.10   2.1 -> 2.1.9   2.2 -> 2.2.5   2.3 -> 2.3.2
    # Pick the fix for THIS binary's major.minor branch and compare the patch
    # level. Branches outside the 1.7-2.3 table are left UNKNOWN (verify), not
    # cleared — an unrecognised/older branch is not evidence of being patched.
    local ctr_mm="${ctr_ver%.*}" ctr_fix=""
    case "$ctr_mm" in
      1.7) ctr_fix="1.7.33" ;;
      2.0) ctr_fix="2.0.10" ;;
      2.1) ctr_fix="2.1.9"  ;;
      2.2) ctr_fix="2.2.5"  ;;
      2.3) ctr_fix="2.3.2"  ;;
    esac
    if [[ -n "$ctr_fix" ]]; then
      if _ver_lt "$ctr_ver" "$ctr_fix"; then
        CONTAINERD_CRI_VERDICT="vulnerable"
        crit "containerd ${ctr_ver} at ${ctr_bin} predates the CRI-cluster fix ${ctr_fix} (CVE-2026-50195/53488/53492/53489/47262); also cross-check CVE-2026-46680 (1.7.32/2.0.9/2.2.4/2.3.1)"
        add_finding "runtime_containerd_cri_cluster" "CRITICAL" \
          "Vulnerable containerd detected: ${ctr_ver} (${ctr_bin})" \
          "A containerd binary reachable from this context reports version ${ctr_ver}, which predates the ${ctr_fix} fix for its release branch. The 2026-06 containerd CRI-plugin advisory (AWS 2026-046) covers CVE-2026-50195 (checkpoint image-cache poisoning / cross-pod RCE, CVSS 8.8), CVE-2026-53488 (image LABEL host command exec, 8.3), CVE-2026-53492 (CDI annotation host-mount injection, 6.8), CVE-2026-53489 (checkpoint-restore host file read) and CVE-2026-47262 (image-triggered DoS). Because the binary was reachable, this is a definitive VERIFY-ON-HOST verdict rather than an inventory-only advisory." \
          "Cross-pod code execution and container-to-host command execution on shared nodes — a lateral-movement and escape primitive. containerd underpins EKS/ECS/Fargate/Bottlerocket/Amazon Linux, so managed platforms are in scope until node runtimes are patched." \
          "Definitive where the reachable binary is the one the node actually uses to run containers. If this is a leaked/host-mounted copy, confirm it matches the active runtime." \
          "Upgrade containerd to >= 2.3.2 / 2.2.5 / 2.1.9 / 2.0.10 / 1.7.33. Disable checkpoint/restore (CRIU) and CDI if unused. Restrict pod-create RBAC and admit only trusted images. Verify with 'containerd --version' on the node."
      else
        CONTAINERD_CRI_VERDICT="fixed"
        ok "containerd ${ctr_ver} (${ctr_bin}) is at or above the ${ctr_fix} CRI-cluster fix for its branch (CVE-2026-50195 et al.); cross-check CVE-2026-46680 separately"
      fi
    else
      info "containerd ${ctr_ver} reachable at ${ctr_bin} — branch outside the 1.7-2.3 CRI-cluster table; verify against CVE-2026-50195 et al. and CVE-2026-46680 (fixed 1.7.32/2.0.9/2.2.4/2.3.1) manually"
    fi
    # CVE-2026-95839 — malformed-digest image-pull DoS (fixed 2.2.10 / 2.3.7 / 2.4.2;
    # higher than the CRI-cluster fixes, so a CRI-cluster-patched build can still be affected).
    local _ctr95_fix=""
    case "${ctr_ver%.*}" in
      2.2) _ctr95_fix="2.2.10" ;;
      2.3) _ctr95_fix="2.3.7"  ;;
      2.4) _ctr95_fix="2.4.2"  ;;
    esac
    if [[ -n "$_ctr95_fix" ]]; then
      if _ver_lt "$ctr_ver" "$_ctr95_fix"; then
        warn "containerd ${ctr_ver} predates the CVE-2026-95839 DoS fix ${_ctr95_fix}"
        add_finding "runtime_containerd_cve_2026_95839" "MEDIUM" \
          "containerd ${ctr_ver} vulnerable to CVE-2026-95839 (malformed-digest image-pull DoS)" \
          "A containerd binary reachable from this context reports ${ctr_ver} (${ctr_bin}), which predates the ${_ctr95_fix} fix for its branch. A crafted image with a child descriptor carrying the io.containerd.manifest.subject annotation and a malformed digest crashes the daemon on pull. Definitive version match (not inventory-only)." \
          "Denial of service on the container runtime. In Kubernetes, kubelet retries repeatedly trigger the crash, looping it into a worker-node disruption. Not an escape or code execution." \
          "Definitive where the reachable binary is the node's active containerd. Impact is availability only." \
          "Upgrade containerd to 2.2.10 / 2.3.7 / 2.4.2 (containerd.io 2.4.2+). Restrict image sources to trusted registries; monitor for containerd crash / kubelet restart loops. Verify with 'containerd --version' on the node." \
          "containerd=${ctr_ver} branch=${ctr_ver%.*} cve_2026_95839 fix=${_ctr95_fix}"
      else
        ok "containerd ${ctr_ver} is at/above the CVE-2026-95839 DoS fix ${_ctr95_fix}"
      fi
    fi
  fi

  # --- cri-o --------------------------------------------------------------
  local crio_bin="" crio_ver=""
  for p in "${crio_paths[@]}"; do
    if crio_ver=$(_rt_version_of "$p" 2>/dev/null); then crio_bin="$p"; break; fi
  done
  [[ -n "$crio_ver" ]] && { found_any=true; info "cri-o ${crio_ver} reachable at ${crio_bin} (cross-check against CVE-2022-0811 cr8escape fixed 1.19.6/1.20.7/1.21.6/1.22.3)"; }

  # --- three-state fallback when NOTHING is reachable ---------------------
  if [[ "$found_any" == false ]]; then
    # Precondition signal: in-container root without userns remapping.
    # /proc/self/uid_map "0 0 <count>" means container-0 maps to host-0 (NOT remapped).
    local uidmap unmapped_root=false
    uidmap=$(awk 'NR==1{print $1, $2}' /proc/self/uid_map 2>/dev/null || echo "")
    [[ "$uidmap" == "0 0" && "$(id -u)" == "0" ]] && unmapped_root=true

    if [[ "$unmapped_root" == true ]]; then
      warn "No runtime version reachable, but in-container root is NOT userns-remapped — runc escape preconditions present"
      add_finding "runtime_version_unknown_exposed" "MEDIUM" \
        "Container runtime version not observable; runc-escape preconditions present" \
        "No runc/containerd/cri-o binary was reachable from this context, so the host runtime version could not be confirmed. However, this process is root inside the container and /proc/self/uid_map shows container UID 0 mapping directly to host UID 0 (no user-namespace remapping), which is the precondition required by CVE-2019-5736-class escapes." \
        "If the node's runc is unpatched, the escape path is available; the missing version means this cannot be ruled out. This is the POTENTIALLY-EXPOSED state, not a confirmed vulnerability." \
        "Cannot be scored without the host runtime version — treat as verify-required, not safe." \
        "Confirm 'runc --version' on the node (>= 1.1.12). Enable user-namespace remapping so container root is not host root, which blocks the CVE-2019-5736 overwrite regardless of runc version (see check 27)."
    else
      info "No container runtime binary reachable from this context and no unmapped-root precondition — runtime version UNKNOWN (not 'safe'). Confirm 'runc --version' on the node."
    fi
  fi

  # tmpcopyup symlink races (runc CVE-2026-151720 / crun CVE-2026-133553):
  # version + container-manager + shared-volume + userns assessment.
  _assess_tmpcopyup_cves "$runc_ver" "$runc_bin"

  # NB: _rt_version_of/_ver_lt are intentionally NOT unset here — the CVE-database
  # 'manual' check_type dispatch (CVE-2019-5736/CVE-2024-21626) reuses _ver_lt
  # against the RUNC_DETECTED_VERSION cached above.
}

check_docker_authz_bypass() {
  hdr "53. Docker Engine AuthZ plugin bypass (CVE-2026-34040)"

  # Self-contained version comparator, per this script's convention of
  # runtime/update probes carrying their own comparator rather than depending
  # on another check having already run and defined one.
  _da_ver_lt() { [[ "$1" == "$2" ]] && return 1; [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" == "$1" ]]; }

  local -a docker_sockets=(
    /var/run/docker.sock /run/docker.sock
    /host/var/run/docker.sock /host/run/docker.sock
  )
  local -a dockerd_paths=(
    /usr/bin/dockerd /usr/local/bin/dockerd /usr/sbin/dockerd
    /host/usr/bin/dockerd /host/usr/sbin/dockerd
  )

  local docker_sock="" have_curl=false
  command -v curl &>/dev/null && have_curl=true
  for s in "${docker_sockets[@]}"; do
    [[ -S "$s" ]] && { docker_sock="$s"; break; }
  done

  # --- Preferred path: query the daemon API directly over the socket. This
  # is the only way to also observe whether an AuthZ plugin is configured,
  # which is the precondition for CVE-2026-34040 to actually matter (a
  # vanilla Docker install with no AuthZ plugin is not affected). ----------
  local server_ver="" authz_plugins="" query_ok=false
  if [[ -n "$docker_sock" && "$have_curl" == true ]]; then
    local version_json info_json
    version_json=$(curl -fsS --max-time 3 --unix-socket "$docker_sock" http://localhost/version 2>/dev/null)
    info_json=$(curl -fsS --max-time 3 --unix-socket "$docker_sock" http://localhost/info 2>/dev/null)
    if [[ -n "$version_json" ]]; then
      query_ok=true
      server_ver=$(printf '%s' "$version_json" | grep -oE '"Version":"[0-9]+\.[0-9]+\.[0-9]+"' | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
    fi
    if [[ -n "$info_json" ]]; then
      # Plugins.Authorization is an array; treat "[]" as none configured.
      authz_plugins=$(printf '%s' "$info_json" | grep -oE '"Authorization":\[[^]]*\]' | head -1)
      [[ "$authz_plugins" == '"Authorization":[]' ]] && authz_plugins=""
    fi
  fi

  # --- Fallback: a dockerd binary reachable via a host-mounted path. This
  # confirms the engine build version but NOT the AuthZ plugin configuration
  # (that lives in daemon runtime state, not the binary), so the verdict
  # here is necessarily weaker than the socket-query path above. -----------
  local dockerd_bin="" dockerd_ver=""
  if [[ "$query_ok" == false ]]; then
    for p in "${dockerd_paths[@]}"; do
      if [[ -x "$p" ]]; then
        dockerd_ver=$("$p" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
        [[ -n "$dockerd_ver" ]] && { dockerd_bin="$p"; break; }
      fi
    done
  fi

  local effective_ver="${server_ver:-$dockerd_ver}"
  local vulnerable=false
  [[ -n "$effective_ver" ]] && _da_ver_lt "$effective_ver" "29.3.1" && vulnerable=true

  if [[ "$query_ok" == true && "$vulnerable" == true && -n "$authz_plugins" ]]; then
    crit "VULNERABLE: Docker Engine ${effective_ver} at ${docker_sock} with AuthZ plugin(s) configured (CVE-2026-34040)"
    add_finding "cve_2026_34040_docker_authz" "CRITICAL" \
      "Docker Engine ${effective_ver} vulnerable to AuthZ bypass with plugin(s) configured (CVE-2026-34040)" \
      "The Docker daemon reachable at ${docker_sock} reports Server Version ${effective_ver} (< 29.3.1) and at least one Authorization plugin is configured (${authz_plugins}). The 2024 fix for CVE-2024-41110 only handled zero-length request bodies; a request body padded past 1MB is silently truncated before it reaches the AuthZ plugin, but the daemon itself still processes the full, untruncated request." \
      "Any principal whose Docker API access is gated by this AuthZ plugin can pad a container-creation request past 1MB so the plugin sees an empty body and approves it, while the daemon creates a privileged container with a full host filesystem mount — full host compromise, silently bypassing whatever policy (OPA, Prisma Cloud, a custom plugin) was meant to enforce it." \
      "Trivial. A single HTTP request with no race conditions or timing dependencies; no exploit tooling is required beyond padding the request body past 1MB." \
      "Upgrade Docker Engine to >= 29.3.1 (and Docker Desktop to >= 4.66.1) immediately. Until patched: do not rely on AuthZ plugins that inspect request bodies for security decisions, restrict Docker API access to trusted parties only, or run Docker in rootless mode / with --userns-remap to cap the blast radius if a bypass does occur."
  elif [[ "$query_ok" == true && "$vulnerable" == true ]]; then
    warn "Docker Engine ${effective_ver} at ${docker_sock} is pre-29.3.1 (CVE-2026-34040) but no AuthZ plugin detected"
    add_finding "cve_2026_34040_docker_authz" "MEDIUM" \
      "Docker Engine ${effective_ver} pre-29.3.1 (CVE-2026-34040) — no AuthZ plugin detected" \
      "Docker Engine ${effective_ver} at ${docker_sock} predates the CVE-2026-34040 fix, but /info reports no configured Authorization plugin. This specific bypass only matters where an AuthZ plugin makes access-control decisions based on request body content — a vanilla Docker install is not affected by this particular CVE." \
      "None from this CVE specifically while no AuthZ plugin is configured. The daemon socket itself remains a full administrative interface regardless — see the runtime-socket finding (check 4) for that separate, unconditional risk." \
      "N/A for this CVE without an AuthZ plugin present." \
      "Upgrade to >= 29.3.1 as routine hygiene, and re-check this finding if an AuthZ plugin is introduced later."
  elif [[ "$query_ok" == true ]]; then
    ok "Docker Engine ${effective_ver} at ${docker_sock} is >= 29.3.1 — patched for CVE-2026-34040"
    add_finding "cve_2026_34040_docker_authz" "INFO" \
      "Docker Engine ${effective_ver} — patched for CVE-2026-34040" \
      "Docker Engine ${effective_ver} at ${docker_sock} is at or above the fixed version 29.3.1." \
      "N/A — version appears patched." "N/A" \
      "Confirm Docker Desktop (if used for local image builds) is also >= 4.66.1."
  elif [[ -n "$dockerd_ver" ]]; then
    if [[ "$vulnerable" == true ]]; then
      warn "dockerd binary ${dockerd_ver} reachable at ${dockerd_bin} predates 29.3.1 (CVE-2026-34040) — AuthZ plugin status not observable from here"
      add_finding "cve_2026_34040_docker_authz_binary" "MEDIUM" \
        "dockerd ${dockerd_ver} (${dockerd_bin}) predates CVE-2026-34040 fix — AuthZ status unknown" \
        "A dockerd binary reachable from this context (likely via a host-mounted path) reports version ${dockerd_ver}, which predates 29.3.1. The daemon socket itself was not reachable from here, so whether an AuthZ plugin is configured — the precondition for this CVE to matter — could not be confirmed." \
        "If an AuthZ plugin relying on request-body inspection is configured on this host, the bypass described in CVE-2026-34040 applies in full." \
        "Cannot be scored without daemon-socket access to confirm AuthZ plugin configuration — treat as verify-required, not safe." \
        "Upgrade Docker Engine to >= 29.3.1. Confirm directly on the node with: docker info --format '{{.Plugins.Authorization}}'."
    else
      ok "dockerd ${dockerd_ver} (${dockerd_bin}) is >= 29.3.1 — patched for CVE-2026-34040"
      add_finding "cve_2026_34040_docker_authz_binary" "INFO" \
        "dockerd ${dockerd_ver} — patched for CVE-2026-34040" \
        "dockerd binary reachable at ${dockerd_bin} reports version ${dockerd_ver}, at or above the fixed 29.3.1." \
        "N/A — version appears patched." "N/A" "N/A"
    fi
  else
    info "No Docker daemon socket or dockerd binary reachable from this context — Docker Engine version UNKNOWN (not 'safe'). Confirm 'docker version --format {{.Server.Version}}' and AuthZ plugin config on the node directly."
  fi
}

# ---------------------------------------------------------------------------
# Check 54 — DRM render-node exposure (CVE-2026-46215 GEM change_handle UAF)
# CVE-2026-46215 is a use-after-free / TOCTTOU in DRM_IOCTL_GEM_CHANGE_HANDLE,
# added in v6.18-rc1 for AMD's CRIU checkpoint/restore work. Any context that
# can open a DRM render node (/dev/dri/renderD*) — or a card node — can reach
# the vulnerable ioctl; on an unpatched 6.18+ kernel this is a local-root /
# container-escape primitive. This probe reports the *reachability precondition*
# only; the authoritative patched/unpatched verdict comes from the config-driven
# CVE engine's kernel-version check for CVE-2026-46215. Read-only: it lists and
# stats device nodes but never opens or ioctls them.
# ---------------------------------------------------------------------------
check_drm_render_node_escape() {
  hdr "54. DRM render-node exposure (CVE-2026-46215 GEM change_handle UAF)"

  # Self-contained "kernel >= 6.18" comparator, per this script's convention of
  # probes carrying their own comparator. Returns 0 (>=6.18), 1 (<6.18), 2
  # (version string could not be parsed -> unknown, never a silent pass).
  _drm_kver_ge_618() {
    local kr="${1%%-*}"                       # strip -rcN / distro suffix
    # Separate declarations: under `set -u`, later assignments in a single
    # `local` cannot reference earlier ones in the same statement.
    local maj="${kr%%.*}"
    local rest="${kr#*.}"
    local min="${rest%%.*}"
    [[ "$maj" =~ ^[0-9]+$ && "$min" =~ ^[0-9]+$ ]] || return 2
    (( maj > 6 )) && return 0
    (( maj == 6 && min >= 18 )) && return 0
    return 1
  }

  local kver; kver=$(uname -r 2>/dev/null || echo "")

  # Enumerate DRM device nodes reachable from this context (in-container view
  # plus any /host-mounted variant seen in escape scenarios). List only.
  local -a render_nodes=() card_nodes=()
  local n
  for pat in "/dev/dri/renderD"* "/host/dev/dri/renderD"*; do
    [[ -e "$pat" ]] && render_nodes+=("$pat")
  done
  for pat in "/dev/dri/card"* "/host/dev/dri/card"*; do
    [[ -e "$pat" ]] && card_nodes+=("$pat")
  done

  local n_render=${#render_nodes[@]} n_card=${#card_nodes[@]}
  if (( n_render == 0 && n_card == 0 )); then
    ok "No DRM device nodes (/dev/dri/renderD*, /dev/dri/card*) reachable from this context — CVE-2026-46215 escape precondition absent"
    return
  fi

  # A node that exists but isn't readable/writable by the current user is a
  # weaker signal than one this context can actually open.
  local accessible=false acc_list=""
  for n in "${render_nodes[@]}" "${card_nodes[@]}"; do
    [[ -r "$n" || -w "$n" ]] && { accessible=true; acc_list+="${n} "; }
  done

  local kv_state; _drm_kver_ge_618 "$kver"
  case $? in
    0) kv_state="affected-range" ;;
    1) kv_state="pre-6.18" ;;
    *) kv_state="unknown" ;;
  esac

  local node_summary="renderD=${n_render} card=${n_card}${acc_list:+; accessible: ${acc_list% }}"

  if [[ "$kv_state" == "pre-6.18" ]]; then
    info "DRM render node(s) reachable (${node_summary}) but kernel ${kver} predates v6.18 — CVE-2026-46215 not applicable to this kernel"
    add_finding "drm_render_node_present_pre618" "INFO" \
      "DRM render node exposed, but kernel ${kver} is not in the CVE-2026-46215 range" \
      "DRM device nodes are reachable from this context (${node_summary}), the reachability precondition for CVE-2026-46215 (DRM_IOCTL_GEM_CHANGE_HANDLE use-after-free). The running kernel ${kver} predates v6.18-rc1, where the vulnerable ioctl was introduced, so this specific CVE does not apply on this kernel." \
      "No exposure to CVE-2026-46215 on this kernel version. Render-node exposure remains a general attack-surface consideration for other DRM/GPU driver bugs." \
      "Not applicable for this CVE on this kernel." \
      "If this kernel is later upgraded to 6.18+, re-evaluate: on 6.18-6.18.31 / 7.0-7.0.8 the render node becomes an escape path until patched (fixed 6.18.32 / 7.0.9 / 7.1-rc3)."
    return
  fi

  # affected-range or unknown -> exposed, pending the CVE engine's version verdict.
  local sev="HIGH"; [[ "$accessible" == false ]] && sev="MEDIUM"
  local kv_clause
  case "$kv_state" in
    affected-range) kv_clause="running kernel ${kver} is >= v6.18, within the CVE-2026-46215 introduced range" ;;
    unknown)        kv_clause="running kernel version '${kver:-unknown}' could not be parsed to confirm the >= v6.18 range — treat as verify-required, not safe" ;;
  esac

  warn "DRM render node(s) reachable from this context (${node_summary}); ${kv_clause}"
  add_finding "drm_render_node_escape_surface" "$sev" \
    "DRM render node reachable — CVE-2026-46215 container-escape precondition present" \
    "DRM device nodes are reachable from this context (${node_summary}). Any process that can open a render node (/dev/dri/renderD*) can reach DRM_IOCTL_GEM_CHANGE_HANDLE, the ioctl affected by CVE-2026-46215 (a use-after-free / TOCTTOU on a GEM object's IDR handles, introduced in v6.18-rc1 for AMD CRIU support). ${kv_clause}. Nodes accessible to the current user: ${acc_list:-none (present but not readable/writable as this user)}." \
    "On an unpatched 6.18+ kernel, an unprivileged process holding a render node can escalate to root on the host kernel; where that node is exposed into a container (GPU passthrough for AI/ML or media workloads), this becomes a container-to-host escape. A public PoC exists and reportedly bypasses the 2022 DirtyPipe mitigation. This probe confirms the reachability precondition only — the authoritative patched/unpatched verdict is the CVE engine's kernel-version check for CVE-2026-46215." \
    "Definitive for the reachability precondition; the kernel-version verdict is produced separately by the config-driven CVE engine (fixed 6.18.32 / 7.0.9 / 7.1-rc3; ioctl removed in 7.1). A present-but-inaccessible node is a weaker (MEDIUM) signal." \
    "1) Patch the host kernel to 6.18.32 / 7.0.9 / 7.1-rc3 or later. 2) Do NOT expose /dev/dri render nodes to containers that do not need GPU access; drop the device mount / GPU device-plugin binding where unnecessary. 3) For GPU workloads that do need it, prioritise patching those nodes and restrict who can schedule onto them. 4) Confirm the kernel-version verdict for CVE-2026-46215 in the CVE section of this report."
}

# ---------------------------------------------------------------------------
# Check 55 — XFS reflink exposure (CVE-2026-64600 RefluXFS)
# RefluXFS is a race in the XFS copy-on-write path: on a reflink-enabled XFS
# volume, an unprivileged local user can overwrite the on-disk contents of any
# file they can read (e.g. /etc/passwd, a setuid-root binary) and gain root.
# Present since v4.11 (2017); needs no capability, module, or sysctl. The
# distinguishing PRECONDITION is the filesystem: an XFS mount with reflink=1
# (the mkfs.xfs default since 2019; default on the RHEL family, Amazon Linux,
# Fedora Server). This probe reports whether such a filesystem is reachable
# from the audited context; the patched/unpatched verdict is the CVE engine's
# kernel-version check for CVE-2026-64600. Read-only: parses /proc/mounts and,
# if available, runs the read-only `xfs_info` query — it never writes.
# ---------------------------------------------------------------------------
check_xfs_reflink_exposure() {
  hdr "55. XFS reflink exposure (CVE-2026-64600 RefluXFS)"

  [[ -r /proc/mounts ]] || { info "/proc/mounts not readable — cannot assess XFS reflink exposure (verify manually with: xfs_info <mount>)"; return; }

  # Collect XFS mount points (device, mountpoint) from /proc/mounts.
  local -a xfs_mps=()
  local dev mp fstype _rest
  while read -r dev mp fstype _rest; do
    [[ "$fstype" == "xfs" ]] && xfs_mps+=("$mp")
  done < /proc/mounts

  if (( ${#xfs_mps[@]} == 0 )); then
    ok "No XFS filesystems reachable from this context — CVE-2026-64600 (RefluXFS) precondition absent"
    return
  fi

  local have_xfs_info=false
  command -v xfs_info >/dev/null 2>&1 && have_xfs_info=true

  local -a reflink_on=() reflink_unknown=()
  local mp
  for mp in "${xfs_mps[@]}"; do
    if [[ "$have_xfs_info" == true ]]; then
      # xfs_info prints a "reflink=1" / "reflink=0" token in the data section.
      local info_out=""
      info_out=$(xfs_info "$mp" 2>/dev/null || true)
      if [[ -n "$info_out" ]]; then
        if grep -q 'reflink=1' <<<"$info_out"; then
          reflink_on+=("$mp")
        elif grep -q 'reflink=0' <<<"$info_out"; then
          :   # reflink explicitly off on this mount
        else
          reflink_unknown+=("$mp")
        fi
      else
        reflink_unknown+=("$mp")
      fi
    else
      reflink_unknown+=("$mp")
    fi
  done

  local n_on=${#reflink_on[@]} n_unk=${#reflink_unknown[@]}

  if (( n_on > 0 )); then
    warn "Reflink-enabled XFS filesystem(s) reachable (${reflink_on[*]}) — CVE-2026-64600 (RefluXFS) precondition present"
    add_finding "xfs_reflink_refluxfs" "HIGH" \
      "Reflink-enabled XFS mount reachable — CVE-2026-64600 (RefluXFS) precondition present" \
      "One or more XFS filesystems reachable from this context have reflink enabled (reflink=1): ${reflink_on[*]}. RefluXFS (CVE-2026-64600) is a race in the XFS copy-on-write direct-I/O path that lets an unprivileged local user redirect a write from a reflinked copy back into the original block, overwriting the on-disk contents of any file they can read — including root-owned config files and setuid-root binaries — with no capability, module, or sysctl required. The write lands below the inode path, so it preserves owner/permissions/timestamps and the setuid bit, persists across reboot, and produces no kernel log output." \
      "Local privilege escalation to root, demonstrated by Qualys within seconds on a stock RHEL 10.2 system by stripping the root password from /etc/passwd. On containers, CI runners and multi-tenant hosts, any low-privilege foothold on a reflink-enabled XFS volume that also holds a writable directory and a high-value target becomes a direct path to host root; where that volume is shared with the host, overwriting host-side files is a container-escape primitive." \
      "This probe confirms the filesystem precondition (XFS + reflink=1) is reachable; the authoritative patched/unpatched verdict is the CVE engine's kernel-version check for CVE-2026-64600 (introduced v4.11; fixed 6.12.96 / 6.18.39 / 7.1.4 and distro backports). Exploitation additionally needs a writable directory and a readable high-value target on the same filesystem — the common default layout." \
      "1) Patch the kernel to a fixed build (6.12.96 / 6.18.39 / 7.1.4 or your distribution's backport — confirm against the vendor advisory). 2) There is no runtime sysctl to disable this; reflink cannot be turned off on a live filesystem. 3) Reduce exposure by not co-locating attacker-writable directories with high-value targets on the same reflink volume, and by removing unnecessary setuid-root binaries. 4) Confirm the kernel-version verdict for CVE-2026-64600 in the CVE section of this report."
  elif (( n_unk > 0 )); then
    info "XFS filesystem(s) reachable (${reflink_unknown[*]}) but reflink status undetermined$( [[ "$have_xfs_info" == false ]] && echo " (xfs_info not available in this context)" ) — RefluXFS (CVE-2026-64600) may apply"
    add_finding "xfs_reflink_status_unknown" "MEDIUM" \
      "XFS filesystem reachable, reflink status undetermined — CVE-2026-64600 (RefluXFS) may apply" \
      "XFS filesystem(s) are reachable from this context (${reflink_unknown[*]}) but their reflink status could not be determined$( [[ "$have_xfs_info" == false ]] && echo " because xfs_info is not available here" ). RefluXFS (CVE-2026-64600) requires an XFS volume with reflink=1, which is the mkfs.xfs default since 2019 and the default on RHEL/CentOS Stream/Oracle/Rocky/AlmaLinux/CloudLinux 8-10, Amazon Linux 2023, Amazon Linux 2 images from Dec 2022, and Fedora Server 31+." \
      "If reflink is enabled (likely on the enterprise-Linux defaults above), an unprivileged local user can overwrite readable files and gain root — see CVE-2026-64600. Undetermined here means verify-required, not safe." \
      "Reflink status can be confirmed from the host with: xfs_info <mount> | grep reflink (reflink=1 means exposed)." \
      "1) Run 'xfs_info <mount>' on the node to confirm reflink status. 2) If reflink=1, patch the kernel to a fixed build (6.12.96 / 6.18.39 / 7.1.4 or distro backport). 3) Confirm the kernel-version verdict for CVE-2026-64600 in the CVE section."
  else
    ok "XFS reachable but reflink not enabled on any mount — CVE-2026-64600 (RefluXFS) precondition absent"
  fi
}

# ---------------------------------------------------------------------------
# Check 56 — net/sched tc-action exposure (CVE-2026-53264)
# CVE-2026-53264 is a use-after-free race in the kernel's traffic-control action
# layer (net/sched/act_api.c, tcf_idr_check_alloc): an RCU/lock mismatch lets a
# lookup raise a refcount on a freed action, giving local root (CVSS 7.8). To
# reach the vulnerable path an unprivileged attacker needs to configure tc
# filters/actions, which requires CAP_NET_ADMIN — obtainable either directly (a
# container holding it) or by creating an unprivileged user+network namespace.
# The tc modules (act_gact, cls_flower) auto-load on first use. This probe
# reports whether that reachability precondition is present; the patched/
# unpatched verdict is the CVE engine's version check for CVE-2026-53264.
# Read-only: reads /proc/self/status, /proc/modules and /lib/modules only.
# ---------------------------------------------------------------------------
check_netsched_actapi_uaf() {
  hdr "56. net/sched tc-action exposure (CVE-2026-53264)"

  # Route 1: does this context already hold CAP_NET_ADMIN (cap 12)?
  local has_net_admin=false capeff=""
  capeff=$(grep -m1 CapEff /proc/self/status 2>/dev/null | awk '{print $2}')
  if [[ "$capeff" =~ ^[0-9a-fA-F]+$ ]]; then
    (( 16#$capeff & (1 << 12) )) && has_net_admin=true
  fi

  # Route 2: can an unprivileged user create a user namespace (-> CAP_NET_ADMIN
  # in a fresh net namespace)? check 44 already resolved this into USERNS_RESTRICTED.
  local userns_restricted; userns_restricted=$(get_state USERNS_RESTRICTED)

  # Is the tc-action subsystem usable here? act_gact / cls_flower loaded now, or
  # present as loadable modules (they auto-load on first tc use).
  local tc_loaded=false tc_loadable=false
  if [[ -r /proc/modules ]] && grep -qE '^(act_gact|cls_flower|act_api) ' /proc/modules 2>/dev/null; then
    tc_loaded=true
  fi
  local krel; krel=$(uname -r 2>/dev/null || echo "")
  if [[ -n "$krel" && -d "/lib/modules/${krel}" ]]; then
    if find "/lib/modules/${krel}" \( -name 'act_gact.ko*' -o -name 'cls_flower.ko*' \) -print -quit 2>/dev/null | grep -q .; then
      tc_loadable=true
    fi
  fi
  # act_api is usually built-in; if we cannot see modules at all, treat the
  # subsystem as possibly-usable rather than assuming absent.
  local tc_state="usable"
  if [[ "$tc_loaded" == false && "$tc_loadable" == false ]]; then
    if [[ -r /proc/modules || ( -n "$krel" && -d "/lib/modules/${krel}" ) ]]; then
      tc_state="not-observed"    # we could look and did not find the modules
    else
      tc_state="unknown"         # no visibility into modules from here
    fi
  fi

  # Determine reachability route.
  local route=""
  if [[ "$has_net_admin" == true ]]; then
    route="direct CAP_NET_ADMIN"
  elif [[ "$userns_restricted" == "false" ]]; then
    route="unprivileged user namespaces enabled"
  fi

  if [[ -z "$route" ]]; then
    if [[ "$userns_restricted" == "unknown" ]]; then
      info "No direct CAP_NET_ADMIN here and unprivileged-userns status unknown — CVE-2026-53264 reachability undetermined (verify tc/userns policy on the node)"
    else
      ok "No route to configure tc actions (no CAP_NET_ADMIN, unprivileged user namespaces restricted) — CVE-2026-53264 tc-action path not reachable from this context"
    fi
    return
  fi

  if [[ "$tc_state" == "not-observed" ]]; then
    info "tc-action route present (${route}) but act_gact/cls_flower not observed loaded or loadable here — CVE-2026-53264 lower likelihood; verify on the node"
    add_finding "netsched_actapi_route_only" "MEDIUM" \
      "tc-action reachability route present (${route}) for CVE-2026-53264, tc modules not observed" \
      "A route to configure traffic-control actions exists from this context (${route}), which is the access precondition for CVE-2026-53264 (net/sched act_api use-after-free, CVSS 7.8). However, the act_gact / cls_flower modules were not observed loaded or present as loadable modules here. They frequently auto-load on first tc use, so this reduces but does not eliminate exposure." \
      "If the modules are in fact available on the node, an unprivileged user (via ${route}) can drive the NEWTFILTER/DELFILTER race in tcf_idr_check_alloc() to gain root on the host kernel." \
      "Module visibility from inside a container is limited; confirm on the node with 'ls /lib/modules/$(uname -r)/kernel/net/sched/'." \
      "1) Patch the kernel to a build containing upstream commit 5057e1aca011 (or your distribution's backport). 2) If rootless containers are not required, disable unprivileged user namespaces (kernel.unprivileged_userns_clone=0 / user.max_user_namespaces=0). 3) Drop CAP_NET_ADMIN from containers that do not manage networking. 4) Confirm the kernel-version verdict for CVE-2026-53264 in the CVE section."
    return
  fi

  warn "tc-action configuration reachable (${route}${tc_loaded:+, modules loaded}) — CVE-2026-53264 precondition present"
  add_finding "netsched_actapi_uaf" "HIGH" \
    "tc-action path reachable — CVE-2026-53264 (net/sched act_api UAF) precondition present" \
    "This context can reach traffic-control action configuration via: ${route}. tc-action modules status: loaded=${tc_loaded}, loadable=${tc_loadable}. CVE-2026-53264 is a use-after-free race in net/sched/act_api.c (tcf_idr_check_alloc): when NEWTFILTER and DELFILTER run concurrently, a lookup under the RCU read lock can raise a reference count on an action object that a concurrent delete has already removed from the IDR and freed without an RCU grace period." \
    "Local privilege escalation to root (CVSS 7.8). A public PoC from STAR Labs achieves root; it requires the ability to configure tc (held here via ${route}) plus the CONFIG_NET_ACT_GACT / CONFIG_NET_CLS_FLOWER features, which auto-load. From a container, an unprivileged user with user-namespace access — or a container holding CAP_NET_ADMIN — can trigger the race against the host kernel, making this a container-to-host escalation/escape primitive." \
    "This probe confirms the reachability precondition; the authoritative patched/unpatched verdict is the CVE engine's kernel-version check for CVE-2026-53264. Exploitation is a timing race and may take seconds to minutes." \
    "1) Patch the kernel to a build containing upstream commit 5057e1aca011 ('net/sched: act_api: use RCU with deferred freeing for action lifecycle') or your distribution's backport. 2) If rootless containers are not required, disable unprivileged user namespaces (kernel.unprivileged_userns_clone=0 on Debian/Ubuntu; user.max_user_namespaces=0 on RHEL/Fedora). 3) Drop CAP_NET_ADMIN from workloads that do not manage networking. 4) Confirm the kernel-version verdict for CVE-2026-53264 in the CVE section."
}

# ===========================================================================
# Check 57 — AppArmor confinement depth (mode, profile identity, mediation)
# ---------------------------------------------------------------------------
# Check 11 already answers "is AppArmor applied?" by treating any non-empty,
# non-"unconfined" label as OK. That collapses three materially different
# states into one:
#   * enforce   — rule violations are DENIED
#   * complain  — rule violations are only LOGGED (audit-only; no protection)
#   * unconfined — no profile at all
# It also cannot tell the runtime DEFAULT profile (docker-default /
# cri-containerd.apparmor.d) from a tightened bespoke one, and it does not
# check whether the kernel actually compiled in mount/ptrace/signal mediation
# (older/vendor kernels ship AppArmor WITHOUT mount mediation, silently
# defeating profile rules that assume it). This check fills those gaps.
#
# Read-only: reads /proc/self/attr/{current,apparmor/current} and
# /sys/kernel/security/apparmor/* only. Consumes APPARMOR_STATE, CAP_SYS_ADMIN
# and RUNC_LSM_BYPASS from the state registry. Publishes APPARMOR_MODE.
# ===========================================================================
check_apparmor_confinement_depth() {
  hdr "57. AppArmor confinement depth (mode / profile / mediation)"

  local aa_state; aa_state=$(get_state APPARMOR_STATE)
  # /proc/self/attr/current is shared with SELinux; only interpret it as an
  # AppArmor label when AppArmor is the LSM actually present/enabled here.
  if [[ "$aa_state" != "enabled" && ! -d /sys/kernel/security/apparmor ]]; then
    info "AppArmor not the active LSM in this context — profile-depth analysis skipped (see check 58 for SELinux, check 59 for the LSM stack)"
    set_state APPARMOR_MODE "n/a"
    return
  fi

  # --- Read the label and split "name (mode)" ------------------------------
  local aa_raw="" aa_name="" aa_mode=""
  if [[ -r /proc/self/attr/apparmor/current ]]; then
    aa_raw=$(cat /proc/self/attr/apparmor/current 2>/dev/null || echo "")
  elif [[ -r /proc/self/attr/current ]]; then
    aa_raw=$(cat /proc/self/attr/current 2>/dev/null || echo "")
  fi
  # Expected forms: "unconfined", "docker-default (enforce)", "prof (complain)"
  if [[ "$aa_raw" =~ ^(.*)\ \((enforce|complain|kill|unconfined)\)$ ]]; then
    aa_name="${BASH_REMATCH[1]}"; aa_mode="${BASH_REMATCH[2]}"
  else
    aa_name="$aa_raw"; aa_mode=""
  fi

  local runc_bypass; runc_bypass=$(get_state RUNC_LSM_BYPASS)
  local bypass_note=""
  [[ "$runc_bypass" == "true" ]] && bypass_note=" NOTE: a vulnerable runc was detected (CVE-2025-52881, check 26), which bypasses AppArmor labels during container setup — treat any enforce-mode profile below as bypassable until runc is patched."

  # --- Classify the mode ----------------------------------------------------
  if [[ -z "$aa_raw" || "$aa_name" == "unconfined" || "$aa_mode" == "unconfined" ]]; then
    # Unconfined is already reported by check 11; escalate only when the
    # container is ALSO privileged, because that pairing is what most of the
    # mount/proc-based escape checks in this report actually rely on.
    local priv; priv=$(get_state CAP_SYS_ADMIN)
    if [[ "$priv" == "true" ]]; then
      warn "AppArmor unconfined AND CAP_SYS_ADMIN held — mount/proc escape paths are unmediated"
      add_finding "apparmor_unconfined_privileged" "HIGH" \
        "AppArmor unconfined while CAP_SYS_ADMIN is held" \
        "This context has no AppArmor profile (label: '${aa_raw:-empty}') and simultaneously holds CAP_SYS_ADMIN. The default docker/containerd AppArmor profile is the control that blocks mount(2), writes under /proc/sys, and remount tricks even when CAP_SYS_ADMIN is present; with it absent, those path-based restrictions do not exist.${bypass_note}" \
        "The combination directly enables the cgroup release_agent escape (check 12), core_pattern write (check 5), and /proc/sys tampering — CAP_SYS_ADMIN supplies the capability and unconfined AppArmor removes the MAC backstop that would otherwise deny the filesystem operations." \
        "High: this is the precondition pairing for several CRITICAL escape vectors elsewhere in this report, not a standalone issue." \
        "Apply an enforce-mode AppArmor profile via securityContext.appArmorProfile (or the runtime default) AND drop CAP_SYS_ADMIN. Either control alone narrows the path; both together close it."
      set_state APPARMOR_MODE "unconfined"
    else
      info "AppArmor unconfined (no CAP_SYS_ADMIN) — already recorded by check 11"
      set_state APPARMOR_MODE "unconfined"
    fi

  elif [[ "$aa_mode" == "complain" ]]; then
    warn "AppArmor profile '$aa_name' is in COMPLAIN mode — violations are logged, not denied"
    add_finding "apparmor_complain_mode" "HIGH" \
      "AppArmor profile '$aa_name' is in complain (audit-only) mode" \
      "The loaded AppArmor profile '$aa_name' is in complain mode: the kernel logs policy violations to the audit log but ALLOWS them to proceed. To an operator checking only whether a profile is 'applied', this looks protected; in practice it provides no access control at all, only telemetry.${bypass_note}" \
      "Every file, mount, capability and network restriction the profile appears to define is inert. An attacker performing an action the profile would 'deny' succeeds anyway, while generating audit noise that may be mistaken for blocked attempts. This defeats the AppArmor-based mitigations other findings in this report assume." \
      "High: the protection is understood to be present by operators but is not enforcing." \
      "Put the profile into enforce mode: 'aa-enforce /etc/apparmor.d/<profile>' or 'apparmor_parser -r' without the complain flag on the host. In Kubernetes ensure the profile is not loaded in complain mode on the node. Re-run this audit to confirm '(enforce)'."
    set_state APPARMOR_MODE "complain"

  elif [[ "$aa_mode" == "enforce" || -z "$aa_mode" ]]; then
    # Enforcing. Distinguish runtime-default from bespoke, and surface the
    # bypass note if runc is vulnerable.
    local is_default=false
    case "$aa_name" in
      docker-default|cri-containerd.apparmor.d|crio-default|lxc-container-default*) is_default=true ;;
    esac
    if [[ "$runc_bypass" == "true" ]]; then
      warn "AppArmor profile '$aa_name' is enforcing, but a vulnerable runc can bypass it (CVE-2025-52881)"
      add_finding "apparmor_enforce_runc_bypassable" "MEDIUM" \
        "AppArmor enforcing ('$aa_name') but bypassable via vulnerable runc (CVE-2025-52881)" \
        "The AppArmor profile '$aa_name' is in enforce mode, which is the desired state. However, check 26 detected a runc version vulnerable to CVE-2025-52881, which bypasses AppArmor and SELinux labelling during the container mount phase. The profile is therefore not a reliable backstop until runc is patched." \
        "An attacker who can spawn containers can sidestep this profile's rules regardless of how tightly it is written, reaching the core_pattern / sysrq-trigger primitives the profile would otherwise deny." \
        "Medium: the profile is correct but its guarantee is currently void due to the runtime CVE." \
        "Patch runc to >= 1.2.8 / 1.3.3 / 1.4.0-rc.3 (see check 26). The profile itself needs no change once the runtime is fixed."
      set_state APPARMOR_MODE "enforce-bypassable"
    elif [[ "$is_default" == true ]]; then
      info "AppArmor enforcing with runtime-default profile: $aa_name"
      add_finding "apparmor_runtime_default_profile" "INFO" \
        "AppArmor enforcing with the runtime-default profile ('$aa_name')" \
        "The container is confined by the container runtime's built-in default AppArmor profile ('$aa_name') in enforce mode. This is a reasonable baseline that blocks the most common path-based escapes (writes to /proc/sys, raw mount). It is NOT a workload-tailored profile, so it permits everything the runtime authors judged broadly safe rather than only what this specific workload needs." \
        "Low. The default profile is effective against generic escapes but does not constrain application-specific abuse (e.g. a workload that legitimately has broad file access). Defence-in-depth only." \
        "Informational — recorded for context." \
        "For sensitive workloads, load a bespoke enforce-mode profile that allowlists only the paths, capabilities and mounts the workload requires, rather than relying on the runtime default."
      set_state APPARMOR_MODE "enforce-default"
    else
      ok "AppArmor enforcing with custom profile: $aa_name"
      set_state APPARMOR_MODE "enforce-custom"
    fi
  fi

  # --- Mediation features compiled into the kernel --------------------------
  # If mount mediation is absent, profile mount rules are meaningless — this is
  # a common gap on older/vendor kernels and directly weakens mount-based
  # escape defences even when a profile is loaded and enforcing.
  local feat_dir="/sys/kernel/security/apparmor/features"
  if [[ -d "$feat_dir" ]]; then
    local missing=()
    [[ -e "$feat_dir/mount"   ]] || missing+=("mount")
    [[ -e "$feat_dir/ptrace"  ]] || missing+=("ptrace")
    [[ -e "$feat_dir/signal"  ]] || missing+=("signal")
    [[ -e "$feat_dir/network" || -e "$feat_dir/network_v8" ]] || missing+=("network")
    if (( ${#missing[@]} > 0 )); then
      warn "AppArmor mediation NOT compiled in for: ${missing[*]} — profile rules for these are inert"
      add_finding "apparmor_missing_mediation" "MEDIUM" \
        "AppArmor kernel mediation missing for: ${missing[*]}" \
        "The AppArmor features directory ($feat_dir) shows this kernel does not mediate: ${missing[*]}. Any rule in a loaded profile that targets an unmediated class is silently ignored by the kernel — for example, without 'mount' mediation, a profile's deny-mount rules do nothing." \
        "If 'mount' is among the missing classes, mount-based escape vectors (cgroup release_agent in check 12, remount of /proc/sys) are not constrained by AppArmor even under an enforcing profile. Missing 'ptrace'/'signal' mediation weakens cross-process isolation between containers sharing a profile." \
        "Medium: it hollows out an otherwise-enforcing profile for the affected classes." \
        "Use a kernel built with full AppArmor mediation (mainstream distro kernels since ~4.x include mount mediation). Verify with 'ls $feat_dir'. Where mediation cannot be added, compensate with seccomp (block mount(2)) and a dropped capability set."
    else
      ok "AppArmor kernel mediation present: mount, ptrace, signal, network"
    fi
  fi
}

# ===========================================================================
# Check 58 — SELinux process domain & MCS separation
# ---------------------------------------------------------------------------
# Check 11 reports the SELinux MODE (enforcing/permissive/disabled) but not the
# DOMAIN the current process runs in, nor whether MCS categories isolate this
# container from its neighbours. Two enforcing systems can be worlds apart:
#   * container_t with a unique category pair (c123,c456) — properly confined
#   * spc_t / unconfined_t, or no categories — effectively unconfined, or no
#     inter-container separation
# This check reads the process context and the container-relevant booleans.
#
# Read-only: reads /proc/self/attr/current, /sys/fs/selinux/booleans/* and (if
# present) getsebool. Consumes SELINUX_MODE and RUNC_LSM_BYPASS. Publishes
# SELINUX_DOMAIN and SELINUX_MCS.
# ===========================================================================
check_selinux_domain_mcs() {
  hdr "58. SELinux domain & MCS separation"

  local se_mode; se_mode=$(get_state SELINUX_MODE)
  if [[ "$se_mode" == "none" || "$se_mode" == "unknown" ]]; then
    info "SELinux not present in this context — domain/MCS analysis skipped (see check 59 for the LSM stack)"
    set_state SELINUX_DOMAIN "n/a"; set_state SELINUX_MCS "n/a"
    return
  fi

  # --- Read the process security context ------------------------------------
  # Format: user_u:role_r:type_t:s0[:c123,c456]
  local ctx="" se_user se_role se_type se_range
  [[ -r /proc/self/attr/current ]] && ctx=$(tr -d '\000' < /proc/self/attr/current 2>/dev/null)
  if [[ -z "$ctx" || "$ctx" != *:*:*:* ]]; then
    info "SELinux ${se_mode}, but process context unreadable/unexpected ('${ctx:-empty}') — cannot classify domain"
    set_state SELINUX_DOMAIN "unknown"; set_state SELINUX_MCS "unknown"
    return
  fi
  se_user="${ctx%%:*}"
  se_role="$(echo "$ctx" | cut -d: -f2)"
  se_type="$(echo "$ctx" | cut -d: -f3)"
  se_range="$(echo "$ctx" | cut -d: -f4-)"

  local runc_bypass; runc_bypass=$(get_state RUNC_LSM_BYPASS)
  local bypass_note=""
  [[ "$runc_bypass" == "true" ]] && bypass_note=" NOTE: a vulnerable runc was detected (CVE-2025-52881, check 26) which bypasses SELinux labelling during container setup — treat the confinement below as bypassable until runc is patched."

  set_state SELINUX_DOMAIN "$se_type"

  # --- Classify the domain --------------------------------------------------
  case "$se_type" in
    unconfined_t|unconfined_service_t)
      warn "SELinux domain is $se_type — effectively unconfined despite enforcing mode"
      add_finding "selinux_unconfined_domain" "HIGH" \
        "SELinux process runs in the unconfined domain ($se_type)" \
        "SELinux is ${se_mode}, but this process runs in '$se_type'. The unconfined domain is written to permit essentially all operations; being in it means the enforcing policy imposes little to no restriction on this container, even though 'getenforce' reports Enforcing.${bypass_note}" \
        "SELinux-based mitigations that assume a confined container domain (blocking host file access, restricting mounts, defeating the runc maskedPaths bypass via labelling) are not in effect for an unconfined process. The 'Enforcing' status is misleading here." \
        "High: gives false assurance — the mode says protected, the domain says otherwise." \
        "Run containers under the container domain (container_t / container_engine_t) rather than unconfined_t. On the container engine, ensure SELinux labelling is enabled (Docker: no --security-opt label=disable; CRI-O/podman: default). Investigate why this workload landed in the unconfined domain."
      ;;
    spc_t)
      warn "SELinux domain is spc_t (super-privileged container) — container SELinux confinement disabled"
      add_finding "selinux_spc_t" "HIGH" \
        "SELinux domain is spc_t (super-privileged container)" \
        "This process runs in 'spc_t', the super-privileged container domain assigned when a container is started with SELinux separation turned off (e.g. --privileged, or --security-opt label=disable). spc_t is largely unconfined by design.${bypass_note}" \
        "The container has host-level SELinux access. Combined with any mount or capability finding elsewhere in this report, there is no SELinux label boundary left to cross to reach host resources." \
        "High: spc_t is the SELinux signature of a container run without label separation." \
        "Remove --privileged / --security-opt label=disable. Let the engine assign container_t with a unique MCS pair. If the workload genuinely needs extra host access, grant specific SELinux policy rather than dropping to spc_t wholesale."
      ;;
    container_t|container_engine_t|svirt_lxc_net_t)
      # Properly confined domain — now check MCS categories for inter-container
      # isolation.
      if [[ "$se_range" != *:c* ]]; then
        warn "SELinux domain $se_type but NO MCS categories ($se_range) — no inter-container isolation"
        add_finding "selinux_no_mcs_categories" "MEDIUM" \
          "SELinux container domain without MCS categories ($se_type, range '$se_range')" \
          "The process is correctly in the container domain '$se_type', but its MCS range is '$se_range' with no category pair (cN,cM). MCS categories are what SELinux uses to isolate one container from another on the same host: each container normally gets a unique pair so it cannot access another's files or processes even though both share the container_t type.${bypass_note}" \
          "Without unique categories, the type-level rules still apply (host confinement holds) but container-to-container separation is lost: a compromised container may read or signal peer containers labelled with the same (or no) category. In multi-tenant nodes this is a lateral-movement path." \
          "Medium: host confinement intact, peer isolation absent." \
          "Ensure the container engine assigns per-container MCS labels (the default for Docker/podman/CRI-O with SELinux enabled). Avoid pinning a fixed --security-opt label=level:s0 across containers. Verify neighbours have distinct category pairs."
      else
        ok "SELinux enforcing, container domain $se_type with MCS categories (${se_range})"
        set_state SELINUX_MCS "$se_range"
      fi
      ;;
    *)
      if [[ "$se_mode" == "enforcing" ]]; then
        info "SELinux enforcing, domain $se_type (non-standard for containers) — verify this is intended"
      else
        info "SELinux ${se_mode}, domain $se_type"
      fi
      ;;
  esac
  [[ "$se_range" == *:c* ]] && set_state SELINUX_MCS "$se_range" || set_state SELINUX_MCS "${se_range:-none}"

  # --- Container-relevant SELinux booleans ----------------------------------
  # A single enabled boolean can widen what container_t may do. Only inspect the
  # handful that matter for escape rather than dumping all booleans.
  if [[ "$se_mode" != "disabled" ]]; then
    local -a hot_bools=(container_manage_cgroup virt_use_execmem virt_sandbox_use_all_caps virt_use_nfs virt_use_samba)
    local b val on=()
    for b in "${hot_bools[@]}"; do
      val=""
      if [[ -r "/sys/fs/selinux/booleans/$b" ]]; then
        # file contains "current pending"; take the current value
        val=$(awk '{print $1}' "/sys/fs/selinux/booleans/$b" 2>/dev/null)
      elif command -v getsebool &>/dev/null; then
        val=$(getsebool "$b" 2>/dev/null | awk '{print $3}')
        [[ "$val" == "on" ]] && val=1; [[ "$val" == "off" ]] && val=0
      fi
      [[ "$val" == "1" ]] && on+=("$b")
    done
    if (( ${#on[@]} > 0 )); then
      warn "Escape-relevant SELinux booleans enabled: ${on[*]}"
      add_finding "selinux_hot_booleans" "MEDIUM" \
        "Escape-relevant SELinux booleans are enabled: ${on[*]}" \
        "One or more SELinux booleans that widen container permissions are enabled: ${on[*]}. For example, container_manage_cgroup lets a container write the cgroup filesystem (feeding the release_agent escape), and virt_use_execmem permits writable+executable memory. Booleans override the base policy without changing the domain, so an otherwise-confined container_t can be materially loosened by a single toggle." \
        "Depending on which are set, this can re-open mount/cgroup/exec-mem paths that the container policy would normally deny, increasing the exploitability of other findings (notably check 12 when container_manage_cgroup is on)." \
        "Medium: policy is enforcing but selectively relaxed." \
        "Review each enabled boolean with 'getsebool <name>' and disable those not required: 'setsebool -P <name> off'. Prefer granting narrow custom policy over broad booleans."
    else
      ok "No escape-relevant SELinux booleans enabled (checked: ${hot_bools[*]})"
    fi
  fi
}

# ===========================================================================
# Check 59 — Active LSM stack composition
# ---------------------------------------------------------------------------
# /sys/kernel/security/lsm lists the LSMs actually active in the kernel, in
# order (e.g. "capability,lockdown,yama,apparmor,bpf"). This disambiguates a
# surprisingly common situation: the MAC USERSPACE is installed (getenforce or
# apparmor_parser present) but the MAC LSM is not in the active stack — so no
# mandatory access control is actually enforced. It also reveals lockdown and
# the BPF LSM. Cheap read, high clarifying value.
#
# Read-only: reads /sys/kernel/security/lsm only. Consumes SELINUX_MODE and
# APPARMOR_STATE. Publishes LSM_STACK and LSM_MAC_ACTIVE.
# ===========================================================================
check_lsm_stack() {
  hdr "59. Active LSM stack composition"

  local lsm_file="/sys/kernel/security/lsm"
  if [[ ! -r "$lsm_file" ]]; then
    info "$lsm_file not readable in this context — cannot enumerate the active LSM stack"
    set_state LSM_STACK "unknown"; set_state LSM_MAC_ACTIVE "unknown"
    return
  fi

  local stack; stack=$(cat "$lsm_file" 2>/dev/null)
  set_state LSM_STACK "$stack"
  info "Active LSMs (in order): $stack"

  # Is a MAC LSM actually in the active stack?
  local mac_active=false
  [[ ",$stack," == *",selinux,"* || ",$stack," == *",apparmor,"* || ",$stack," == *",smack,"* || ",$stack," == *",tomoyo,"* ]] && mac_active=true
  set_state LSM_MAC_ACTIVE "$mac_active"

  # Userspace present but MAC LSM not active = installed-but-inactive gap.
  local se_mode; se_mode=$(get_state SELINUX_MODE)
  local aa_state; aa_state=$(get_state APPARMOR_STATE)
  local userspace_present=false
  { command -v getenforce &>/dev/null || command -v apparmor_parser &>/dev/null || [[ "$se_mode" != "none" || "$aa_state" != "unknown" ]]; } && userspace_present=true

  if [[ "$mac_active" == false ]]; then
    if [[ "$userspace_present" == true ]]; then
      warn "No MAC LSM in the active stack, yet MAC userspace/config is present — installed but NOT enforcing"
      add_finding "lsm_mac_installed_inactive" "HIGH" \
        "MAC tooling present but no MAC LSM active in the kernel stack" \
        "The active LSM stack is '$stack', which contains no mandatory-access-control module (no selinux/apparmor/smack/tomoyo). Yet MAC userspace or configuration is present on this system (getenforce/apparmor_parser installed, or a configured mode was observed). This is the classic 'looks protected, isn't' state: tools and config exist, but the kernel is not loading any MAC LSM — typically because 'security=' / 'lsm=' on the kernel command line omits it, or the LSM was compiled out." \
        "No mandatory access control is enforced at all, regardless of profile files, SELinux policy packages, or per-pod appArmorProfile settings. Every MAC-based mitigation referenced elsewhere in this report is void." \
        "High: MAC is assumed present by operators and by other controls, but is absent from the kernel." \
        "Add the MAC module to the kernel command line (e.g. 'lsm=...,apparmor' or 'security=selinux' plus 'selinux=1'), ensure the module is built into the kernel, and reboot. Verify 'cat $lsm_file' lists the intended MAC LSM afterwards."
    else
      info "No MAC LSM active and no MAC userspace present (stack: $stack) — consistent with a MAC-less host (common on minimal Debian/Ubuntu/Alpine)"
    fi
  else
    ok "MAC LSM present in the active stack (stack: $stack)"
  fi

  # Informational: note lockdown and the BPF LSM if present.
  [[ ",$stack," == *",lockdown,"* ]] && info "Kernel lockdown LSM active — restricts some root-to-kernel paths (/dev/mem, kprobes, module loading)"
  [[ ",$stack," == *",bpf,"* ]] && info "BPF LSM active — programmable policy hooks may be in use"
  [[ ",$stack," == *",yama,"* ]] && info "Yama LSM active — ptrace scope restrictions available (see check 10)"
}

# ---------------------------------------------------------------------------
# Check 60 — KVM/x86 shadow-MMU guest-to-host / LPE exposure
#            (CVE-2026-64561 Zapscape, CVE-2026-53359 Januscape)
# Parallels check 51 (arm64 ITScape) for the x86 side. Both Zapscape and
# Januscape are use-after-frees in KVM/x86's shadow-MMU code, already tracked by
# the CVE engine as kernel_version entries. This adds the missing BEHAVIOURAL
# reachability signal the arm64 check already provides:
#   - The classic path is guest(L1)->host, needing nested virt exposed to an
#     untrusted guest.
#   - BUT on RHEL / AlmaLinux / Rocky / CloudLinux families /dev/kvm is
#     world-writable (0666), so ANY local user — including a process inside a
#     container that has /dev/kvm exposed — can create a throwaway VM and drive
#     the shadow-MMU bug against the host kernel: a direct local-root LPE and a
#     container-escape primitive, not merely a nested-virt curiosity.
# READ-ONLY: uname, stat/-w on /dev/kvm, /proc/modules, and
# /sys/module/kvm_*/parameters/nested. No /dev/kvm open(), no KVM ioctls, no VM
# is created.
# ---------------------------------------------------------------------------
check_kvm_x86_shadow_mmu_exposure() {
  hdr "60. KVM/x86 shadow-MMU exposure (CVE-2026-64561 Zapscape / CVE-2026-53359 Januscape)"

  local arch
  arch=$(uname -m 2>/dev/null || echo "unknown")
  if [[ "$arch" != "x86_64" && "$arch" != "amd64" ]]; then
    ok "Host architecture is ${arch} — CVE-2026-64561 / CVE-2026-53359 (x86-only) not applicable (see check 51 for arm64 ITScape)"
    return
  fi

  # /dev/kvm reachability + writability from THIS context (read-only checks).
  if [[ ! -e /dev/kvm ]]; then
    ok "x86 context without /dev/kvm reachable — KVM shadow-MMU escape path not exposed here"
    return
  fi

  # Permission string and world-writability, read-only.
  local kvm_perms kvm_mode world_writable=false writable_by_me=false
  kvm_perms=$(stat -c '%A %a %U:%G' /dev/kvm 2>/dev/null || echo "unknown")
  kvm_mode=$(stat -c '%a' /dev/kvm 2>/dev/null || echo "")
  # World-writable if the last octal digit has the write bit (2).
  if [[ -n "$kvm_mode" && "${kvm_mode: -1}" =~ [2367] ]]; then world_writable=true; fi
  [[ -w /dev/kvm ]] && writable_by_me=true

  # Which vendor backend + is nested virt enabled (the classic guest->host path).
  local vendor="unknown" nested="unknown"
  if grep -q '^kvm_intel ' /proc/modules 2>/dev/null; then
    vendor="Intel (kvm_intel)"
    nested=$(cat /sys/module/kvm_intel/parameters/nested 2>/dev/null || echo "unknown")
  elif grep -q '^kvm_amd ' /proc/modules 2>/dev/null; then
    vendor="AMD (kvm_amd)"
    nested=$(cat /sys/module/kvm_amd/parameters/nested 2>/dev/null || echo "unknown")
  fi
  local nested_note=""
  case "$nested" in
    Y|1) nested_note="nested virtualization ENABLED (${vendor}) — guest->host path is reachable" ;;
    N|0) nested_note="nested virtualization disabled (${vendor}) — guest->host path needs it enabled, but the /dev/kvm LPE path does not" ;;
    *)   nested_note="nested-virt state unknown (${vendor})" ;;
  esac

  # Are we in a container? Direct read-only heuristic (no state key is published
  # for this by the tool). Standard markers only.
  local in_container="unknown"
  if [[ -e /.dockerenv || -e /run/.containerenv ]] || \
     grep -qaE '(docker|kubepods|containerd|libpod|lxc)' /proc/1/cgroup 2>/dev/null; then
    in_container="true"
  fi

  if [[ "$writable_by_me" == true ]]; then
    # The strongest signal: this very context can write /dev/kvm, so it can
    # create a VM and drive the shadow-MMU UAF. On a container this is the
    # escape precondition; on a host it is the local-root LPE precondition.
    warn "/dev/kvm is WRITABLE from this context (${kvm_perms}) — KVM shadow-MMU LPE/escape precondition present"
    add_finding "kvm_x86_devkvm_writable" "HIGH" \
      "/dev/kvm writable from this context — reachable KVM/x86 shadow-MMU escape surface (Zapscape/Januscape)" \
      "This x86_64 context can WRITE /dev/kvm (${kvm_perms}). /dev/kvm is the interface for creating a VM, which is the entry point to KVM's shadow-MMU code targeted by CVE-2026-64561 (Zapscape) and CVE-2026-53359 (Januscape). ${nested_note}.$( [[ "$world_writable" == true ]] && echo ' /dev/kvm is world-writable (0666) — the default on RHEL / AlmaLinux / Rocky / CloudLinux families, where any local user can reach this surface.') $( [[ "$in_container" == "true" ]] && echo 'This context appears to be a container, so /dev/kvm has been exposed into the container — a device that should almost never be present in an application container.')" \
      "An attacker who can write /dev/kvm can create a throwaway guest and drive the shadow-MMU use-after-free without needing to already be inside a nested guest. On a container with /dev/kvm exposed this is a container-to-host escape; on a shared host (RHEL-family 0666) it is a local unprivileged-to-root LPE. Both Zapscape and Januscape then yield host code execution at kernel/root privilege." \
      "This probe confirms the reachability precondition (writable /dev/kvm), not the patch level — combine with the CVE engine's kernel-version verdict for CVE-2026-64561 and CVE-2026-53359. Public PoCs exist for both." \
      "1) Do NOT expose /dev/kvm to application containers — remove the device mount. 2) On hosts, restrict /dev/kvm to a trusted 'kvm' group instead of 0666 (e.g. a udev rule setting mode 0660 group kvm) so unprivileged users cannot open it. 3) Patch the host kernel for both CVEs: Zapscape commit 2abd5287f083, Januscape commit 81ccda30b4e8 (plus companion CVE-2026-46113 commit 0cb2af2ea66a) — the 2026-08-03 / 2026-07-04 stable batches or vendor backports. 4) Where nested virt is not required, disable it (kvm_intel/kvm_amd nested=0)."
  elif [[ "$world_writable" == true ]]; then
    # World-writable on the host but not writable by us (e.g. we lack the raw
    # perms in this namespace) — still the RHEL-family LPE precondition for any
    # local user on the host.
    warn "/dev/kvm is world-writable (${kvm_perms}) — RHEL-family LPE precondition for any local user"
    add_finding "kvm_x86_devkvm_world_writable" "HIGH" \
      "/dev/kvm world-writable (0666) — any local user can reach the KVM/x86 shadow-MMU surface (Zapscape/Januscape)" \
      "/dev/kvm on this x86_64 host is world-writable (${kvm_perms}) — the default configuration on RHEL / AlmaLinux / Rocky / CloudLinux families. Any local user can open it to create a VM and reach the shadow-MMU code affected by CVE-2026-64561 (Zapscape) and CVE-2026-53359 (Januscape). ${nested_note}." \
      "On these distributions the KVM/x86 shadow-MMU UAFs are exploitable as a straightforward local privilege escalation to root by any unprivileged user, independent of whether nested virtualization is exposed to guests — the world-writable device removes the 'must already be in a guest' precondition." \
      "Reachability precondition only; confirm patch status via the CVE engine's kernel-version result for both CVEs." \
      "1) Restrict /dev/kvm to a trusted 'kvm' group (udev rule, mode 0660) rather than 0666. 2) Patch the host kernel for Zapscape (commit 2abd5287f083) and Januscape (commit 81ccda30b4e8 + companion CVE-2026-46113 commit 0cb2af2ea66a). 3) Disable nested virt where unneeded."
  elif [[ "$nested" == "Y" || "$nested" == "1" ]]; then
    # Not writable by us and not world-writable, but nested virt is on: the
    # classic guest->host escape path for tenants who legitimately run VMs.
    info "x86 KVM host with nested virtualization enabled (${vendor}) — classic Zapscape/Januscape guest->host path present"
    add_finding "kvm_x86_nested_enabled" "MEDIUM" \
      "x86 KVM host exposes nested virtualization — Zapscape/Januscape guest-to-host path present" \
      "This x86_64 host has /dev/kvm present (${kvm_perms}) and nested virtualization enabled (${vendor}). CVE-2026-64561 (Zapscape) and CVE-2026-53359 (Januscape) are shadow-MMU use-after-frees a malicious L1 guest with kernel (root) privilege can use to execute code on the host." \
      "A tenant with root in their own nested guest can escape to the host and compromise every co-located VM. Most relevant to multi-tenant x86 clouds and VM-isolated container runtimes (Kata, Firecracker-style microVMs) that expose nested virt to untrusted guests." \
      "Platform-exposure signal, not a patch check; combine with the CVE engine's kernel-version verdict for both CVEs." \
      "1) Patch the host kernel (Zapscape commit 2abd5287f083; Januscape commit 81ccda30b4e8 + CVE-2026-46113 commit 0cb2af2ea66a). 2) Until patched, disable nested virt for untrusted tenants (kvm_intel/kvm_amd nested=0). 3) Restrict /dev/kvm to trusted users."
  else
    ok "x86 /dev/kvm present (${kvm_perms}) but not writable here and not world-writable, nested virt not enabled — KVM shadow-MMU escape surface not reachable from this context"
  fi
}

# ===========================================================================
# --network: unauthenticated network-service detection (opt-in, connect-only)
# ---------------------------------------------------------------------------
# Runs ONLY when --network is passed. Everything here is connect-and-identify:
# it opens a TCP connection, sends a single read-only protocol command (PING /
# INFO / version / GET /version), reads the banner, and closes. It performs NO
# writes, NO CONFIG changes, NO auth brute-forcing, NO keyspace access — it
# stops at "reachable and unauthenticated", which is the finding. Actually
# exploiting an open Redis/etcd/Docker API is left to the operator, in scope.
#
# Scope discipline: it probes only targets the Pod is already wired to or
# adjacent to — 127.0.0.1, the node/default-gateway IP, and the Kubernetes
# service endpoints injected into the Pod's own environment (*_SERVICE_HOST /
# *_SERVICE_PORT). It does NOT sweep arbitrary CIDRs (that would be scanning the
# client's network and needs separate authorisation). IMDS (check 15), kubelet
# and SA-token RBAC are already covered by their own checks and not repeated.
# ===========================================================================

# Low-level: TCP connect within a timeout. Host/port passed as positional args
# to the inner shell (never string-interpolated) to avoid any injection.
_net_connect() {
  local host="$1" port="$2" t="${3:-2}"
  timeout "$t" bash -c 'exec 3<>/dev/tcp/"$0"/"$1"' "$host" "$port" 2>/dev/null
}

# Low-level: send a payload, read the response, bounded by a timeout.
_net_raw() {
  local host="$1" port="$2" payload="$3" t="${4:-2}"
  timeout "$t" bash -c '
    exec 3<>/dev/tcp/"$0"/"$1" 2>/dev/null || exit 1
    printf "%b" "$2" >&3
    cat <&3 2>/dev/null
  ' "$host" "$port" "$payload" 2>/dev/null
}

# Low-level: HTTP(S) GET (curl), read-only, short timeouts, -k for self-signed.
_net_http() {
  local url="$1" t="${2:-3}"
  command -v curl >/dev/null 2>&1 || return 2
  curl -sk --max-time "$t" --connect-timeout 2 "$url" 2>/dev/null
}

# --- per-service identifiers (all read-only) --------------------------------
# Each echoes a verdict token or nothing.
_probe_redis() {   # INFO is refused pre-auth when requirepass is set → clean auth test
  local r; r=$(_net_raw "$1" "$2" 'INFO server\r\n' 2)
  if   [[ "$r" == *"redis_version"* ]]; then echo "UNAUTH"
  elif [[ "$r" == *"NOAUTH"* || "$r" == *"authentication required"* ]]; then echo "AUTH"
  fi
}
_probe_memcached() {   # memcached has no native auth; a version reply == open
  local r; r=$(_net_raw "$1" "$2" 'version\r\n' 2)
  [[ "$r" == VERSION\ * ]] && echo "UNAUTH"
}
_probe_etcd() {   # v2 & v3 both answer /version and /health over HTTP
  local v; v=$(_net_http "http://$1:$2/version" 3)
  [[ "$v" == *"etcdserver"* || "$v" == *"etcdcluster"* ]] && echo "UNAUTH"
}
_probe_docker() {   # 2375 plaintext (or 2376 TLS via https) daemon API
  local v; v=$(_net_http "http://$1:$2/version" 3)
  [[ "$v" == *'"ApiVersion"'* || "$v" == *'"GoVersion"'* ]] && { echo "UNAUTH"; return; }
  v=$(_net_http "https://$1:$2/version" 3)
  [[ "$v" == *'"ApiVersion"'* ]] && echo "UNAUTH-TLS"
}
_probe_elasticsearch() {
  local v; v=$(_net_http "http://$1:$2/" 3)
  [[ "$v" == *'"cluster_name"'* || "$v" == *"You Know, for Search"* ]] && echo "UNAUTH"
}
_probe_mongo() {   # modern Mongo needs the new wire protocol; connect-detect + verify note
  _net_connect "$1" "$2" 2 && echo "OPEN"
}

# Emit a finding for a positively-identified unauthenticated service.
_net_finding() {
  local svc="$1" host="$2" port="$3" verdict="$4"
  case "$svc:$verdict" in
    redis:UNAUTH)
      crit "Unauthenticated Redis at ${host}:${port} — INFO returned without AUTH"
      add_finding "net_redis_unauth_${host}_${port}" "HIGH" \
        "Unauthenticated Redis reachable at ${host}:${port}" \
        "A Redis instance at ${host}:${port} answered INFO with no authentication (returned redis_version). Reachable from this Pod's network position." \
        "Open Redis is a well-known RCE primitive: an attacker can use CONFIG SET dir + dbfilename to write a cron entry, an SSH authorized_keys file, or a webshell to the Redis host's filesystem, or load a malicious module — gaining code execution on the Redis host and a lateral pivot inside the cluster." \
        "High — reachable, unauthenticated, and a direct RCE-on-the-Redis-host primitive." \
        "Require authentication (requirepass / ACLs), bind Redis to the minimum necessary interfaces, apply a NetworkPolicy so only intended Pods can reach it, and disable/rename dangerous commands (CONFIG, MODULE, SLAVEOF). This tool stops at detection — exploitation (write-to-disk) is left to the operator within scope." ;;
    redis:AUTH)
      info "Redis reachable at ${host}:${port} but requires authentication (lower risk)" ;;
    memcached:UNAUTH)
      warn "Unauthenticated Memcached at ${host}:${port} — version returned without auth"
      add_finding "net_memcached_unauth_${host}_${port}" "MEDIUM" \
        "Unauthenticated Memcached reachable at ${host}:${port}" \
        "A Memcached instance at ${host}:${port} returned its version banner with no authentication (Memcached has no native auth in its classic text protocol)." \
        "Any Pod that can reach it can read and overwrite all cached data (potential session/token theft or cache poisoning) and, if reachable off-cluster, it is a UDP reflection/amplification source." \
        "Medium — data disclosure/poisoning and amplification exposure." \
        "Restrict Memcached with a NetworkPolicy to intended clients only, bind to localhost where it is a sidecar, disable the UDP listener (-U 0), and prefer the SASL-authenticated binary protocol if supported." ;;
    etcd:UNAUTH)
      crit "Unauthenticated etcd at ${host}:${port} — /version answered without auth"
      add_finding "net_etcd_unauth_${host}_${port}" "CRITICAL" \
        "Unauthenticated etcd reachable at ${host}:${port}" \
        "An etcd endpoint at ${host}:${port} answered /version with no client authentication. etcd is the backing store for the entire Kubernetes cluster state." \
        "Unauthenticated etcd access means read (and potentially write) of every Kubernetes object, INCLUDING ALL SECRETS in the cluster (service-account tokens, TLS keys, registry creds) — an effective full cluster compromise, and a path to impersonating any workload or the control plane." \
        "Critical — direct disclosure of all cluster secrets and control-plane state." \
        "Enable etcd client cert authentication and TLS (--client-cert-auth, --trusted-ca-file), never expose etcd beyond the control-plane nodes, and apply a NetworkPolicy/firewall so no workload Pod can reach 2379/2380. Rotate all secrets if exposure is confirmed." ;;
    docker:UNAUTH|docker:UNAUTH-TLS)
      crit "Unauthenticated Docker daemon API at ${host}:${port} — /version answered without auth"
      add_finding "net_docker_api_unauth_${host}_${port}" "CRITICAL" \
        "Unauthenticated Docker Engine API reachable at ${host}:${port}" \
        "The Docker daemon REST API at ${host}:${port} answered /version with no authentication$( [[ "$verdict" == UNAUTH-TLS ]] && echo ' (over TLS, but no client-cert enforcement)')." \
        "The Docker API is root-equivalent on its host: an attacker can create a container that bind-mounts the host root filesystem and chroots into it, or runs --privileged, achieving immediate code execution as root on the Docker host — a full container-to-host / node compromise." \
        "Critical — remote, unauthenticated, root-on-host." \
        "Never expose the Docker daemon on a network socket without mutual TLS (2376 + --tlsverify); prefer the local unix socket with restricted permissions. Apply a NetworkPolicy/firewall so workload Pods cannot reach 2375/2376. If this is reachable from a Pod, treat the node as compromised until proven otherwise." ;;
    elasticsearch:UNAUTH)
      warn "Unauthenticated Elasticsearch at ${host}:${port} — cluster info returned without auth"
      add_finding "net_es_unauth_${host}_${port}" "HIGH" \
        "Unauthenticated Elasticsearch reachable at ${host}:${port}" \
        "An Elasticsearch/OpenSearch node at ${host}:${port} returned cluster information with no authentication." \
        "Any Pod that can reach it can read and modify all indexed data (frequently logs, PII, and application secrets), and depending on version/config may reach scripting or snapshot features usable for further compromise." \
        "High — bulk data disclosure and tampering." \
        "Enable the security plugin / authentication (X-Pack security or OpenSearch security), bind to internal interfaces only, and apply a NetworkPolicy limiting access to intended clients." ;;
    mongo:OPEN)
      info "MongoDB port reachable at ${host}:${port} — auth NOT verified by this tool"
      add_finding "net_mongo_open_${host}_${port}" "LOW" \
        "MongoDB port reachable at ${host}:${port} (authentication not verified)" \
        "A MongoDB port at ${host}:${port} accepted a TCP connection. This tool does not implement the MongoDB wire protocol, so it reports reachability only — it did NOT confirm whether authentication is required." \
        "If the instance permits unauthenticated access (a common misconfiguration), any Pod that can reach it can read and modify all databases. Reachability from a workload Pod is itself a segmentation concern." \
        "Low as reported (reachability only) — escalates to HIGH if manual verification finds no auth." \
        "Manually verify with an in-scope client (e.g. mongosh --eval 'db.adminCommand({connectionStatus:1})'); enable authentication (--auth) and SCRAM users, bind to internal interfaces, and apply a NetworkPolicy. This tool intentionally stops at reachability rather than speaking the wire protocol." ;;
  esac
}

check_network_unauth_services() {
  [[ "${NETWORK_PROBE:-false}" == true ]] || return
  hdr "61. Unauthenticated network services (--network active probe)"
  info "ACTIVE PROBING ENABLED (--network): connect-and-identify only — no writes, no exploitation. Confirm all targets are within your engagement scope."

  if ! command -v timeout >/dev/null 2>&1; then
    warn "'timeout' not available — skipping network probes to avoid hangs"
    return
  fi

  # --- build the target host list (scoped, non-sweeping) --------------------
  local -a hosts=("127.0.0.1")
  local gw; gw=$(ip route 2>/dev/null | awk '/^default/{print $3; exit}')
  [[ -z "$gw" ]] && gw=$(awk '$2=="00000000"{printf "%d.%d.%d.%d","0x"substr($3,7,2),"0x"substr($3,5,2),"0x"substr($3,3,2),"0x"substr($3,1,2); exit}' /proc/net/route 2>/dev/null)
  [[ -n "$gw" && "$gw" != "127.0.0.1" ]] && hosts+=("$gw")

  info "Probing hosts: ${hosts[*]} (localhost + node/default-gateway) plus injected service endpoints"

  # Standard data-service ports to try on localhost + gateway.
  # svc:port pairs
  local -a svcports=("redis:6379" "redis:6380" "memcached:11211" "etcd:2379" "docker:2375" "docker:2376" "elasticsearch:9200" "mongo:27017")

  local h sp svc port verdict
  for h in "${hosts[@]}"; do
    for sp in "${svcports[@]}"; do
      svc="${sp%%:*}"; port="${sp##*:}"
      _net_connect "$h" "$port" 1 || continue   # skip closed ports fast
      verdict="$(_probe_${svc} "$h" "$port")"
      [[ -n "$verdict" ]] && _net_finding "$svc" "$h" "$port" "$verdict"
    done
  done

  # --- injected Kubernetes service endpoints (Pod is already wired to these) -
  # Parse NAME_SERVICE_HOST / NAME_SERVICE_PORT pairs from the environment.
  local var name shost sport
  while IFS='=' read -r var val; do
    [[ "$var" == *_SERVICE_HOST ]] || continue
    name="${var%_SERVICE_HOST}"
    shost="$val"
    local portvar="${name}_SERVICE_PORT"
    sport="${!portvar:-}"
    [[ -z "$shost" || -z "$sport" ]] && continue
    [[ "$name" == "KUBERNETES" ]] && continue   # API server handled by RBAC/anon checks elsewhere
    _net_connect "$shost" "$sport" 1 || continue
    # generic identify: try each protocol probe against the endpoint
    for svc in redis memcached etcd docker elasticsearch; do
      verdict="$(_probe_${svc} "$shost" "$sport")"
      [[ -n "$verdict" ]] && { _net_finding "$svc" "$shost" "$sport" "$verdict"; break; }
    done
  done < <(env 2>/dev/null)

  ok "Network service probe complete (connect-and-identify only; no services were modified)"
}

# =============================================================================
# cve_check_engine.sh  —  Config-driven CVE check engine
# Drop-in addition to container_escape_audit.sh
#
# REPLACES the hardcoded check_copy_fail() (check 24) and
# check_dirty_frag() (check 46) with a single config-driven engine that reads
# cve_checks.conf and runs the appropriate test for every CVE entry.
#
# HOW TO INTEGRATE
# ----------------
# 1. Source or paste this file into container_escape_audit.sh, after the
#    existing helper functions and before the MAIN section.
# 2. In MAIN, replace the calls to check_copy_fail and check_dirty_frag with:
#       CVE_CONF="${CVE_CONF:-/etc/container-audit/cve_checks.conf}"
#       run_cve_checks "$CVE_CONF"
#    (The CVE_CONF variable can be overridden at the command line or via env.)
# 3. Add --cve-conf <path> to the CLI parser if desired (see bottom of file).
#
# CONFIG FILE
# -----------
# The engine reads cve_checks.conf (INI-style key=value blocks, blank-line
# separated). See cve_checks.conf for full format documentation.
#
# CHECK TYPES
# -----------
# kernel_version  — Parse uname -r and compare against introduced/fixed_versions.
#                   Flags if the running kernel is in the affected range and
#                   no fixed_version for this series has been reached.
#
# module_loaded   — Check /proc/modules. If any module_names entry is loaded,
#                   flag it.
#
# socket_family   — Try socket(AF, SOCK_TYPE, PROTO) in Python3. Reports if the
#                   socket family is reachable from within the container.
#
# kernel_symbol   — Grep /proc/kallsyms for kallsyms_sym. Reports if the
#                   vulnerable symbol is present and unobfuscated.
#
# compound        — Runs kernel_version + module_loaded + socket_family together
#                   and synthesises a combined severity based on all results.
#                   This is the most thorough check type and should be used for
#                   CVEs where both the kernel version AND module/socket access
#                   are meaningful.
# =============================================================================

# ---------------------------------------------------------------------------
# Default config file location — override via CVE_CONF env var or --cve-conf
# ---------------------------------------------------------------------------
# CVE_CONF default path resolved in MAIN (see bottom of script)

# ---------------------------------------------------------------------------
# _parse_cve_block: read one CVE block from the config into associative array
# Usage: _parse_cve_block declares global CVE_FIELD[key]=value
# ---------------------------------------------------------------------------
declare -A CVE_FIELD

_load_cve_block() {
  # CVE_BLOCK is a newline-separated string of key=value lines
  local block="$1"
  CVE_FIELD=()
  # Fields that are machine-parsed (numbers, versions, enums, lists). For these
  # we strip an inline "  # comment" and surrounding whitespace so authors can
  # annotate them in the config, e.g.  fixed_versions=6.18.16  # backport TBD.
  # Prose fields (what/impact/exploit/rec/notes/name/alias/mitigation) are left
  # byte-for-byte intact, since they legitimately contain '#' characters.
  local _machine_fields=" cve_id cvss severity check_type introduced fixed_versions upstream_fixed upstream_ranges distro_status vendor_defer itw poc_public cisa_kev subsystem module_names socket_af socket_type socket_proto arch component component_affected component_fixed kallsyms_sym "
  local key rest
  while IFS='=' read -r key rest; do
    [[ -z "$key" || "$key" == \#* ]] && continue
    key="${key// /}"
    if [[ "$_machine_fields" == *" $key "* ]]; then
      # Strip a trailing inline comment introduced by whitespace + '#'
      if [[ "$rest" == *[[:space:]]#* ]]; then
        rest="${rest%%[[:space:]]#*}"
      fi
      # Trim leading/trailing whitespace
      rest="${rest#"${rest%%[![:space:]]*}"}"
      rest="${rest%"${rest##*[![:space:]]}"}"
    fi
    CVE_FIELD["$key"]="$rest"
  done <<< "$block"
}

# ---------------------------------------------------------------------------
# _kver_to_int: convert "x.y.z" to a comparable integer (x*1000000 + y*1000 + z)
# Handles "x.y" as "x.y.0"
# ---------------------------------------------------------------------------
_kver_to_int() {
  local ver="$1"
  # Strip any suffix like "-generic", "-aws", rc tags etc
  ver=$(echo "$ver" | grep -oE '^[0-9]+\.[0-9]+(\.[0-9]+)?' || echo "0.0.0")
  local maj min pat
  IFS='.' read -r maj min pat <<< "$ver"
  maj="${maj:-0}"; min="${min:-0}"; pat="${pat:-0}"
  echo $(( maj * 1000000 + min * 1000 + pat ))
}

# ===========================================================================
# ENRICHED VERSION ENGINE  (distro/flavour-aware, scheme-correct comparators)
# ---------------------------------------------------------------------------
# Consumes the enriched schema fields upstream_fixed / distro_status /
# vendor_defer and produces an accurate five-state verdict. Validated against
# the dpkg oracle and known Ubuntu/upstream orderings. Accuracy rule: any
# unparseable version, unmatched flavour, or absent data resolves to UNKNOWN —
# never silently to fixed/not-affected.
# ===========================================================================

# --- scheme-aware comparators (print -1 / 0 / 1) ---------------------------
_ver_cmp_upstream() {
  local a="$1" b="$2"; a="${a#v}"; b="${b#v}"
  local a_main b_main a_rc b_rc
  a_main="${a%%-rc*}"; b_main="${b%%-rc*}"
  if [[ "$a" == *-rc* ]]; then a_rc="${a##*-rc}"; else a_rc="99999"; fi
  if [[ "$b" == *-rc* ]]; then b_rc="${b##*-rc}"; else b_rc="99999"; fi
  local IFS=.; local -a A=($a_main) B=($b_main); local i max=${#A[@]}
  (( ${#B[@]} > max )) && max=${#B[@]}
  for (( i=0; i<max; i++ )); do
    local x="${A[i]:-0}" y="${B[i]:-0}"; x="${x//[!0-9]/}"; y="${y//[!0-9]/}"
    x="${x:-0}"; y="${y:-0}"
    (( 10#$x < 10#$y )) && { echo -1; return; }
    (( 10#$x > 10#$y )) && { echo 1; return; }
  done
  (( 10#$a_rc < 10#$b_rc )) && { echo -1; return; }
  (( 10#$a_rc > 10#$b_rc )) && { echo 1; return; }
  echo 0
}

_ver_cmp_dpkg() {
  local a="$1" b="$2"
  if command -v dpkg >/dev/null 2>&1; then
    if dpkg --compare-versions "$a" lt "$b"; then echo -1; return; fi
    if dpkg --compare-versions "$a" gt "$b"; then echo 1; return; fi
    echo 0; return
  fi
  _dpkg_fallback_cmp "$a" "$b"
}

_dpkg_fallback_cmp() {
  local a="$1" b="$2" ea eb
  [[ "$a" == *:* ]] || a="0:$a"; [[ "$b" == *:* ]] || b="0:$b"
  ea="${a%%:*}"; eb="${b%%:*}"
  (( ea < eb )) && { echo -1; return; }
  (( ea > eb )) && { echo 1; return; }
  _dpkg_cmp_frag "${a#*:}" "${b#*:}"
}

_dpkg_cmp_frag() {
  local a="$1" b="$2"
  while [[ -n "$a" || -n "$b" ]]; do
    local an="" bn=""
    while [[ -n "$a" && "${a:0:1}" =~ [^0-9] ]]; do an+="${a:0:1}"; a="${a:1}"; done
    while [[ -n "$b" && "${b:0:1}" =~ [^0-9] ]]; do bn+="${b:0:1}"; b="${b:1}"; done
    local i max=${#an}; (( ${#bn} > max )) && max=${#bn}
    for (( i=0; i<max; i++ )); do
      local va vb; va=$(_dpkg_char_order "${an:i:1}"); vb=$(_dpkg_char_order "${bn:i:1}")
      (( va < vb )) && { echo -1; return; }
      (( va > vb )) && { echo 1; return; }
    done
    local ad="" bd=""
    while [[ -n "$a" && "${a:0:1}" =~ [0-9] ]]; do ad+="${a:0:1}"; a="${a:1}"; done
    while [[ -n "$b" && "${b:0:1}" =~ [0-9] ]]; do bd+="${b:0:1}"; b="${b:1}"; done
    ad="${ad:-0}"; bd="${bd:-0}"
    local adn=$((10#$ad)) bdn=$((10#$bd))
    (( adn < bdn )) && { echo -1; return; }
    (( adn > bdn )) && { echo 1; return; }
  done
  echo 0
}

_dpkg_char_order() {
  local c="$1"
  [[ -z "$c" ]] && { echo 0; return; }
  [[ "$c" == "~" ]] && { echo -1; return; }
  [[ "$c" =~ [a-zA-Z] ]] && { printf '%d\n' "'$c"; return; }
  printf '%d\n' $(( $(printf '%d' "'$c") + 256 ))
}

_ver_cmp_ubuntu() {
  local a="$1" b="$2" a_up a_rest b_up b_rest
  a_up="${a%%-*}"; a_rest="${a#*-}"; b_up="${b%%-*}"; b_rest="${b#*-}"
  local c; c=$(_ver_cmp_upstream "$a_up" "$b_up"); [[ "$c" != "0" ]] && { echo "$c"; return; }
  local a_abi="${a_rest%%.*}" a_upl="${a_rest#*.}" b_abi="${b_rest%%.*}" b_upl="${b_rest#*.}"
  a_abi="${a_abi//[!0-9]/}"; b_abi="${b_abi//[!0-9]/}"; a_upl="${a_upl//[!0-9]/}"; b_upl="${b_upl//[!0-9]/}"
  a_abi="${a_abi:-0}"; b_abi="${b_abi:-0}"; a_upl="${a_upl:-0}"; b_upl="${b_upl:-0}"
  (( 10#$a_abi < 10#$b_abi )) && { echo -1; return; }
  (( 10#$a_abi > 10#$b_abi )) && { echo 1; return; }
  (( 10#$a_upl < 10#$b_upl )) && { echo -1; return; }
  (( 10#$a_upl > 10#$b_upl )) && { echo 1; return; }
  echo 0
}

# ---------------------------------------------------------------------------
# _normalize_distro_id
# /etc/os-release's ID= field is a machine identifier and frequently does NOT
# match the vendor token cve_checks.conf's distro_status/vendor_defer fields
# use (those were written with the vendor's common name). Left unmapped, this
# silently breaks the match — e.g. Amazon Linux 2/2023 report ID="amzn", but
# every vendor_defer/distro_status row in the conf uses "amazon", so the
# comparison at cve_kernel_verdict()'s `[[ "$d" == "$RUN_DISTRO_ID" ]]` never
# succeeds on a real Amazon Linux host (a common EKS node OS). That vendor's
# rows become dead code and the engine silently falls through to the generic
# 'unknown' verdict instead of the more specific "consult ALAS" guidance.
# Same class of mismatch applies to SUSE (ID="sles", conf token "suse").
# Normalize known aliases in ONE place so new distros only need one entry.
# ---------------------------------------------------------------------------
_normalize_distro_id() {
  local id="$1"
  case "$id" in
    amzn)                                         echo "amazon" ;;
    sles|sled|opensuse-leap|opensuse-tumbleweed)   echo "suse" ;;
    ol)                                            echo "oracle" ;;
    mariner)                                        echo "azurelinux" ;;   # legacy CBL-Mariner 1.0/2.0 ID; Azure Linux 3.0+ already reports ID=azurelinux directly (confirmed against a real /etc/os-release: NAME="Microsoft Azure Linux", VERSION="3.0.20240824", ID=azurelinux)
    *)                                             echo "$id" ;;
  esac
}

# --- running-system detection (sets RUN_* globals; run once) ---------------
RUN_DISTRO_ID=""; RUN_DISTRO_REL=""; RUN_KFLAVOUR=""; RUN_KVER_RAW=""; RUN_KPKG_VER=""
# Populated by check_runtime_versions (check 52); consulted by the CVE-database
# 'manual' check_type dispatch so CVE-2019-5736/CVE-2024-21626 don't render a
# static advisory when the host runc version was already established elsewhere
# in the same run. Empty string = not reachable from this context (unknown).
RUNC_DETECTED_VERSION=""; RUNC_DETECTED_PATH=""
RUNC_VERDICT_CVE_2019_5736=""; RUNC_VERDICT_CVE_2024_21626=""
# containerd: cached by check 52 so the CVE-database 'manual' dispatch for the
# 2026-06 containerd CRI cluster (CVE-2026-50195/53488/53492/53489/47262) can
# consult the already-detected version. CONTAINERD_CRI_VERDICT is branch-aware:
# vulnerable | fixed | "" (unknown / not reachable — never treated as safe).
CONTAINERD_DETECTED_VERSION=""; CONTAINERD_DETECTED_PATH=""
CONTAINERD_CRI_VERDICT=""
# Secondary distro-id alias for hosts whose OS is legitimately covered by
# TWO vendor tokens in cve_checks.conf at once (e.g. RHCOS reports ID=rhcos,
# but is RHEL-based (ID_LIKE="rhel fedora") AND has its own OpenShift-specific
# advisories). A single RUN_DISTRO_ID string can't match both an
# "openshift|..." row and a "rhel|..." row, so cve_kernel_verdict() also
# checks this alias when the primary ID doesn't match. Empty = no alias.
RUN_DISTRO_ID_ALIAS=""
detect_running_system() {
  RUN_KVER_RAW="$(uname -r 2>/dev/null || echo unknown)"
  local suffix="${RUN_KVER_RAW##*-}"
  if [[ "$suffix" =~ ^[a-z][a-z0-9]*$ && "$suffix" != "$RUN_KVER_RAW" ]]; then
    RUN_KFLAVOUR="$suffix"
  else
    RUN_KFLAVOUR="generic"
  fi
  [[ ! "$RUN_KVER_RAW" =~ - ]] && RUN_KFLAVOUR="vanilla"

  RUN_DISTRO_ID="unknown"; RUN_DISTRO_REL="unknown"; RUN_DISTRO_ID_ALIAS=""
  if [[ -r /etc/os-release ]]; then
    RUN_DISTRO_ID="$(awk -F= '/^ID=/{gsub(/"/,"",$2); print $2; exit}' /etc/os-release 2>/dev/null)"
    # RHCOS (OpenShift's node OS) is RHEL-based (ID_LIKE="rhel fedora") but also
    # has its own OpenShift-specific vendor advisories in the conf — surface it
    # as "openshift" (so an openshift|... row matches) while keeping "rhel" as
    # a fallback alias (so a plain rhel|... row still matches when no
    # OpenShift-specific row exists for a given CVE).
    if [[ "$RUN_DISTRO_ID" == "rhcos" ]]; then
      RUN_DISTRO_ID="openshift"
      RUN_DISTRO_ID_ALIAS="rhel"
    else
      RUN_DISTRO_ID="$(_normalize_distro_id "$RUN_DISTRO_ID")"
    fi
    # Family alias from ID_LIKE, so derivatives match family-level vendor_defer
    # rows: RHEL rebuilds (CloudLinux, AlmaLinux, Rocky, Oracle, CentOS Stream)
    # -> rhel; Ubuntu/Debian derivatives -> debian; SUSE derivatives -> suse. A
    # direct ID match still wins; this is only a fallback. (CloudLinux also needs
    # the live-patch check, since KernelCare patches CVEs without a version bump.)
    if [[ -z "$RUN_DISTRO_ID_ALIAS" ]]; then
      local _idlike; _idlike="$(awk -F= '/^ID_LIKE=/{gsub(/"/,"",$2); print $2; exit}' /etc/os-release 2>/dev/null)"
      case " ${RUN_DISTRO_ID} ${_idlike} " in
        *" rhel "*|*" centos "*|*" fedora "*) [[ "$RUN_DISTRO_ID" != "rhel" && "$RUN_DISTRO_ID" != "fedora" ]] && RUN_DISTRO_ID_ALIAS="rhel" ;;
        *" debian "*|*" ubuntu "*) [[ "$RUN_DISTRO_ID" != "debian" && "$RUN_DISTRO_ID" != "ubuntu" ]] && RUN_DISTRO_ID_ALIAS="debian" ;;
        *" suse "*|*" sles "*|*" opensuse "*) [[ "$RUN_DISTRO_ID" != "suse" ]] && RUN_DISTRO_ID_ALIAS="suse" ;;
      esac
    fi
    RUN_DISTRO_REL="$(awk -F= '/^VERSION_ID=/{gsub(/"/,"",$2); print $2; exit}' /etc/os-release 2>/dev/null)"
    if [[ "$RUN_DISTRO_ID" == "debian" ]]; then
      local cn; cn="$(awk -F= '/^VERSION_CODENAME=/{gsub(/"/,"",$2); print $2; exit}' /etc/os-release 2>/dev/null)"
      [[ -n "$cn" ]] && RUN_DISTRO_REL="$cn"
    fi
  fi
  RUN_DISTRO_ID="${RUN_DISTRO_ID:-unknown}"; RUN_DISTRO_REL="${RUN_DISTRO_REL:-unknown}"

  # Running kernel PACKAGE version (what distro_status compares against).
  # Debian/Ubuntu: derive from the installed linux-image package; else uname -r.
  RUN_KPKG_VER="$RUN_KVER_RAW"
  if [[ "$RUN_KFLAVOUR" != "vanilla" ]] && command -v dpkg >/dev/null 2>&1; then
    local pkgver
    pkgver=$(dpkg-query -W -f='${Version}' "linux-image-${RUN_KVER_RAW}" 2>/dev/null)
    if [[ -n "$pkgver" ]]; then
      RUN_KPKG_VER="$pkgver"
    else
      # Fall back to reconstructing Ubuntu's UPSTREAM-ABI.UPLOAD from uname -r,
      # e.g. 6.17.0-35-generic -> need the .upload; query the meta if possible.
      # If we cannot get the packaged version, leave uname-derived and let the
      # comparator/verdict degrade to UNKNOWN rather than guess.
      RUN_KPKG_VER="$RUN_KVER_RAW"
    fi
  fi
}

# --- the five-state verdict ------------------------------------------------
# Prints "<verdict>|<evidence>"  verdict ∈ fixed|vulnerable|not-affected|defer|unknown
# --- NVD-range verdict for vanilla kernels ---------------------------------
# upstream_ranges format (from NVD CPE configuration), space-separated tokens:
#   introduced|<version>            global lower bound; below => not-affected
#   range|<from_incl>|<fixed_excl>  affected interval [from_incl, fixed_excl)
# A vanilla running version V is vulnerable iff it lies within any affected
# range; not-affected if below introduced; fixed otherwise. Uses the validated
# upstream comparator. Applied to VANILLA kernels only — never to distro
# packages (whose base version string does not reflect back-ported fixes).
nvd_vanilla_verdict() {
  local V="$1" ranges="$2" introduced="" tok
  for tok in $ranges; do
    local IFS='|'; local -a f=($tok); unset IFS
    [[ "${f[0]}" == "introduced" ]] && introduced="${f[1]}"
  done
  if [[ -n "$introduced" && "$(_ver_cmp_upstream "$V" "$introduced")" == "-1" ]]; then
    echo "not-affected|vanilla ${V} < introduced ${introduced} (NVD range)"; return
  fi
  for tok in $ranges; do
    local IFS='|'; local -a f=($tok); unset IFS
    [[ "${f[0]}" == "range" ]] || continue
    local from="${f[1]}" fixed="${f[2]}"
    if [[ "$(_ver_cmp_upstream "$V" "$from")" != "-1" && "$(_ver_cmp_upstream "$V" "$fixed")" == "-1" ]]; then
      echo "vulnerable|vanilla ${V} in NVD affected range [${from}, ${fixed}) — upstream fix at ${fixed}"; return
    fi
  done
  echo "not-affected|vanilla ${V} outside all NVD affected ranges (patched-or-never-affected under closed-world model)"
}

cve_kernel_verdict() {
  local up="${CVE_FIELD[upstream_fixed]:-}"
  local ur="${CVE_FIELD[upstream_ranges]:-}"
  local ds="${CVE_FIELD[distro_status]:-}"
  local vd="${CVE_FIELD[vendor_defer]:-}"
  local intro="${CVE_FIELD[introduced]:-0}"
  local running_pkg="${RUN_KPKG_VER:-$RUN_KVER_RAW}"

  if [[ -n "$ds" ]]; then
    local tok
    for tok in $ds; do
      local IFS='|'; local -a f=($tok); unset IFS
      local d="${f[0]}" rel="${f[1]}" flavour status version
      case "${f[2]}" in
        fixed|not-affected|vulnerable) flavour=""; status="${f[2]}"; version="${f[3]:-}" ;;
        *) flavour="${f[2]}"; status="${f[3]}"; version="${f[4]:-}" ;;
      esac
      [[ "$d" == "$RUN_DISTRO_ID" || ( -n "$RUN_DISTRO_ID_ALIAS" && "$d" == "$RUN_DISTRO_ID_ALIAS" ) ]] || continue
      [[ "$rel" == "$RUN_DISTRO_REL" ]] || continue
      [[ -n "$flavour" && "$flavour" != "$RUN_KFLAVOUR" ]] && continue
      case "$status" in
        not-affected) echo "not-affected|distro_status: ${d}/${rel}${flavour:+/$flavour} marked not-affected"; return ;;
        vulnerable)   echo "vulnerable|distro_status: ${d}/${rel}${flavour:+/$flavour} marked vulnerable (no fix in this package line)"; return ;;
        fixed)
          [[ -z "$version" ]] && { echo "unknown|${d}/${rel} says fixed but no version recorded"; return; }
          local cmp
          case "$d" in
            ubuntu) cmp=$(_ver_cmp_ubuntu "$running_pkg" "$version") ;;
            *)      cmp=$(_ver_cmp_dpkg "$running_pkg" "$version") ;;
          esac
          if [[ "$cmp" == "-1" ]]; then
            echo "vulnerable|running ${running_pkg} < fixed ${version} on ${d}/${rel}${flavour:+/$flavour}"
          else
            echo "fixed|running ${running_pkg} >= fixed ${version} on ${d}/${rel}${flavour:+/$flavour}"
          fi
          return ;;
      esac
    done
  fi

  # NOTE: vendor_defer is evaluated LATER (in the heuristic fallback below),
  # AFTER the vanilla version checks and the cross-series "definitely past the
  # fix" promotion. This ordering ensures a DEFINITIVE not-affected verdict
  # (running a newer full mainline series, which is cumulative) wins over
  # "defer to vendor" — deferring a kernel we can already prove is patched would
  # turn a clean pass into needless "verify" noise.

  if [[ "$RUN_KFLAVOUR" == "vanilla" && -n "$ur" ]]; then
    # NVD per-series ranges are the most authoritative upstream signal; use
    # them in preference to the single-point upstream_fixed list when present.
    nvd_vanilla_verdict "$RUN_KVER_RAW" "$ur"
    return
  fi

  if [[ "$RUN_KFLAVOUR" == "vanilla" && -n "$up" ]]; then
    local run_series="${RUN_KVER_RAW%.*}"; run_series="${run_series%%-*}"
    local tok matched_ver="" mainline_ver=""
    for tok in $up; do
      local s="${tok%%:*}" v="${tok#*:}"
      [[ "$s" == "mainline" ]] && { mainline_ver="$v"; continue; }
      [[ "$s" == "$run_series" ]] && matched_ver="$v"
    done
    if [[ -n "$matched_ver" ]]; then
      local cmp; cmp=$(_ver_cmp_upstream "$RUN_KVER_RAW" "$matched_ver")
      [[ "$cmp" == "-1" ]] && echo "vulnerable|vanilla ${RUN_KVER_RAW} < upstream-stable fix ${matched_ver} (series ${run_series})" \
                           || echo "fixed|vanilla ${RUN_KVER_RAW} >= upstream-stable fix ${matched_ver} (series ${run_series})"
      return
    fi
    if [[ -n "$mainline_ver" ]]; then
      local cmp; cmp=$(_ver_cmp_upstream "$RUN_KVER_RAW" "$mainline_ver")
      [[ "$cmp" == "-1" ]] && echo "vulnerable|vanilla ${RUN_KVER_RAW} < mainline fix ${mainline_ver}, series ${run_series} absent from stable table" \
                           || echo "fixed|vanilla ${RUN_KVER_RAW} >= mainline fix ${mainline_ver}"
      return
    fi
  fi

  if [[ -n "$intro" && "$intro" != "0" && "$RUN_KFLAVOUR" == "vanilla" ]]; then
    local cmp; cmp=$(_ver_cmp_upstream "$RUN_KVER_RAW" "$intro")
    [[ "$cmp" == "-1" ]] && { echo "not-affected|vanilla ${RUN_KVER_RAW} predates introduced ${intro}"; return; }
  fi

  # --- Heuristic fallback (non-distro kernels with no matching data) --------
  # No distro_status row, no vendor_defer row, and (if flavour != vanilla)
  # the vanilla-only NVD/upstream_fixed branches above were skipped entirely.
  # By default we do NOT let this promote the verdict to fixed/not-affected/
  # vulnerable — distro backports can move independently of the upstream
  # x.y.z string within the SAME mainline series, so that comparison alone
  # would risk a confidently WRONG verdict in either direction.
  #
  # ONE exception, below: if the running kernel's base series is a full
  # mainline release series (not just a later point release) past the
  # highest known fix boundary — e.g. running 6.17.x when the fix landed in
  # the 6.16 series — that IS safe to promote to a confident not-affected.
  # kernel.org mainline releases are strictly cumulative: v6.17 is built on
  # top of, and therefore necessarily contains, every fix already in v6.16.
  # Distro packagers build FROM an upstream tag and layer patches on top of
  # it; they do not fork away from upstream history or drop prior mainline
  # fixes when moving to a newer base series. This is categorically
  # different from same-series proximity (e.g. running 6.16.50 vs a fix at
  # 6.16.45 upstream), where distro point-release numbering is independent
  # of upstream stable's and the comparison stays an unpromoted heuristic.
  local heuristic="" promote_verdict="" promote_evidence=""
  local base_ver="${RUN_KVER_RAW%%-*}"
  if [[ -n "$ur" ]]; then
    local hv; hv="$(nvd_vanilla_verdict "$base_ver" "$ur")"
    local hv_verdict="${hv%%|*}"
    heuristic=" Heuristic only (base kernel version vs NVD upstream ranges, NOT distro-backport-aware): ${hv#*|}."
    if [[ "$hv_verdict" == "not-affected" ]]; then
      local tok rest r_hi max_upper=""
      for tok in $ur; do
        case "$tok" in
          range\|*)
            rest="${tok#range|}"; r_hi="${rest#*|}"
            if [[ -z "$max_upper" ]] || [[ "$(_ver_cmp_upstream "$r_hi" "$max_upper")" == "1" ]]; then
              max_upper="$r_hi"
            fi
            ;;
        esac
      done
      if [[ -n "$max_upper" ]]; then
        local run_series fix_series
        run_series="$(cut -d. -f1,2 <<<"$base_ver")"
        fix_series="$(cut -d. -f1,2 <<<"$max_upper")"
        if [[ "$(_ver_cmp_upstream "$run_series" "$fix_series")" == "1" ]]; then
          promote_verdict="not-affected"
          promote_evidence="running series ${run_series} is a full mainline release series past the highest fix boundary (${max_upper}, series ${fix_series}) for this CVE — kernel.org mainline releases are strictly cumulative, so ${run_series} necessarily contains this fix regardless of distro packaging (this differs from same-series version-number proximity, which stays heuristic-only and unpromoted)"
        fi
      fi
    fi
  elif [[ -n "$up" ]]; then
    local run_series="${base_ver%.*}"
    local tok matched_ver="" mainline_ver=""
    for tok in $up; do
      local s="${tok%%:*}" v="${tok#*:}"
      [[ "$s" == "mainline" ]] && { mainline_ver="$v"; continue; }
      [[ "$s" == "$run_series" ]] && matched_ver="$v"
    done
    local ref_ver="${matched_ver:-$mainline_ver}"
    if [[ -n "$ref_ver" ]]; then
      local cmp; cmp=$(_ver_cmp_upstream "$base_ver" "$ref_ver")
      if [[ "$cmp" == "-1" ]]; then
        heuristic=" Heuristic only (base kernel version vs upstream-stable fix, NOT distro-backport-aware): ${base_ver} < ${ref_ver}, i.e. base version looks pre-fix."
      else
        heuristic=" Heuristic only (base kernel version vs upstream-stable fix, NOT distro-backport-aware): ${base_ver} >= ${ref_ver}, i.e. base version looks post-fix."
        # Same full-series-past-the-fix promotion as the upstream_ranges path above.
        if [[ -n "$mainline_ver" ]]; then
          local run_series2 fix_series2
          run_series2="$(cut -d. -f1,2 <<<"$base_ver")"
          fix_series2="$(cut -d. -f1,2 <<<"$mainline_ver")"
          if [[ "$(_ver_cmp_upstream "$run_series2" "$fix_series2")" == "1" ]]; then
            promote_verdict="not-affected"
            promote_evidence="running series ${run_series2} is a full mainline release series past the fix's mainline series (${mainline_ver}, series ${fix_series2}) — kernel.org mainline releases are strictly cumulative, so ${run_series2} necessarily contains this fix regardless of distro packaging"
          fi
        fi
      fi
    fi
  fi
  if [[ -n "$promote_verdict" ]]; then
    echo "${promote_verdict}|${RUN_DISTRO_ID}/${RUN_DISTRO_REL} flavour=${RUN_KFLAVOUR} (running ${RUN_KVER_RAW}) has no distro-specific tracking data, but ${promote_evidence} — treated as ${promote_verdict} on that basis rather than left unknown. If this distro backports fixes highly unusually (e.g. deliberately reverting an upstream commit), that would be exceptional and should be independently verified; this is not blanket confirmation of every CVE at once, only this one."
  else
    # Could not definitively clear from the version string. If a vendor-tracker
    # row matches the running distro, defer to it (actionable — names the exact
    # advisory to check); otherwise fall through to unknown.
    if [[ -n "$vd" ]]; then
      local tok
      for tok in $vd; do
        local IFS='|'; local -a f=($tok); unset IFS
        local d="${f[0]}" adv="${f[1]:-vendor advisory}"
        [[ "$d" == "$RUN_DISTRO_ID" || ( -n "$RUN_DISTRO_ID_ALIAS" && "$d" == "$RUN_DISTRO_ID_ALIAS" ) ]] && { echo "defer|${d}: consult ${adv} — backport status not derivable from version string"; return; }
      done
    fi
    echo "unknown|no matching fixed-version data for ${RUN_DISTRO_ID}/${RUN_DISTRO_REL} flavour=${RUN_KFLAVOUR} (running ${RUN_KVER_RAW}); cannot assert patched — verify against vendor tracker.${heuristic} Distributions routinely backport fixes without changing the upstream version string, so this heuristic can be wrong in either direction — it is supporting context only, never a substitute for the vendor advisory."
  fi
}

# ---------------------------------------------------------------------------
# _kernel_in_affected_range
# Returns 0 (true) if the running kernel is in the affected range for a CVE.
# Returns 1 (false) if the kernel is at or above a known fixed version for
# its series, or below the introduced version.
#
# Logic:
#   1. Extract major.minor series from uname -r.
#   2. Look for a fixed_versions entry matching that series.
#      If found, compare running version against it.
#   3. If no series match, fall back to comparing against all fixed_versions
#      and flag as affected if the running version is >= introduced AND no
#      fixed version for any series is <= running version.
# ---------------------------------------------------------------------------
_kernel_in_affected_range() {
  # --- Preferred path: enriched schema (upstream_fixed/distro_status/vendor_defer)
  # When any enriched field is present, use the accurate distro/flavour-aware
  # verdict engine. Map its five states onto this function's affected/not
  # contract, recording precise evidence. Absent/unknown => treat as affected
  # (conservative) but labelled UNKNOWN so severity synthesis can reflect it.
  if [[ -n "${CVE_FIELD[upstream_fixed]:-}" || -n "${CVE_FIELD[distro_status]:-}" || -n "${CVE_FIELD[vendor_defer]:-}" ]]; then
    local vres verdict eviden
    vres="$(cve_kernel_verdict)"
    verdict="${vres%%|*}"; eviden="${vres#*|}"
    case "$verdict" in
      fixed)
        _ev PASS "Version verdict (enriched)" "$eviden"
        KVER_VERDICT="fixed"; return 1 ;;
      not-affected)
        _ev PASS "Version verdict (enriched)" "$eviden"
        KVER_VERDICT="not-affected"; return 1 ;;
      vulnerable)
        _ev FLAG "Version verdict (enriched)" "$eviden"
        KVER_VERDICT="vulnerable"; return 0 ;;
      defer)
        _ev INFO "Version verdict (enriched)" "$eviden"
        KVER_VERDICT="defer"; return 0 ;;   # can't clear -> treat as affected, but INFO evidence
      unknown|*)
        _ev INFO "Version verdict (enriched)" "$eviden"
        KVER_VERDICT="unknown"; return 0 ;;  # never a silent pass
    esac
  fi

  # --- Legacy fallback: flat fixed_versions= (transitional, pre-migration) ---
  local introduced="${CVE_FIELD[introduced]:-0}"
  local fixed_str="${CVE_FIELD[fixed_versions]:-none}"
  local kver
  kver=$(uname -r 2>/dev/null || echo "0.0.0")

  # Extract clean version number from uname output
  local kver_clean
  kver_clean=$(echo "$kver" | grep -oE '^[0-9]+\.[0-9]+(\.[0-9]+)?' || echo "0.0.0")

  local kver_int
  kver_int=$(_kver_to_int "$kver_clean")

  # Check introduced — if kernel is below the introduced version, not affected
  if [[ "$introduced" != "0" ]]; then
    local intro_int
    intro_int=$(_kver_to_int "$introduced")
    if (( kver_int < intro_int )); then
      _ev PASS "Introduced-version gate" \
        "running ${kver_clean} (int ${kver_int}) < introduced ${introduced} (int ${intro_int}) — predates the bug, not affected"
      return 1  # Below introduced version — not affected
    fi
    _ev INFO "Introduced-version gate" \
      "running ${kver_clean} (int ${kver_int}) >= introduced ${introduced} (int ${intro_int}) — at/after the version that introduced the bug"
  else
    _ev INFO "Introduced-version gate" "no introduced version recorded (introduced=0) — gate skipped"
  fi

  # Parse fixed_versions: "series:version series:version ..."
  # Sentinels / malformed values that carry no confirmed fixed version must
  # flag conservatively (assume affected) rather than fall through to the
  # version math below, where a non-numeric token would be coerced to 0 by
  # _kver_to_int and wrongly clear the host. Handles:
  #   none   — no patch available yet
  #   VERIFY — fixed version not yet confirmed against the distro tracker
  #   any value without a "series:version" pair (no ':') — malformed/sentinel
  if [[ "$fixed_str" == "none" || "$fixed_str" == "VERIFY" ]]; then
    _ev FLAG "Fixed-version comparison" \
      "fixed_versions='${fixed_str}' — no confirmed fix to compare against; flagged conservatively as affected"
    return 0
  fi
  if [[ "$fixed_str" != *:* ]]; then
    _ev FLAG "Fixed-version comparison" \
      "fixed_versions='${fixed_str}' carries no usable series:version pair — treated as unconfirmed; flagged conservatively as affected"
    return 0  # no usable series:version — assume affected
  fi

  local kmaj kmin
  IFS='.' read -r kmaj kmin _ <<< "$kver_clean"
  local series="${kmaj}.${kmin}"

  local found_series=false
  local series_fixed_int=0
  local series_fixed_ver=""

  for entry in $fixed_str; do
    local s v
    IFS=':' read -r s v <<< "$entry"
    if [[ "$s" == "$series" ]]; then
      found_series=true
      series_fixed_ver="$v"
      series_fixed_int=$(_kver_to_int "$v")
      break
    fi
  done

  if [[ "$found_series" == true ]]; then
    # We know the fixed version for this series
    if (( kver_int >= series_fixed_int )); then
      _ev PASS "Fixed-version comparison" \
        "series ${series} fixed at ${series_fixed_ver} (int ${series_fixed_int}); running ${kver_clean} (int ${kver_int}) >= fixed — patched in this series"
      return 1  # Kernel is at or above the fix — not affected
    else
      _ev FLAG "Fixed-version comparison" \
        "series ${series} fixed at ${series_fixed_ver} (int ${series_fixed_int}); running ${kver_clean} (int ${kver_int}) < fixed — pre-fix, affected"
      return 0  # Kernel is below the fix — affected
    fi
  else
    # Series not in the fixed_versions list
    # This means either: (a) this series was never affected, or
    # (b) no backport exists yet (conservative: treat as affected)
    # Heuristic: if the running series is NEWER than the highest fixed series,
    # it is likely patched in mainline. If it is OLDER, it may be unpatched.
    local max_fixed_int=0
    local max_fixed_series_int=0
    local max_fixed_series_str=""
    for entry in $fixed_str; do
      local s v
      IFS=':' read -r s v <<< "$entry"
      local s_int
      s_int=$(_kver_to_int "${s}.0")
      if (( s_int > max_fixed_series_int )); then
        max_fixed_series_int=$s_int
        max_fixed_series_str="$s"
        max_fixed_int=$(_kver_to_int "$v")
      fi
    done

    local series_int
    series_int=$(_kver_to_int "${series}.0")

    # If running series is newer than the highest fixed series in the list,
    # assume the fix was merged into mainline and this series has it.
    if (( series_int > max_fixed_series_int )); then
      _ev PASS "Fixed-version comparison" \
        "series ${series} not listed in fixed_versions (${fixed_str}); newer than highest fixed series ${max_fixed_series_str} — fix presumed in mainline, not affected"
      return 1  # Likely patched in this newer series
    fi

    # Running series is older than or equal to the highest fixed series
    # and is not explicitly listed — flag as affected (conservative)
    _ev FLAG "Fixed-version comparison" \
      "series ${series} not listed in fixed_versions (${fixed_str}) and not newer than highest fixed series ${max_fixed_series_str} — cannot confirm a backport; flagged conservatively as affected"
    return 0
  fi
}

# ---------------------------------------------------------------------------
# _check_module_loaded
# Returns 0 if any of the CVE's module_names are loaded in /proc/modules.
# Outputs the list of loaded modules to stdout.
# ---------------------------------------------------------------------------
_check_module_loaded() {
  local mod_str="${CVE_FIELD[module_names]:-none}"
  [[ "$mod_str" == "none" ]] && return 1

  local loaded=()
  local notloaded=()
  for mod in $mod_str; do
    if grep -q "^${mod} " /proc/modules 2>/dev/null; then
      loaded+=("$mod")
    else
      notloaded+=("$mod")
    fi
  done

  if [[ ${#loaded[@]} -gt 0 ]]; then
    _ev FLAG "Module loaded (/proc/modules)" \
      "LOADED: ${loaded[*]}${notloaded:+; not loaded: ${notloaded[*]}}"
    _MOD_LOADED_RESULT="${loaded[*]}"
    echo "${loaded[*]}"
    return 0
  fi
  _ev PASS "Module loaded (/proc/modules)" \
    "none of [${mod_str}] present in /proc/modules"
  _MOD_LOADED_RESULT=""
  return 1
}

# ---------------------------------------------------------------------------
# _check_module_blacklisted
# Returns 0 if all module_names are blacklisted in /etc/modprobe.d/*.
# Outputs "yes" or a list of non-blacklisted modules.
# ---------------------------------------------------------------------------
_check_module_blacklisted() {
  local mod_str="${CVE_FIELD[module_names]:-none}"
  [[ "$mod_str" == "none" ]] && echo "yes" && return 0

  local not_blacklisted=()
  local blacklisted=()
  for mod in $mod_str; do
    local found=false
    for f in /etc/modprobe.d/*.conf /etc/modprobe.conf; do
      [[ -r "$f" ]] || continue
      if grep -q "install ${mod} /bin/false" "$f" 2>/dev/null; then
        found=true
        break
      fi
    done
    if [[ "$found" == false ]]; then
      not_blacklisted+=("$mod")
    else
      blacklisted+=("$mod")
    fi
  done

  if [[ ${#not_blacklisted[@]} -gt 0 ]]; then
    _ev FLAG "Module blacklist (/etc/modprobe.d)" \
      "NOT blacklisted: ${not_blacklisted[*]}${blacklisted:+; blacklisted: ${blacklisted[*]}} — auto-load on use remains possible"
    _MOD_NOT_BLACKLISTED_RESULT="${not_blacklisted[*]}"
    echo "${not_blacklisted[*]}"
    return 1
  fi
  _ev PASS "Module blacklist (/etc/modprobe.d)" \
    "all of [${mod_str}] blacklisted via 'install ... /bin/false'"
  _MOD_NOT_BLACKLISTED_RESULT=""
  echo "yes"
  return 0
}

# ---------------------------------------------------------------------------
# _check_socket_accessible
# Tries to open socket(AF, SOCK_TYPE, PROTO) in Python3.
# Returns 0 if the socket family is reachable; 1 if blocked/absent.
# ---------------------------------------------------------------------------
_check_socket_accessible() {
  local af="${CVE_FIELD[socket_af]:-none}"
  local st="${CVE_FIELD[socket_type]:-none}"
  local sp="${CVE_FIELD[socket_proto]:-0}"

  [[ "$af" == "none" ]] && return 1
  if ! command -v python3 &>/dev/null; then
    _ev SKIP "Socket reachability" "python3 not available — AF=${af} SOCK=${st} could not be probed"
    return 2  # Can't test without python3
  fi

  local sock_detail
  sock_detail=$(python3 -c "
import socket, sys
af=$af; st=$st; sp=$sp
try:
    s = socket.socket(af, st, sp)
    s.close()
    print('opened cleanly (AF reachable)')
    sys.exit(0)
except Exception as e:
    import errno as E
    err = getattr(e, 'errno', None)
    name = E.errorcode.get(err, 'UNKNOWN') if err is not None else 'NONE'
    # EPERM(1) or EACCES(13): socket family reachable but permission denied
    # EINVAL(22): socket reachable but invalid params
    # EPROTONOSUPPORT(93): AF known but proto not supported — AF reachable
    # EAFNOSUPPORT(97): AF completely absent/blocked
    # ENOSYS(38): syscall blocked by seccomp
    if err in (1, 13, 22, 93):
        print('errno %s (%s) — AF reachable' % (err, name))
        sys.exit(0)  # Reachable
    print('errno %s (%s) — AF not reachable' % (err, name))
    sys.exit(1)      # Not reachable
" 2>/dev/null)
  local rc=$?

  if [[ $rc -eq 0 ]]; then
    _ev FLAG "Socket reachability" "AF=${af} SOCK=${st} PROTO=${sp}: ${sock_detail:-reachable}"
  else
    _ev PASS "Socket reachability" "AF=${af} SOCK=${st} PROTO=${sp}: ${sock_detail:-blocked/absent}"
  fi
  return $rc
}

# ---------------------------------------------------------------------------
# _check_kernel_symbol
# Returns 0 if the symbol is present and not zeroed in /proc/kallsyms.
# ---------------------------------------------------------------------------
_check_kernel_symbol() {
  local sym="${CVE_FIELD[kallsyms_sym]:-}"
  [[ -z "$sym" ]] && return 1
  if [[ ! -r /proc/kallsyms ]]; then
    _ev SKIP "Kernel symbol (/proc/kallsyms)" "/proc/kallsyms not readable — symbol '${sym}' could not be checked"
    return 2
  fi
  # Zeroed addresses (00000000) indicate kptr_restrict is hiding them
  if grep -q "^[^0].*\b${sym}\b" /proc/kallsyms 2>/dev/null; then
    _ev FLAG "Kernel symbol (/proc/kallsyms)" "symbol '${sym}' present with a non-zero address — code path exposed"
    return 0
  fi
  _ev PASS "Kernel symbol (/proc/kallsyms)" "symbol '${sym}' not visible (absent or zeroed by kptr_restrict)"
  return 1
}

# ---------------------------------------------------------------------------
# _emit_cve_finding
# Wraps add_finding for a CVE entry with standard fields from CVE_FIELD.
# Extra context (e.g. "kernel in range, module loaded") is prepended to what.
# ---------------------------------------------------------------------------
_emit_cve_finding() {
  local extra_context="$1"
  local override_sev="${2:-}"
  local sev="${override_sev:-${CVE_FIELD[severity]:-HIGH}}"
  local cve="${CVE_FIELD[cve_id]}"
  local name="${CVE_FIELD[name]:-$cve}"
  local cvss="${CVE_FIELD[cvss]:-unknown}"
  local itw="${CVE_FIELD[itw]:-no}"
  local poc="${CVE_FIELD[poc_public]:-no}"
  local kev="${CVE_FIELD[cisa_kev]:-no}"

  local id_safe
  id_safe="${cve//-/_}"
  id_safe="${id_safe,,}"
  local sub_slug="${CVE_FIELD[subsystem]:-}"
  sub_slug=$(echo "$sub_slug" | tr "/. " "___")
  [[ -n "$sub_slug" ]] && id_safe="${id_safe}_${sub_slug}"

  local title="${name} (${cve}) — ${sev}"
  [[ "$itw" == "yes" ]] && title="${title} [ITW]"
  [[ "$kev" == "yes" ]] && title="${title} [CISA-KEV]"

  local kver
  kver=$(uname -r 2>/dev/null || echo "unknown")

  local what_prefix="CVE: ${cve}. Name: ${name}. CVSS: ${cvss}. Kernel: ${kver}. "
  [[ -n "$extra_context" ]] && what_prefix+="Detection context: ${extra_context}. "
  what_prefix+="ITW: ${itw}. Public PoC: ${poc}. CISA KEV: ${kev}. "
  what_prefix+="Subsystem: ${CVE_FIELD[subsystem]:-unknown}. Modules: ${CVE_FIELD[module_names]:-none}. "

  local full_what="${what_prefix}${CVE_FIELD[what]:-No description available.}"

  # Build the recommendation: full remediation (rec) plus the interim/compensating
  # control (mitigation), so every CVE finding consistently surfaces a mitigating
  # factor. If mitigation is absent or "none", say so explicitly rather than
  # silently omitting it — an operator should never be left wondering whether an
  # interim control exists.
  local rec_text="${CVE_FIELD[rec]:-No remediation guidance available.}"
  local mit_raw="${CVE_FIELD[mitigation]:-}"
  local mit_text
  # 'mitigation' is a prose field (inline '#' kept verbatim), so a value such
  # as "none  # no runtime toggle exists" must still be recognised as "none";
  # the explanatory comment is carried into the text instead of being lost.
  local mit_key="${mit_raw%%[[:space:]]#*}" mit_cmt=""
  mit_key="${mit_key%"${mit_key##*[![:space:]]}"}"
  [[ "$mit_raw" == *[[:space:]]#* ]] && mit_cmt=" (${mit_raw#*#})"
  mit_cmt="${mit_cmt/( /(}"
  case "${mit_key,,}" in
    ""|"none"|"n/a"|"no"|"-")
      mit_text="Interim mitigation: none available — patching/upgrading is the only remediation.${mit_cmt}" ;;
    *)
      mit_text="Interim mitigation (compensating control until patched): ${mit_raw}" ;;
  esac

  # Patch-status note. The fixed_versions field may carry a confirmed list of
  # "series:version" pairs, or a sentinel meaning the fixed version is not yet
  # established. In the sentinel cases the engine flags conservatively (assume
  # affected), so the operator MUST be told the "patched" boundary is unknown —
  # otherwise a VERIFY/none finding looks identical to one checked against a
  # real fixed version, and they cannot tell whether their kernel is genuinely
  # pre-fix or simply unverified. Keep this in _emit_cve_finding so it applies
  # to every check type that produces a finding, not just kernel_version.
  local fixed_raw="${CVE_FIELD[fixed_versions]:-none}"
  local patch_note=""
  case "$fixed_raw" in
    none)
      patch_note="Patch status: no fixed kernel version is recorded for this CVE (fixed_versions=none) — at disclosure no upstream fix was available, or this is a userspace/runtime CVE tracked separately. This finding cannot confirm a patched kernel; verify against your distribution's security advisory." ;;
    VERIFY|verify)
      patch_note="Patch status: the fixed kernel version is NOT yet confirmed in the CVE database (fixed_versions=VERIFY). This host is flagged conservatively as potentially affected; the engine cannot determine whether your kernel is patched. Confirm the fixed package version against your distribution's security tracker before treating this as resolved." ;;
    *:*)
      patch_note="Patch status: comparison was made against recorded fixed versions (${fixed_raw}). Distributions often backport fixes without changing the upstream version string, so confirm against your distribution's security advisory." ;;
    *)
      patch_note="Patch status: fixed_versions value '${fixed_raw}' is not a recognised series:version list; treated as unconfirmed and flagged conservatively. Confirm the fixed version against your distribution's security tracker." ;;
  esac

  add_finding "cve_${id_safe}" "$sev" "$title" \
    "$full_what" \
    "${CVE_FIELD[impact]:-No impact description available.}" \
    "${CVE_FIELD[exploit]:-No exploitability assessment available.}" \
    "${rec_text} ${mit_text} ${patch_note}" \
    "$(_ev_pack)"
}

# ---------------------------------------------------------------------------
# _run_single_cve_check
# Dispatches the check for the current CVE_FIELD according to check_type.
# Generates findings and terminal output.
# ---------------------------------------------------------------------------
_run_single_cve_check() {
  local cve="${CVE_FIELD[cve_id]:-UNKNOWN}"
  local name="${CVE_FIELD[name]:-$cve}"
  local check_type="${CVE_FIELD[check_type]:-kernel_version}"

  # Fresh evidence trail for this CVE
  _ev_reset

  # --- Config completeness check -------------------------------------------
  # Every CVE entry must carry both a remediation (rec) and a mitigating-factor
  # (mitigation) field so that findings always present a fix AND an interim
  # control. Warn (once per entry) if either is absent, so gaps surface at run
  # time rather than silently degrading to a generic fallback. 'mitigation=none'
  # is valid (means no compensating control exists) — only a missing field warns.
  if [[ -z "${CVE_FIELD[rec]+x}" ]]; then
    info "${cve} (${name}): config entry has no 'rec' (remediation) field — finding will use a generic fallback"
  fi
  if [[ -z "${CVE_FIELD[mitigation]+x}" ]]; then
    info "${cve} (${name}): config entry has no 'mitigation' field — add one (use 'mitigation=none' if no interim control exists)"
  fi
  # Lint: an embedded 'printf' invocation whose format-string argument isn't
  # quoted will have its \n escapes stripped and word-split by the shell
  # BEFORE printf ever sees them, silently truncating multi-line modprobe
  # blacklist commands to a single word (e.g. just "install") when copied
  # from the report and run. Only a quote character immediately after
  # 'printf ' protects against this. Flag any field where that's missing so
  # a broken copy-paste command surfaces at load time, not when a user runs it.
  for _lint_field in rec mitigation; do
    local _lint_val="${CVE_FIELD[$_lint_field]:-}"
    if [[ "$_lint_val" == *"printf "* && ! "$_lint_val" =~ printf[[:space:]]+[\'\"] ]]; then
      info "${cve} (${name}): '${_lint_field}' field contains an unquoted 'printf' invocation — its format-string argument must be wrapped in quotes (e.g. printf 'install foo /bin/false\\n...') or the shell will strip/word-split the \\n escapes before printf sees them, silently truncating the command. Verify before publishing."
    fi
  done
  # Build a unique, stable finding ID for this CVE (subsystem slug prevents
  # collisions when two entries share a CVE number, e.g. CVE-2025-38352)
  local _sub_slug
  _sub_slug=$(echo "${CVE_FIELD[subsystem]:-}" | tr "/. " "___")
  local _cve_id_slug="${cve//-/_}"
  _cve_id_slug="${_cve_id_slug,,}"
  [[ -n "$_sub_slug" ]] && _cve_id_slug="${_cve_id_slug}_${_sub_slug}"
  local kver
  kver=$(uname -r 2>/dev/null || echo "unknown")

  # --- Architecture gate ----------------------------------------------------
  # Some CVEs only affect a specific CPU architecture (e.g. CVE-2026-46316
  # ITScape is arm64-only). If the entry declares arch= and it does not match
  # the running machine, the kernel-version/module/socket tests would otherwise
  # produce a false positive purely on version. Short-circuit to an INFO finding
  # so the CVE still appears in inventory but is correctly marked N/A here.
  local _entry_arch="${CVE_FIELD[arch]:-any}"
  if [[ "$_entry_arch" != "any" && "$_entry_arch" != "all" && -n "$_entry_arch" ]]; then
    local _mach _arch_norm _entry_norm
    _mach=$(uname -m 2>/dev/null || echo "unknown")
    # Normalise common aliases to a canonical token
    case "$_mach" in
      aarch64|arm64)            _arch_norm="arm64" ;;
      x86_64|amd64)             _arch_norm="x86_64" ;;
      i386|i486|i586|i686)      _arch_norm="x86" ;;
      *)                        _arch_norm="$_mach" ;;
    esac
    case "$_entry_arch" in
      aarch64|arm64)            _entry_norm="arm64" ;;
      x86_64|amd64)             _entry_norm="x86_64" ;;
      i386|i486|i586|i686|x86)  _entry_norm="x86" ;;
      *)                        _entry_norm="$_entry_arch" ;;
    esac
    if [[ "$_arch_norm" != "$_entry_norm" ]]; then
      _ev SKIP "Architecture gate" \
        "CVE requires ${_entry_arch} (normalised ${_entry_norm}); host is ${_mach} (normalised ${_arch_norm}) — not applicable, version/module tests skipped"
      ok "${cve} (${name}): not applicable on this architecture (requires ${_entry_arch}; running ${_mach})"
      _ev_print_stdout
      add_finding "cve_${_cve_id_slug}" "INFO" \
        "${name} (${cve}) — not applicable on ${_mach} (requires ${_entry_arch})" \
        "CVE: ${cve}. This vulnerability affects the ${_entry_arch} architecture only. The host reports ${_mach} (uname -m), so the kernel-version/module/socket test is not applicable and was skipped to avoid a false positive on kernel version alone." \
        "N/A — wrong architecture." "N/A" \
        "No action required on this architecture. If you also operate ${_entry_arch} hosts, run the audit there and apply the vendor patch: ${CVE_FIELD[rec]:-see advisory}." \
        "$(_ev_pack)"
      return
    fi
    _ev INFO "Architecture gate" \
      "CVE requires ${_entry_arch} (normalised ${_entry_norm}); host ${_mach} (normalised ${_arch_norm}) matches — proceeding"
  fi

  # --- Sandbox gate (gVisor) -------------------------------------------------
  # Inside gVisor (check 72), uname -r is a fixed synthetic value and the app's
  # syscalls are served by the Sentry, not the host kernel. Host-kernel
  # version/module/socket verdicts would be wrong in BOTH directions, so they
  # are reported as not assessable from here (never as passed).
  if [[ "$(get_state SANDBOX_RUNTIME)" == gvisor ]]; then
    case "$check_type" in
      kernel_version|module_loaded|socket_family|kernel_symbol|compound)
        _ev SKIP "Sandbox gate" "running under gVisor: uname -r (${kver}) is synthetic and syscalls are handled by the gVisor Sentry — host-kernel tests are not meaningful from inside the sandbox"
        ok "${cve} (${name}): not assessable inside gVisor — audit the node (or a runc pod on it) for host-kernel exposure"
        _ev_print_stdout
        add_finding "cve_${_cve_id_slug}" "INFO" \
          "${name} (${cve}) — not assessable inside gVisor sandbox" \
          "CVE: ${cve}. This container runs under gVisor (see check 72). The kernel version visible here is gVisor's synthetic value, so the host kernel's patch status cannot be read from inside the sandbox." \
          "gVisor's Sentry stands between this workload and the host kernel, which substantially reduces direct reachability of host-kernel bugs — but other (runc) pods on the same node are fully exposed if the node kernel is unpatched." "N/A" \
          "Run this audit on the node or in a runc pod on the same node to get a real kernel verdict for ${cve}. ${CVE_FIELD[rec]:-}" \
          "$(_ev_pack)"
        return ;;
    esac
  fi

  case "$check_type" in

    # -----------------------------------------------------------------------
    kernel_version)
      KVER_VERDICT=""
      # Tested interim mitigation published by a script check (e.g. check 76
      # publishes MITIGATION_CVE-2026-143466 when AF_INET6 is unavailable). A
      # mitigated CVE is downgraded to LOW and labelled — never silently passed.
      local _kmit=""
      has_state "MITIGATION_${cve}" && _kmit="$(get_state "MITIGATION_${cve}")"
      [[ -n "$_kmit" ]] && _ev PASS "Mitigation (tested)" "$_kmit"
      if _kernel_in_affected_range; then
        # Affected-or-inconclusive. Distinguish confirmed-vulnerable from
        # defer/unknown so we don't overstate confidence either way.
        case "$KVER_VERDICT" in
          defer)
            warn "${cve} (${name}): running on a vendor-tracked distro — version string cannot confirm patch status; consult the vendor advisory${LIVE_PATCH_SUFFIX}${_kmit:+ | MITIGATED: ${_kmit}}"
            _ev_print_stdout
            add_finding "cve_${_cve_id_slug}" "$([[ -n "$_kmit" ]] && echo LOW || echo MEDIUM)" \
              "${name} (${cve}) — patch status must be confirmed via vendor advisory${_kmit:+ (interim mitigation in place)}" \
              "CVE: ${cve}. The running distribution backports fixes, so the kernel version string alone cannot determine whether this CVE is patched. Distro=${RUN_DISTRO_ID}/${RUN_DISTRO_REL}, kernel=${RUN_KVER_RAW}." \
              "Undetermined from version alone — do not assume patched. Verify against the vendor security advisory for this CVE." "N/A" \
              "Check your distribution's advisory for ${cve} and confirm the installed kernel package meets or exceeds the fixed build." \
              "$(_ev_pack)"
            ;;
          unknown)
            warn "${cve} (${name}): no fixed-version data matched this system — patch status UNKNOWN (not assumed safe)${LIVE_PATCH_SUFFIX}${_kmit:+ | MITIGATED: ${_kmit}}"
            _ev_print_stdout
            add_finding "cve_${_cve_id_slug}" "$([[ -n "$_kmit" ]] && echo LOW || echo MEDIUM)" \
              "${name} (${cve}) — patch status unknown for this system${_kmit:+ (interim mitigation in place)}" \
              "CVE: ${cve}. No fixed-version data in the database matched distro=${RUN_DISTRO_ID}/${RUN_DISTRO_REL} flavour=${RUN_KFLAVOUR} (kernel ${RUN_KVER_RAW}), so patch status cannot be asserted." \
              "Undetermined — treated as potentially affected rather than silently passed. Verify against the vendor tracker." "N/A" \
              "Confirm exposure to ${cve} using your distribution's security tracker and the installed kernel package version." \
              "$(_ev_pack)"
            ;;
          *)
            local _fx="${CVE_FIELD[fixed_versions]:-none}"
            local _fx_tag=""
            case "$_fx" in
              VERIFY|verify) _fx_tag=" [fixed version UNCONFIRMED — flagged conservatively]" ;;
              none)          [[ -z "${CVE_FIELD[distro_status]:-}${CVE_FIELD[upstream_fixed]:-}" ]] && _fx_tag=" [no fixed version recorded]" ;;
            esac
            if [[ -n "$_kmit" ]]; then
              ok "${cve} (${name}): kernel ${kver} in the affected range but MITIGATED here: ${_kmit}${LIVE_PATCH_SUFFIX}"
              _ev_print_stdout
              _emit_cve_finding "kernel ${kver} in affected range (verdict: ${KVER_VERDICT:-affected}) BUT interim mitigation verified: ${_kmit}. Still patch the kernel — the mitigation is configuration that can be undone" "LOW"
            else
              warn "${cve} (${name}): kernel ${kver} appears in the affected version range${_fx_tag}${LIVE_PATCH_SUFFIX}"
              _ev_print_stdout
              _emit_cve_finding "kernel ${kver} in affected range (verdict: ${KVER_VERDICT:-affected}; introduced: ${CVE_FIELD[introduced]:-unknown})"
            fi
            ;;
        esac
      else
        # Not affected — either confirmed fixed or genuinely not-affected.
        ok "${cve} (${name}): kernel ${kver} appears outside affected range (${KVER_VERDICT:-patched})"
        _ev_print_stdout
        add_finding "cve_${_cve_id_slug}" "INFO" \
          "${name} (${cve}) — kernel ${kver} appears patched (${KVER_VERDICT:-patched})" \
          "CVE: ${cve}. Verdict: ${KVER_VERDICT:-patched}. Distro=${RUN_DISTRO_ID}/${RUN_DISTRO_REL} flavour=${RUN_KFLAVOUR}, kernel ${RUN_KVER_RAW}." \
          "N/A — kernel version check passed." "N/A" \
          "Continue to apply kernel updates. Verify with your distribution's security advisory." \
          "$(_ev_pack)"
      fi
      ;;

    # -----------------------------------------------------------------------
    module_loaded)
      local loaded_mods
      loaded_mods=$(_check_module_loaded)
      if [[ $? -eq 0 ]]; then
        warn "${cve} (${name}): vulnerable module(s) loaded: ${loaded_mods}"
        _ev_print_stdout
        _emit_cve_finding "module(s) loaded: ${loaded_mods}"
      else
        ok "${cve} (${name}): no vulnerable modules loaded (${CVE_FIELD[module_names]:-none})"
        _ev_print_stdout
        add_finding "cve_${_cve_id_slug}" "INFO" \
          "${name} (${cve}) — no vulnerable modules loaded" \
          "CVE: ${cve}. Module(s) ${CVE_FIELD[module_names]:-none} are not currently loaded in /proc/modules. Note: without a blacklist entry, auto-loading on socket creation remains possible." \
          "N/A — modules not loaded." "N/A" \
          "Add a modprobe blacklist entry even when modules are not loaded: ${CVE_FIELD[mitigation]:-see vendor advisory}." \
          "$(_ev_pack)"
      fi
      ;;

    # -----------------------------------------------------------------------
    socket_family)
      local sock_result
      _check_socket_accessible
      sock_result=$?
      if [[ $sock_result -eq 0 ]]; then
        warn "${cve} (${name}): socket family AF=${CVE_FIELD[socket_af]} is accessible"
        _ev_print_stdout
        _emit_cve_finding "socket AF=${CVE_FIELD[socket_af]} SOCK=${CVE_FIELD[socket_type]} accessible from container"
      elif [[ $sock_result -eq 2 ]]; then
        info "${cve} (${name}): socket check skipped (python3 not available)"
        _ev_print_stdout
      else
        ok "${cve} (${name}): socket AF=${CVE_FIELD[socket_af]} not accessible"
        _ev_print_stdout
      fi
      ;;

    # -----------------------------------------------------------------------
    kernel_symbol)
      local sym_result
      _check_kernel_symbol
      sym_result=$?
      if [[ $sym_result -eq 0 ]]; then
        warn "${cve} (${name}): kernel symbol '${CVE_FIELD[kallsyms_sym]}' visible in /proc/kallsyms"
        _ev_print_stdout
        _emit_cve_finding "kernel symbol ${CVE_FIELD[kallsyms_sym]} present in /proc/kallsyms"
      elif [[ $sym_result -eq 2 ]]; then
        info "${cve} (${name}): /proc/kallsyms not readable — symbol check skipped"
        _ev_print_stdout
      else
        ok "${cve} (${name}): symbol '${CVE_FIELD[kallsyms_sym]}' not visible (kptr_restrict may be active)"
        _ev_print_stdout
      fi
      ;;

    # -----------------------------------------------------------------------
    compound)
      # Run kernel version, module, AND socket checks and synthesise severity.
      local kver_affected=false
      local mod_loaded_list=""
      local mod_not_blacklisted=""
      local socket_accessible=false
      local overall_sev="INFO"

      # 1 — kernel version
      # Only a CONFIRMED in-range verdict (vulnerable) sets kver_affected=true
      # (the full-severity "affected" path). defer/unknown are inconclusive for a
      # distro kernel whose backports can't be derived from the version string;
      # leave kver_affected=false so they route to the MEDIUM "verify against
      # vendor" branch below — matching the kernel_version path — rather than
      # being over-reported as confirmed-affected at the CVE's full severity.
      _kernel_in_affected_range
      [[ "$KVER_VERDICT" == "vulnerable" ]] && kver_affected=true

      # 2 — module check
      # NB: call the helpers directly (not via $(...)) so the evidence they
      # append to CVE_EVIDENCE is not lost in a subshell. Their textual result
      # is published via the _MOD_*_RESULT globals.
      if [[ "${CVE_FIELD[module_names]:-none}" != "none" ]]; then
        _MOD_LOADED_RESULT=""
        _check_module_loaded >/dev/null
        mod_loaded_list="$_MOD_LOADED_RESULT"
        _MOD_NOT_BLACKLISTED_RESULT=""
        _check_module_blacklisted >/dev/null
        mod_not_blacklisted="$_MOD_NOT_BLACKLISTED_RESULT"
      fi

      # 3 — socket check
      if [[ "${CVE_FIELD[socket_af]:-none}" != "none" ]]; then
        _check_socket_accessible && socket_accessible=true
      fi

      # Whether a module gate even applies to this CVE (module_names != none),
      # and whether that gate is fully closed (module not currently loaded AND
      # confirmed blacklisted in /etc/modprobe.d).
      local mod_check_applicable=false
      [[ "${CVE_FIELD[module_names]:-none}" != "none" ]] && mod_check_applicable=true
      local mod_fully_blacklisted=false
      [[ "$mod_check_applicable" == true && -z "$mod_loaded_list" && -z "$mod_not_blacklisted" ]] && mod_fully_blacklisted=true

      # Severity logic:
      #   CRITICAL: kernel affected AND module currently loaded (blacklist is
      #             moot once it's already loaded)
      #   CRITICAL: kernel affected AND socket accessible AND (no module gate
      #             exists for this CVE, OR the module is confirmed NOT
      #             blacklisted — i.e. nothing stands between reachability and
      #             the vulnerable code)
      #   HIGH:     kernel affected AND socket accessible AND the module IS
      #             fully blacklisted. NOT downgraded to MEDIUM: the socket
      #             check only proves the socket *family* is reachable
      #             (e.g. AF_ALG core), not that the specific vulnerable
      #             transform/module can be loaded — a blacklist entry should
      #             block that at request_module() time, but this check
      #             cannot independently confirm the blacklist covers the
      #             exact code path exercised at bind()/use time, so the
      #             blacklist is treated as a real but UNVERIFIED-at-this-
      #             precision mitigation rather than a full clear.
      #   HIGH:     kernel affected AND module not loaded but NOT blacklisted
      #             (auto-load on use remains possible), regardless of socket
      #   MEDIUM:   kernel affected, no socket/module signal indicates active
      #             exposure (module fully blacklisted and socket not
      #             accessible/not applicable), or inconclusive
      #   INFO:     kernel not in affected range
      #
      # NOTE: "CRITICAL"/"HIGH" above are this branch's DEFAULT ceiling, not a
      # fixed value — overall_sev is taken from CVE_FIELD[severity] where the
      # conf specifies one lower (e.g. HIGH), so the printed [CRIT]/[WARN] tag
      # MUST be chosen from $overall_sev via _log_severity_tag, never
      # hardcoded to crit()/warn() directly — a hardcoded call here
      # previously caused the console tag to read [CRIT] while the actual
      # finding severity (and the "Severity synthesis" evidence line right
      # above it) correctly said HIGH.
      #
      # _log_severity_tag additionally renders [MITIGATED] instead of the
      # plain severity word — in the downgraded severity's own colour, not
      # a separate "mitigated" colour — when a branch explicitly marks
      # itself as a genuine detected control (module blacklisted), so the
      # operator can see at a glance that HIGH/MEDIUM here means "actively
      # downgraded by something we found" rather than "this CVE is
      # inherently HIGH" or "we simply have no better signal." The
      # mitigated flag is passed EXPLICITLY per branch rather than inferred
      # from "overall_sev < ceiling" — the auto-load-risk branch below also
      # computes a value below the CVE's ceiling, but found NO mitigating
      # control at all (module simply isn't loaded yet), so labelling that
      # one MITIGATED would be actively wrong/dangerous. The structured
      # finding severity passed to _emit_cve_finding is intentionally left
      # as the plain CRITICAL/HIGH/MEDIUM value in all cases — MITIGATED is
      # a console-display label only, so JSON output, --fail-on thresholds,
      # and severity aggregation elsewhere in the script are unaffected.
      _log_severity_tag() {
        local sev="$1" mitigated="$2"; shift 2
        local label="$sev"
        [[ "$mitigated" == true ]] && label="MITIGATED"
        case "$sev" in
          CRITICAL) [[ "$OUTPUT_JSON" == false ]] && echo -e "${RED}[${label}]${RESET}  $*" ;;
          HIGH|MEDIUM) [[ "$OUTPUT_JSON" == false ]] && echo -e "${YELLOW}[${label}]${RESET}  $*" ;;
          *) [[ "$QUIET" == false && "$OUTPUT_JSON" == false ]] && echo -e "${CYAN}[${label}]${RESET}  $*" ;;
        esac
      }

      # Phrase the kernel-version clause according to what KVER_VERDICT
      # actually established — "in range" implies a confirmed NVD/distro
      # range hit (KVER_VERDICT=vulnerable); when the real verdict is
      # unknown/defer (no matching distro_status/vendor_defer row), say so
      # explicitly rather than borrowing the confident "in range" phrasing
      # for what is actually a conservative default.
      local kver_clause
      case "$KVER_VERDICT" in
        vulnerable) kver_clause="kernel ${kver} confirmed in affected range" ;;
        defer)      kver_clause="kernel ${kver} version could not be cleared (deferred to vendor advisory) — treated conservatively as affected" ;;
        *)          kver_clause="kernel ${kver} version unknown for this distro/release — no matching distro_status/vendor_defer row; treated conservatively as affected, NOT a confirmed range hit" ;;
      esac
      kver_clause="${kver_clause}${LIVE_PATCH_SUFFIX}"

      if [[ "$kver_affected" == true ]]; then
        local _cfx="${CVE_FIELD[fixed_versions]:-none}"
        local _cfx_tag=""
        case "$_cfx" in
          VERIFY|verify) _cfx_tag=" [fixed version UNCONFIRMED]" ;;
          none)          _cfx_tag=" [no fixed version recorded]" ;;
        esac
        if [[ -n "$mod_loaded_list" ]]; then
          overall_sev="${CVE_FIELD[severity]:-CRITICAL}"
          _ev FLAG "Severity synthesis" \
            "kernel affected AND module currently loaded ('${mod_loaded_list}') -> ${overall_sev} (blacklist is moot once already loaded)"
          _log_severity_tag "$overall_sev" false "${cve} (${name}): LIKELY VULNERABLE — ${kver_clause}; module(s) loaded: ${mod_loaded_list}${_cfx_tag}"
          _ev_print_stdout
          _emit_cve_finding \
            "${kver_clause}; loaded modules: ${mod_loaded_list}; socket AF=${CVE_FIELD[socket_af]:-N/A} accessible: ${socket_accessible}" \
            "$overall_sev"
        elif [[ "$socket_accessible" == true && ( "$mod_check_applicable" == false || -n "$mod_not_blacklisted" ) ]]; then
          overall_sev="${CVE_FIELD[severity]:-CRITICAL}"
          _ev FLAG "Severity synthesis" \
            "kernel affected AND socket accessible AND module gate not closed (module_names=${CVE_FIELD[module_names]:-none}, not-blacklisted='${mod_not_blacklisted:-n/a}') -> ${overall_sev}"
          _log_severity_tag "$overall_sev" false "${cve} (${name}): LIKELY VULNERABLE — ${kver_clause}; socket accessible and no effective module gate${_cfx_tag}"
          _ev_print_stdout
          _emit_cve_finding \
            "${kver_clause}; socket AF=${CVE_FIELD[socket_af]:-N/A} accessible: ${socket_accessible}; modules not blacklisted: ${mod_not_blacklisted:-n/a (no module gate for this CVE)}" \
            "$overall_sev"
        elif [[ "$socket_accessible" == true && "$mod_fully_blacklisted" == true ]]; then
          overall_sev="HIGH"
          _ev FLAG "Severity synthesis" \
            "kernel affected; socket family reachable BUT module(s) confirmed blacklisted (${CVE_FIELD[module_names]:-none}) -> HIGH, not CRITICAL — socket check only confirms family-level reachability (e.g. AF_ALG core), not that the specific blacklisted transform can load; blacklist is a real but not fully-verified-at-this-precision mitigation"
          _log_severity_tag "$overall_sev" true "${cve} (${name}): ${kver_clause}; socket family reachable but module(s) blacklisted — downgraded from CRITICAL, verify blacklist covers the exact code path${_cfx_tag}"
          _ev_print_stdout
          _emit_cve_finding \
            "${kver_clause}; socket AF=${CVE_FIELD[socket_af]:-N/A} family is reachable, but module(s) ${CVE_FIELD[module_names]:-none} are confirmed blacklisted in /etc/modprobe.d — this blocks auto-load of the specific vulnerable transform at request_module() time, though this check cannot independently confirm the blacklist covers every code path the socket check's family-level probe does not exercise (e.g. bind()-time algorithm lookup)" \
            "$overall_sev"
        elif [[ -n "$mod_not_blacklisted" ]]; then
          overall_sev="HIGH"
          _ev FLAG "Severity synthesis" \
            "kernel affected; modules not loaded but not blacklisted (${mod_not_blacklisted}) — auto-load possible -> HIGH"
          _log_severity_tag "$overall_sev" false "${cve} (${name}): ${kver_clause}; module(s) not loaded but NOT blacklisted (auto-load risk): ${mod_not_blacklisted}${_cfx_tag}"
          _ev_print_stdout
          _emit_cve_finding \
            "${kver_clause}; modules not currently loaded but not blacklisted — auto-load on socket creation is possible: ${mod_not_blacklisted}" \
            "$overall_sev"
        else
          overall_sev="MEDIUM"
          _ev FLAG "Severity synthesis" \
            "kernel affected; modules not loaded and appear blacklisted/absent, socket not accessible/not applicable — interim mitigation likely, patch still required -> MEDIUM"
          _log_severity_tag "$overall_sev" true "${cve} (${name}): ${kver_clause}; modules appear blacklisted or absent${_cfx_tag}"
          _ev_print_stdout
          _emit_cve_finding \
            "${kver_clause}; modules not loaded and appear blacklisted, socket not accessible or not applicable — interim mitigation may be in effect, but kernel patch is still required" \
            "$overall_sev"
        fi
      else
        # kver_affected is false, but the five-state verdict distinguishes a
        # genuine not-affected/fixed from an inconclusive defer/unknown. Only the
        # former is a clean pass; defer/unknown must warn rather than reassure.
        case "$KVER_VERDICT" in
          defer|unknown)
            local _incon_sev="MEDIUM"
            _ev INFO "Severity synthesis" \
              "kernel version verdict '${KVER_VERDICT}' is inconclusive (not a confirmed fix); module state: loaded='${mod_loaded_list:-none}', not-blacklisted='${mod_not_blacklisted:-none}', socket=${socket_accessible} -> ${_incon_sev} (verify)"
            warn "${cve} (${name}): kernel patch status ${KVER_VERDICT} (not confirmed fixed) — verify; module(s) loaded='${mod_loaded_list:-none}' socket=${socket_accessible}"
            _ev_print_stdout
            _emit_cve_finding \
              "kernel version verdict inconclusive (${KVER_VERDICT}) — patch status not confirmed; loaded modules: ${mod_loaded_list:-none}; socket accessible: ${socket_accessible}. Verify against vendor advisory before assuming patched." \
              "$_incon_sev"
            ;;
          *)
            _ev PASS "Severity synthesis" "kernel not affected (${KVER_VERDICT:-not-affected}) -> INFO (not vulnerable on version)"
            ok "${cve} (${name}): kernel ${kver} not affected (${KVER_VERDICT:-not-affected})"
            _ev_print_stdout
            add_finding "cve_${_cve_id_slug}" "INFO" \
              "${name} (${cve}) — kernel ${kver} appears not affected (${KVER_VERDICT:-not-affected})" \
              "CVE: ${cve}. Compound check: kernel version verdict=${KVER_VERDICT:-not-affected} (not in affected range / at or above fix). Module status: loaded=${mod_loaded_list:-none}, not-blacklisted=${mod_not_blacklisted:-none}. Socket accessible: ${socket_accessible}." \
              "N/A — kernel version check passed." "N/A" \
              "Verify with distribution advisory. Continue applying kernel updates." \
              "$(_ev_pack)"
            ;;
        esac
      fi
      ;;

    # -----------------------------------------------------------------------
    manual)
      # Advisory/tracking entry for CVEs that do NOT reduce to a kernel
      # version, module, or socket test (e.g. container-runtime / userspace
      # CVEs). The actual behavioural detection, if any, lives in a dedicated
      # script check (named in the entry's rec/notes). Here we emit a finding at
      # the configured severity so the CVE id appears in the report for
      # inventory/compliance, with detection guidance carried in rec.
      # A dedicated script check that already assessed this CVE (version AND
      # mitigating factors) owns the finding; don't add a static duplicate.
      if has_state "CVE_OWNER_${cve}"; then
        ok "${cve} (${name}): assessed by $(get_state "CVE_OWNER_${cve}") — see that check's finding (version + mitigating factors)"
        return
      fi
      local msev="${CVE_FIELD[severity]:-MEDIUM}"
      local comp="${CVE_FIELD[component]:-}"
      local comp_fixed="${CVE_FIELD[component_fixed]:-}"
      local ctx="manual/advisory tracking entry — no kernel version/module test applies"
      [[ -n "$comp" ]] && ctx="${ctx}; affected component: ${comp}"
      [[ -n "$comp_fixed" ]] && ctx="${ctx}; fixed in ${comp}: ${comp_fixed}"

      # --- Check-52 cross-reference (runc only) --------------------------
      # check_runtime_versions (check 52) runs earlier in this script and
      # actively probes for a reachable runc binary. If it found one, its
      # verdict is authoritative for this specific CVE and MUST be used
      # instead of falling through to the generic advisory below — otherwise
      # this entry silently ignores a detection result that already exists
      # in the same run, and always renders as CRITICAL with the conf's
      # static component_fixed= text even when the installed version is
      # years newer than the fix.
      local runc_verdict=""
      case "$cve" in
        CVE-2019-5736)  runc_verdict="$RUNC_VERDICT_CVE_2019_5736" ;;
        CVE-2024-21626) runc_verdict="$RUNC_VERDICT_CVE_2024_21626" ;;
      esac
      if [[ "$comp" == "runc" && -n "$runc_verdict" ]]; then
        if [[ "$runc_verdict" == "vulnerable" ]]; then
          crit "${cve} (${name}): CONFIRMED — runc ${RUNC_DETECTED_VERSION} at ${RUNC_DETECTED_PATH} predates the fix (${comp_fixed})"
          _ev FLAG "Check 52 cross-reference" \
            "runc ${RUNC_DETECTED_VERSION} detected at ${RUNC_DETECTED_PATH}; predates ${comp}'s fix (${comp_fixed}) — confirmed vulnerable, not advisory-only"
          _ev_print_stdout
          _emit_cve_finding \
            "runc ${RUNC_DETECTED_VERSION} detected at ${RUNC_DETECTED_PATH} (via check 52) — predates the ${comp_fixed} fix for this CVE. This is a definitive verdict from an actually-reachable binary, not an inventory-only advisory." \
            "$msev"
        else
          ok "${cve} (${name}): runc ${RUNC_DETECTED_VERSION} at ${RUNC_DETECTED_PATH} is at or above the ${comp_fixed} fix — not vulnerable"
          _ev PASS "Check 52 cross-reference" \
            "runc ${RUNC_DETECTED_VERSION} detected at ${RUNC_DETECTED_PATH}; at or above ${comp}'s fix (${comp_fixed})"
          _ev_print_stdout
          _emit_cve_finding \
            "runc ${RUNC_DETECTED_VERSION} detected at ${RUNC_DETECTED_PATH} (via check 52) — at or above the ${comp_fixed} fix for this CVE. Confirmed not vulnerable, not merely 'no signal'." \
            "INFO"
        fi
        return
      fi

      # --- Check-52 cross-reference (containerd CRI cluster) -------------
      # The 2026-06 containerd CRI-plugin CVEs (component=containerd) are keyed
      # off check 52's live, branch-aware containerd probe the same way the runc
      # CVEs are, so a reachable binary yields a definitive verdict instead of a
      # static CRITICAL advisory. CVE-2026-46680 keeps its own (behavioural)
      # handling and is intentionally NOT in this list.
      case "$cve" in
        CVE-2026-50195|CVE-2026-53488|CVE-2026-53492|CVE-2026-53489|CVE-2026-47262)
          if [[ "$comp" == "containerd" && -n "$CONTAINERD_CRI_VERDICT" ]]; then
            if [[ "$CONTAINERD_CRI_VERDICT" == "vulnerable" ]]; then
              crit "${cve} (${name}): CONFIRMED — containerd ${CONTAINERD_DETECTED_VERSION} at ${CONTAINERD_DETECTED_PATH} predates its branch fix (CRI cluster: 2.3.2/2.2.5/2.1.9/2.0.10/1.7.33)"
              _ev FLAG "Check 52 cross-reference" \
                "containerd ${CONTAINERD_DETECTED_VERSION} detected at ${CONTAINERD_DETECTED_PATH}; predates the CRI-cluster branch fix — confirmed vulnerable, not advisory-only"
              _ev_print_stdout
              _emit_cve_finding \
                "containerd ${CONTAINERD_DETECTED_VERSION} detected at ${CONTAINERD_DETECTED_PATH} (via check 52) — predates the branch fix for the 2026-06 CRI cluster. Definitive verdict from an actually-reachable binary, not an inventory-only advisory." \
                "$msev"
            else
              ok "${cve} (${name}): containerd ${CONTAINERD_DETECTED_VERSION} at ${CONTAINERD_DETECTED_PATH} is at or above its branch fix — not vulnerable"
              _ev PASS "Check 52 cross-reference" \
                "containerd ${CONTAINERD_DETECTED_VERSION} detected at ${CONTAINERD_DETECTED_PATH}; at or above the CRI-cluster branch fix"
              _ev_print_stdout
              _emit_cve_finding \
                "containerd ${CONTAINERD_DETECTED_VERSION} detected at ${CONTAINERD_DETECTED_PATH} (via check 52) — at or above the branch fix for this CVE. Confirmed not vulnerable, not merely 'no signal'." \
                "INFO"
            fi
            return
          fi ;;
      esac

      # --- Fallback: no check-52 detection available here -----------------
      # Dual-nature entries (e.g. CVE-2022-0492 cgroup release_agent) carry
      # enriched version data as a SUPPORTING signal even though the primary
      # verdict is behavioural. If any version field is present, run the verdict
      # and record it as evidence — it must not be silently ignored.
      if [[ -n "${CVE_FIELD[upstream_ranges]:-}" || -n "${CVE_FIELD[distro_status]:-}" || -n "${CVE_FIELD[upstream_fixed]:-}" || -n "${CVE_FIELD[vendor_defer]:-}" ]]; then
        local mvres mverdict meviden
        mvres="$(cve_kernel_verdict)"
        mverdict="${mvres%%|*}"; meviden="${mvres#*|}"
        case "$mverdict" in
          vulnerable)
            _ev FLAG "Version signal (supporting)" "$meviden — running kernel lacks the fix; combined with the behavioural precondition this CVE is exploitable"
            ctx="${ctx}; version signal: VULNERABLE (${meviden})" ;;
          fixed|not-affected)
            _ev PASS "Version signal (supporting)" "$meviden — kernel carries the fix/hardening; exploitability depends on the behavioural precondition only"
            ctx="${ctx}; version signal: ${mverdict} (${meviden})" ;;
          defer)
            _ev INFO "Version signal (supporting)" "$meviden" ;;
          *)
            _ev INFO "Version signal (supporting)" "$meviden" ;;
        esac
      fi

      _ev SKIP "Automated detection" \
        "primary detection is behavioural / component-version based; tracked as advisory at severity ${msev}${comp:+; component=${comp}}${comp_fixed:+; component fixed=${comp_fixed}} — confirm via dedicated check / installed component version"
      warn "${cve} (${name}): advisory tracking entry (severity ${msev}) — verify via dedicated check / component version"
      _ev_print_stdout
      _emit_cve_finding "$ctx" "$msev"
      ;;

    *)
      info "${cve} (${name}): unknown check_type '${check_type}' — skipping"
      ;;
  esac
}

# ---------------------------------------------------------------------------
# run_cve_checks  —  main entry point
# Reads the config file and dispatches checks for each CVE block.
# ---------------------------------------------------------------------------
run_cve_checks() {
  local conf="${1:-$CVE_CONF}"

  hdr "CVE checks (config-driven) — ${conf}"

  # Detect the running distro/release/flavour/package-version once, up front,
  # so every kernel-version verdict uses accurate, scheme-correct comparison.
  detect_running_system
  info "Version context: distro=${RUN_DISTRO_ID}/${RUN_DISTRO_REL} flavour=${RUN_KFLAVOUR} kernel=${RUN_KVER_RAW} pkgver=${RUN_KPKG_VER}"

  if [[ ! -f "$conf" ]]; then
    warn "CVE config file not found: ${conf}"
    warn "Skipping config-driven CVE checks. Set CVE_CONF=/path/to/cve_checks.conf"
    add_finding "cve_conf_missing" "MEDIUM" \
      "CVE check config file not found: ${conf}" \
      "The config-driven CVE check engine could not find its database file at '${conf}'. CVE checks for Copy Fail, Dirty Frag, Flipping Pages, Attack of the Vsock, and other recent CVEs were skipped." \
      "CVE checks that were skipped may include actively exploited vulnerabilities. Running without the CVE database reduces audit coverage significantly." \
      "Not applicable — this is an audit tool configuration issue." \
      "Ensure cve_checks.conf is co-located with container_escape_audit.sh, or set the CVE_CONF environment variable to the correct path."
    return
  fi

  if [[ ! -r "$conf" ]]; then
    warn "CVE config file not readable: ${conf}"
    return
  fi

  info "Loading CVE database from: ${conf}"

  # Parse the config file into blocks separated by blank lines,
  # skipping comment lines (starting with #) and the file-level header comments.
  local current_block=""
  local block_count=0
  local check_count=0

  while IFS= read -r line; do
    # Skip pure comment lines at the file level (outside a block)
    if [[ "$line" =~ ^[[:space:]]*# && -z "$current_block" ]]; then
      continue
    fi

    # A line starting with 'cve_id=' starts a new block
    if [[ "$line" =~ ^cve_id= ]]; then
      # Flush any previous block that might not have had a trailing blank line
      if [[ -n "$current_block" ]]; then
        _load_cve_block "$current_block"
        if [[ -n "${CVE_FIELD[cve_id]:-}" ]]; then
          (( block_count++ ))
          _run_single_cve_check
          (( check_count++ ))
        fi
        current_block=""
      fi
    fi

    # Blank line = block terminator
    if [[ -z "${line// /}" ]]; then
      if [[ -n "$current_block" ]]; then
        _load_cve_block "$current_block"
        if [[ -n "${CVE_FIELD[cve_id]:-}" ]]; then
          (( block_count++ ))
          _run_single_cve_check
          (( check_count++ ))
        fi
        current_block=""
      fi
      continue
    fi

    # Accumulate non-comment, non-blank lines into current block
    [[ "$line" =~ ^[[:space:]]*# ]] && continue
    current_block+="${line}"$'\n'

  done < "$conf"

  # Flush final block (file may not end with a blank line)
  if [[ -n "$current_block" ]]; then
    _load_cve_block "$current_block"
    if [[ -n "${CVE_FIELD[cve_id]:-}" ]]; then
      (( block_count++ ))
      _run_single_cve_check
      (( check_count++ ))
    fi
  fi

  info "CVE database: ${check_count} checks run from ${conf}"
}

# ===========================================================================
# MAIN
# ===========================================================================

if [[ "$OUTPUT_JSON" == false ]]; then
  echo -e "${BOLD}${CYAN}"
  echo "========================================================"
  echo "  container_escape_audit.sh v${SCRIPT_VERSION}"
  echo "  Container escape vector detection"
  echo "  FOR AUTHORISED SECURITY ASSESSMENTS ONLY"
  echo "========================================================"
  echo -e "${RESET}"
  [[ "$NO_REPORT" == false && "$CHECK_UPDATES" == false ]] && echo -e "  Report will be written to: ${BOLD}${REPORT_FILE}${RESET}\n"
fi

check_for_updates

# --check-updates is a standalone mode: run the check, then exit — never
# fall through into the full audit as well.
if [[ "$CHECK_UPDATES" == true ]]; then
  exit 0
fi

# ---------------------------------------------------------------------------
# Checks 1-23: original container escape checks
# ---------------------------------------------------------------------------
check_privileged
check_capabilities
check_namespaces
check_mounts
check_proc
check_k8s_serviceaccount
check_env_secrets
check_cron
check_auth_files
check_memory_access
check_security_profiles
check_cgroup_release_agent
check_suid
check_kernel
check_imds
check_kubelet_api
check_ld_preload
check_escape_tools
check_cgroupv2
check_secret_mounts
check_ssh_keys
check_module_loading
check_overlayfs

# ---------------------------------------------------------------------------
# Checks 24-35: extended escape / runtime checks (CVE checks now via config engine below)
# ---------------------------------------------------------------------------
check_nvidiascape
check_runc_masked_path
check_user_namespace_mapping
check_ebpf_exposure
check_debugfs
check_k8s_rbac_escalation
check_additional_runtime_sockets
check_kernel_keyring
check_oci_hooks
check_core_pattern_deep
check_proc_ns_leakage

# ---------------------------------------------------------------------------
# Checks 36-47: kernel hardening posture (read-only sysctl/module checks)
# ---------------------------------------------------------------------------
check_kh_kptr_restrict
check_kh_dmesg_restrict
check_kh_aslr
check_kh_link_protections
check_kh_fifo_regular_protections
check_kh_syncookies
check_kh_network_routing
check_kh_ip_forwarding
check_kh_userns
check_kh_perf_event
check_kh_dangerous_modules

# ---------------------------------------------------------------------------
# Checks 48-51: gap-analysis behavioural probes (2026-06)
# Read-only reachability probes for subsystems flagged by cve_monitor.py
# --gap-analysis. They complement the config-driven CVE engine below.
# ---------------------------------------------------------------------------
check_io_uring_exposure
check_ktls_ulp_exposure
check_kata_agent_socket
check_kvm_arm64_vgic_its

# ---------------------------------------------------------------------------
# Check 52: container runtime version probe (best-effort, read-only)
# Provides the detection signal referenced by the manual-type runc CVE entries.
# ---------------------------------------------------------------------------
check_runtime_versions

# ---------------------------------------------------------------------------
# Check 53: Docker Engine AuthZ plugin bypass (CVE-2026-34040)
# ---------------------------------------------------------------------------
check_docker_authz_bypass

# ---------------------------------------------------------------------------
# Check 54: DRM render-node exposure (CVE-2026-46215 GEM change_handle UAF)
# Behavioural precondition probe; the kernel-version verdict is produced by the
# config-driven CVE engine below (CVE-2026-46215 conf entry).
# ---------------------------------------------------------------------------
check_drm_render_node_escape

# ---------------------------------------------------------------------------
# Check 55: XFS reflink exposure (CVE-2026-64600 RefluXFS)
# Check 56: net/sched tc-action exposure (CVE-2026-53264)
# Behavioural precondition probes; the kernel-version verdicts are produced by
# the config-driven CVE engine below (CVE-2026-64600 / CVE-2026-53264 entries).
# ---------------------------------------------------------------------------
check_xfs_reflink_exposure
check_netsched_actapi_uaf

# ---------------------------------------------------------------------------
# Checks 57-59: MAC confinement depth (AppArmor mode/mediation, SELinux
# domain/MCS, active LSM stack). These extend the binary "is it on?" answer of
# check 11 with the mode-, domain-, and stack-level detail that determines
# whether the MAC is actually confining this container.
# ---------------------------------------------------------------------------
check_apparmor_confinement_depth
check_selinux_domain_mcs
check_lsm_stack

# ---------------------------------------------------------------------------
# Check 60: KVM/x86 shadow-MMU exposure — behavioural reachability signal for
# the x86 KVM escapes (Zapscape CVE-2026-64561, Januscape CVE-2026-53359),
# parallel to check 51's arm64 ITScape probe. Flags writable/world-writable
# /dev/kvm (the RHEL-family 0666 LPE path and container /dev/kvm exposure) and
# nested-virt exposure.
# ---------------------------------------------------------------------------
check_kvm_x86_shadow_mmu_exposure

# ---------------------------------------------------------------------------
# Check 61: unauthenticated network-service detection — ONLY runs with --network
# (opt-in active probing; connect-and-identify only, no exploitation).
# ---------------------------------------------------------------------------
check_network_unauth_services

# ---------------------------------------------------------------------------
# Config-driven CVE checks (reads cve_checks.conf)
# ---------------------------------------------------------------------------
# CVE_CONF was already resolved earlier (CLI flag > environment variable >
# script directory), right after argument parsing — see there.
# ---------------------------------------------------------------------------
# Check 62: kernel live-patching status (read-only). Live-patch agents apply CVE
# fixes to the RUNNING kernel in memory WITHOUT changing uname -r, so version-
# based CVE detection cannot see them. Runs BEFORE run_cve_checks so the caveat
# (LIVE_PATCH_SUFFIX) is appended to version-based verdicts.
# ---------------------------------------------------------------------------
check_live_patching() {
  hdr "62. Kernel live-patching status"
  local agents=() effective=""
  if [[ -d /sys/kernel/livepatch ]]; then
    local lp; lp=$(ls -1 /sys/kernel/livepatch/ 2>/dev/null | tr "\n" "," | sed "s/,$//")
    [[ -n "$lp" ]] && agents+=("kernel livepatch framework (loaded: ${lp})")
  fi
  if command -v kcarectl >/dev/null 2>&1; then
    agents+=("KernelCare")
    effective="$(kcarectl --uname 2>/dev/null | head -1)"
  fi
  command -v canonical-livepatch >/dev/null 2>&1 && agents+=("Canonical Livepatch (Ubuntu Pro)")
  command -v kpatch >/dev/null 2>&1 && agents+=("kpatch")
  { command -v uptrack-uname >/dev/null 2>&1 || command -v uptrack-show >/dev/null 2>&1; } && agents+=("Oracle Ksplice")
  if (( ${#agents[@]} > 0 )); then
    set_state LIVE_PATCHED true
    set_state LIVE_PATCH_TOOL "${agents[0]}"
    [[ -n "$effective" ]] && set_state LIVE_PATCH_EFFECTIVE_UNAME "$effective"
    LIVE_PATCH_SUFFIX=" | NOTE: live-patching active (${agents[0]}) — version-based verdict; a live patch may already fix this without a version change — confirm via the live-patch tool, not uname."
    warn "Kernel live-patching present: ${agents[*]} — version-based CVE verdicts below may be STALE (a live patch can fix a CVE without changing uname -r)$( [[ -n "$effective" ]] && echo "; effective level: ${effective}" )"
    add_finding "kernel_live_patching" "INFO" \
      "Kernel live-patching active: ${agents[*]}" \
      "A kernel live-patching mechanism was detected (${agents[*]})$( [[ -n "$effective" ]] && echo "; effective patched-kernel level: ${effective}" ). Live patches apply CVE fixes to the running kernel in memory WITHOUT changing uname -r." \
      "Version-based CVE detection cannot see live-applied fixes: a CVE flagged vulnerable/verify from the kernel version may already be closed by a live patch, and an agent being present does not by itself guarantee any specific CVE is covered. On a live-patched host the version string is NOT authoritative. Especially relevant on CloudLinux (KernelCare is the norm) and Ubuntu Pro nodes." \
      "Informational — changes how to read every version-based CVE finding in this report." \
      "Confirm each flagged CVE against the live-patch tool, not the kernel version: KernelCare kcarectl --patch-info / --uname; Canonical Livepatch canonical-livepatch status; kpatch kpatch list; Ksplice uptrack-show. Treat the agent coverage list as the source of truth."
  else
    ok "No kernel live-patching agent detected — version-based CVE verdicts reflect the booted kernel"
  fi
}

check_live_patching


# ---------------------------------------------------------------------------
# Check 63 — OpenSSH *sshole password-authentication bypass (CVE-2026-123158)
# ---------------------------------------------------------------------------
# Ported (read-only, detection-only) from the author's MaSSHole checker
# (github.com/liamromanis101/MaSSHole, MIT) --local mode. On musl libc,
# OpenSSH's own password check (used when sshd runs WITHOUT PAM) accepts an
# oversized password (257-1024 bytes) for accounts whose /etc/shadow field is
# "*" (no password). Highly relevant to Kubernetes: a large share of container
# images are Alpine/musl, and a node or sidecar running openssh-server (not
# PAM, PasswordAuthentication on) with a "*" account is remotely authable.
# Fixed in OpenSSH 10.6p2 and Alpine package backports. Exploited in the wild.
# This check NEVER sends a password and NEVER attempts the bypass.
sshole_ver_num() {   # "10.3p1" -> 100301 ; "9.9p2" -> 90902
  echo "$1" | awk -F'[.p]' '{ printf "%d\n", $1*10000 + $2*100 + ($3==""?0:$3) }'
}
sshole_ver_status() {   # VERSION -> patched | unpatched | ambiguous
  local n; n=$(sshole_ver_num "$1")
  case "$1" in
    *p*) if [[ "$n" -ge "$(sshole_ver_num 10.6p2)" ]]; then echo patched; else echo unpatched; fi ;;
    *)   if   [[ "$n" -ge 100700 ]]; then echo patched
         elif [[ "$n" -ge 100600 ]]; then echo ambiguous
         else echo unpatched; fi ;;
  esac
}
sshole_alpine_fixed() {   # branch -> fixed openssh apk version
  case "$1" in
    edge) echo "10.6_p2-r0" ;; 3.24) echo "10.3_p1-r2" ;; 3.23) echo "10.2_p1-r1" ;;
    3.22) echo "10.0_p1-r11" ;; 3.21) echo "9.9_p2-r1" ;; 3.20) echo "9.7_p1-r6" ;;
    *) echo "" ;;
  esac
}
sshole_apk_ver() {   # installed apk package version from the apk db
  local db=/lib/apk/db/installed
  [[ -r "$db" ]] || return 1
  awk -v p="$1" '/^P:/{name=substr($0,3)} /^V:/{if(name==p){print substr($0,3);exit}} /^$/{name=""}' "$db"
}

check_sshole() {
  hdr "63. OpenSSH *sshole password-auth bypass (CVE-2026-123158)"
  local PROBE_ADDR="192.0.2.1" PROBE_HOST="k8s-audit.invalid" FIXED_UPSTREAM="10.6p2"
  local IS_ROOT=no; [[ "$(id -u)" == 0 ]] && IS_ROOT=yes
  [[ "$IS_ROOT" == yes ]] || warn "Not root: /etc/shadow and 'sshd -T' checks will be incomplete (run as root for a full verdict)."

  # --- 1. sshd present -----------------------------------------------------
  local SSHD="" SSHD_VER="" pid exe
  for pid in $(pidof sshd sshd.pam 2>/dev/null); do
    exe=$(readlink "/proc/$pid/exe" 2>/dev/null); exe=${exe% (deleted)}
    [[ -n "$exe" && -x "$exe" ]] && { SSHD=$exe; break; }
  done
  [[ -z "$SSHD" ]] && SSHD=$(command -v sshd 2>/dev/null)
  local c
  for c in /usr/sbin/sshd /usr/sbin/sshd.pam /usr/local/sbin/sshd /sbin/sshd; do
    [[ -z "$SSHD" && -x "$c" ]] && SSHD=$c
  done
  if [[ -z "$SSHD" ]]; then
    if [[ -x /usr/sbin/dropbear ]] || command -v dropbear >/dev/null 2>&1; then
      info "Dropbear is present (not affected); no OpenSSH sshd found."
    fi
    ok "NOT AFFECTED — no OpenSSH sshd installed here."
    set_state SSHOLE_STATUS not-affected-no-sshd
    return 0
  fi
  SSHD_VER=$("$SSHD" -V 2>&1 | sed -n 's/.*OpenSSH_\([0-9][0-9]*\.[0-9][0-9]*\(p[0-9][0-9]*\)\{0,1\}\).*/\1/p' | head -n1)
  [[ -z "$SSHD_VER" ]] && SSHD_VER=$(ssh -V 2>&1 | sed -n 's/.*OpenSSH_\([0-9][0-9]*\.[0-9][0-9]*\(p[0-9][0-9]*\)\{0,1\}\).*/\1/p' | head -n1)
  info "sshd binary: $SSHD"
  info "OpenSSH version: ${SSHD_VER:-unknown}"

  # --- 2. C library --------------------------------------------------------
  local MUSL=unknown
  if ldd "$SSHD" 2>&1 | grep -qi musl || ls /lib/ld-musl-*.so.1 >/dev/null 2>&1; then
    MUSL=yes; warn "sshd is linked against musl libc (precondition met)."
  elif ldd --version 2>&1 | grep -qiE 'glibc|gnu libc|gnu c library'; then
    MUSL=no
    ok "NOT AFFECTED — glibc system (the bug is musl-only)."
    set_state SSHOLE_STATUS not-affected-glibc
    return 0
  else
    warn "Could not determine C library; continuing as if musl."
  fi
  set_state SSHOLE_MUSL "$MUSL"

  # --- 3. patch level ------------------------------------------------------
  local PATCHED=unknown ALPINE_BRANCH="" PKGVER="" PKG="" FIXED=""
  if [[ -r /etc/alpine-release ]]; then
    local rel; rel=$(cat /etc/alpine-release)
    case "$rel" in
      *_alpha*|*_beta*) ALPINE_BRANCH=edge ;;
      *) ALPINE_BRANCH=$(echo "$rel" | cut -d. -f1,2) ;;
    esac
    grep -qs '/edge/' /etc/apk/repositories && ALPINE_BRANCH=edge
    info "Alpine release $rel (branch: $ALPINE_BRANCH)"
    local p v
    for p in openssh-server openssh-server-pam; do
      v=$(sshole_apk_ver "$p"); [[ -n "$v" ]] && { PKG=$p; PKGVER=$v; info "Installed: $p-$v"; }
    done
    [[ -z "$PKGVER" ]] && warn "sshd is not from an Alpine package (custom build?)."
    FIXED=$(sshole_alpine_fixed "$ALPINE_BRANCH")
    if [[ -n "$PKGVER" && -n "$FIXED" ]] && command -v apk >/dev/null 2>&1; then
      local cmp; cmp=$(apk version -t "$PKGVER" "$FIXED" 2>/dev/null)
      if [[ "$cmp" == "<" ]]; then PATCHED=no; warn "$PKG $PKGVER is older than fixed $FIXED."
      else PATCHED=yes; ok "$PKG $PKGVER >= fixed $FIXED."; fi
    elif [[ -n "$PKGVER" ]]; then
      warn "No fixed-version entry for branch '$ALPINE_BRANCH' (3.16-3.19 were also patched — check the Alpine secdb)."
    fi
  fi
  if [[ "$PATCHED" == unknown && -n "$SSHD_VER" ]]; then
    local vs; vs=$(sshole_ver_status "$SSHD_VER")
    if [[ "$vs" == patched ]]; then PATCHED=yes; ok "OpenSSH $SSHD_VER >= $FIXED_UPSTREAM."
    elif [[ "$vs" == ambiguous ]]; then
      warn "OpenSSH $SSHD_VER: banner lacks the p1/p2 suffix; cannot tell 10.6p1 (vulnerable) from 10.6p2 (fixed)."
    elif [[ -z "$ALPINE_BRANCH" || -z "${PKGVER:-}" ]]; then
      PATCHED=no; warn "OpenSSH $SSHD_VER < $FIXED_UPSTREAM (not from a distro package; no backport assumed)."
    fi
  fi
  set_state SSHOLE_PATCHED "$PATCHED"
  # running daemon started before an upgrade?
  local STALE=no
  for pid in $(pidof sshd sshd.pam 2>/dev/null); do
    exe=$(readlink "/proc/$pid/exe" 2>/dev/null); case "$exe" in *"(deleted)"*) STALE=yes ;; esac
  done
  [[ "$STALE" == yes ]] && warn "A running sshd uses a deleted/replaced binary: restart sshd to load the fix."

  # --- 4. PAM and effective configuration ----------------------------------
  local CFG PA PRL UP PAM_SAFE
  CFG=$("$SSHD" -T 2>/dev/null)
  if [[ -z "$CFG" ]]; then
    warn "'sshd -T' failed (need root / readable host keys); falling back to config grep."
    PA=$(cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | awk 'tolower($1)=="passwordauthentication"{print tolower($2);exit}'); PA=${PA:-yes}
    PRL=$(cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | awk 'tolower($1)=="permitrootlogin"{print tolower($2);exit}'); PRL=${PRL:-prohibit-password}
    UP=$(cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | awk 'tolower($1)=="usepam"{print tolower($2);exit}'); UP=${UP:-no}
  else
    PA=$(echo "$CFG"  | awk '$1=="passwordauthentication"{print $2}')
    PRL=$(echo "$CFG" | awk '$1=="permitrootlogin"{print $2}')
    UP=$(echo "$CFG"  | awk '$1=="usepam"{print $2}')
    [[ -z "$UP" ]] && { UP=no; info "sshd built without PAM support."; }
  fi
  if [[ "$UP" == yes ]]; then ok "UsePAM yes: passwords checked via PAM — not affected."; PAM_SAFE=yes
  else warn "UsePAM no / no PAM: sshd checks passwords itself via crypt() (precondition met)."; PAM_SAFE=no; fi
  if [[ "$PA" == yes ]]; then warn "PasswordAuthentication yes (global) (precondition met)."
  else ok "PasswordAuthentication $PA (global)."; fi
  info "PermitRootLogin $PRL"
  set_state SSHOLE_USEPAM "$UP"; set_state SSHOLE_PASSWORDAUTH "$PA"

  # --- 5. accounts ---------------------------------------------------------
  local SHORT="" HASHES=0 REACHABLE=""
  if [[ -r /etc/shadow ]]; then
    HASHES=$(awk -F: '$2 ~ /^\$[56]\$/ {n++} END {print n+0}' /etc/shadow)
    if [[ "$HASHES" -gt 0 ]]; then warn "$HASHES account(s) have SHA-256/512 password hashes (a reported precondition)."
    else ok "No SHA-256/512 password hashes present (reported precondition not met)."; fi
    SHORT=$(awk -F: 'length($2) > 0 && length($2) < 4 {print $1 ":" $2}' /etc/shadow)
    if [[ -z "$SHORT" ]]; then
      ok "No accounts with a '*' (or other <4 char) password field."
    else
      local entry u f sh_ upa uprl reach tag ucfg
      for entry in $SHORT; do
        u=${entry%%:*}; f=${entry#*:}
        sh_=$(awk -F: -v u="$u" '$1==u{print $7}' /etc/passwd)
        upa=$PA; uprl=$PRL
        if [[ -n "$CFG" ]]; then
          ucfg=$("$SSHD" -T -C "user=$u,host=$PROBE_HOST,addr=$PROBE_ADDR" 2>/dev/null)
          if [[ -n "$ucfg" ]]; then
            upa=$(echo "$ucfg"  | awk '$1=="passwordauthentication"{print $2}')
            uprl=$(echo "$ucfg" | awk '$1=="permitrootlogin"{print $2}')
          fi
        fi
        reach=yes; [[ "$upa" == yes ]] || reach=no
        [[ "$u" == root && "$uprl" != yes ]] && reach=no
        case "$f" in "*") tag="'*'" ;; *) tag="'$f' (locked/short)" ;; esac
        if [[ "$reach" == yes && "$f" == "*" ]]; then
          crit "$u: shadow field $tag, shell=$sh_, password auth allowed -> EXPOSED"
          REACHABLE="$REACHABLE $u"
          case "$sh_" in */nologin|*/false) warn "  $u has a non-login shell, but auth still succeeds (e.g. port forwarding).";; esac
        else
          local extra=""; [[ "$u" == root ]] && extra=", permitrootlogin=$uprl"
          info "$u: shadow field $tag, shell=$sh_, passwordauth=$upa$extra (not exposed)"
        fi
      done
      info "Match blocks evaluated for an arbitrary remote address ($PROBE_ADDR); address-specific Match rules may differ for real clients."
    fi
  else
    warn "/etc/shadow not readable; cannot check account conditions (run as root for a full verdict)."
  fi
  REACHABLE="${REACHABLE# }"
  [[ -n "$REACHABLE" ]] && set_state SSHOLE_EXPOSED_ACCOUNTS "$REACHABLE"

  # --- 6. indicators of compromise (logs) ----------------------------------
  local IOC=no hits users pat f
  if [[ -n "$SHORT" ]]; then
    users=$(for e in $SHORT; do printf '%s|' "${e%%:*}"; done); users=${users%|}
    pat="Accepted password for ($users) from"
    hits=$(
      for f in /var/log/messages* /var/log/auth.log* /var/log/secure* /var/log/sshd*; do
        [[ -f "$f" ]] || continue
        case "$f" in *.gz) zcat "$f" 2>/dev/null ;; *) cat "$f" 2>/dev/null ;; esac | grep -E "$pat" | sed "s|^|$f: |"
      done
      command -v logread >/dev/null 2>&1 && logread 2>/dev/null | grep -E "$pat" | sed 's|^|logread: |'
      command -v journalctl >/dev/null 2>&1 && journalctl -q --no-pager 2>/dev/null | grep -E "$pat" | sed 's|^|journal: |'
    )
    if [[ -n "$hits" ]]; then
      IOC=yes
      crit "Password logins to accounts that have NO password were found (advisory: treat host as compromised):"
      echo "$hits" | head -n 20 | sed 's/^/      /'
    fi
  fi

  # --- verdict + finding ---------------------------------------------------
  if [[ "$IOC" == yes ]]; then
    set_state SSHOLE_STATUS compromised
    add_finding "cve_2026_123158_sshole_ioc" "CRITICAL" \
      "*sshole (CVE-2026-123158): indicators of compromise — password logins to password-less account(s)" \
      "On musl OpenSSH without PAM, accounts whose /etc/shadow field is '*' accept an oversized (257-1024 byte) password. Log entries show 'Accepted password' for such account(s): ${REACHABLE:-see evidence}." \
      "Confirmed remote authentication (and command execution as that account; root if the account is privileged) via the *sshole bypass. CVE-2026-123158, CVSS 8.1, exploited in the wild since disclosure (2026-11). A compromised container or node breaks all workload isolation on it." \
      "Attacker connects to the exposed OpenSSH service and submits a 257-1024 byte password for a known '*' account; musl crypt returns '*', which matches the stored field, so auth succeeds without valid credentials. This check does not attempt it." \
      "Treat this host/container as compromised: isolate, investigate, and rebuild from a trusted image. Then upgrade OpenSSH to the fixed version (apk upgrade openssh; OpenSSH >= 10.6p2) and restart sshd. Rotate any credentials/keys reachable from it." \
      "Log hits:\n$(echo "$hits" | head -n 20)"
    crit "VERDICT: INDICATORS OF COMPROMISE — patch, then investigate/rebuild."
    return 0
  fi
  if [[ "$PAM_SAFE" == yes ]]; then ok "VERDICT: NOT AFFECTED (PAM in use)."; set_state SSHOLE_STATUS not-affected-pam; return 0; fi
  if [[ "$PATCHED" == yes ]]; then
    if [[ "$STALE" == yes ]]; then
      warn "VERDICT: PATCHED ON DISK, but a running sshd uses the old binary — restart sshd."
      add_finding "cve_2026_123158_sshole_restart" "MEDIUM" \
        "*sshole (CVE-2026-123158): fixed on disk but running sshd not restarted" \
        "OpenSSH is patched on disk (>= fixed version) but a running sshd process is still using the previous (deleted) binary." \
        "Until sshd is restarted, the running daemon remains exploitable via the *sshole password-auth bypass." \
        "Same as the main finding — the live process predates the fix." \
        "Restart sshd to load the patched binary (e.g. rc-service sshd restart / systemctl restart ssh)." \
        "Running sshd binary shows '(deleted)' in /proc/<pid>/exe."
      set_state SSHOLE_STATUS patched-needs-restart
      return 0
    fi
    ok "VERDICT: PATCHED."; set_state SSHOLE_STATUS patched; return 0
  fi
  if [[ -n "$REACHABLE" && "$HASHES" -gt 0 && "$PATCHED" == no ]]; then
    set_state SSHOLE_STATUS vulnerable
    add_finding "cve_2026_123158_sshole" "HIGH" \
      "*sshole (CVE-2026-123158): OpenSSH on musl is remotely authable — exposed account(s):${REACHABLE:+ }$REACHABLE" \
      "sshd is musl-linked, runs without PAM, has PasswordAuthentication enabled, OpenSSH is older than the fixed version ($FIXED_UPSTREAM / distro backport), SHA-256/512 hashes are present, and account(s) with a '*' shadow field are reachable via password auth:${REACHABLE:+ }$REACHABLE." \
      "CVE-2026-123158 (*sshole), CVSS 8.1, exploited in the wild. A remote, unauthenticated attacker can log in as the exposed account (root if privileged) by sending an oversized password. Common on Alpine/musl container images and nodes running openssh-server — a direct foothold that collapses container isolation if the host or a privileged container is affected." \
      "Attacker submits a 257-1024 byte password for a known '*' account; musl crypt returns '*', matching the stored field, so authentication succeeds with no valid credentials. This check never attempts it." \
      "Upgrade OpenSSH to the fixed version (apk upgrade openssh; OpenSSH >= 10.6p2 / Alpine branch backport) and restart sshd. Immediate mitigation: set 'PasswordAuthentication no' (or 'UsePAM yes' where PAM is available) and reload sshd. Prefer key-only auth. Rebuild affected container images from a patched base." \
      "musl=$MUSL; UsePAM=$UP; PasswordAuthentication=$PA; OpenSSH=${SSHD_VER:-unknown}; patched=$PATCHED; sha_hashes=$HASHES; exposed=$REACHABLE"
    crit "VERDICT: VULNERABLE — exposed account(s):$REACHABLE"
    return 0
  fi
  if [[ "$PATCHED" == no ]]; then
    set_state SSHOLE_STATUS unpatched-conditions-unmet
    add_finding "cve_2026_123158_sshole_unpatched" "MEDIUM" \
      "*sshole (CVE-2026-123158): OpenSSH on musl is unpatched (not all exploit conditions currently met)" \
      "sshd is musl-linked and OpenSSH is older than the fixed version, but not every exploit precondition is currently satisfied (e.g. no reachable '*' account, no SHA hashes, or PasswordAuthentication off at audit time)." \
      "The host is one configuration change away from exploitable (a new '*' account, a config reload). CVE-2026-123158, CVSS 8.1, exploited in the wild." \
      "See the main *sshole finding — same bypass; the preconditions can be met by routine configuration drift." \
      "Upgrade OpenSSH to the fixed version (>= 10.6p2 / Alpine backport) and restart sshd regardless; prefer key-only auth and UsePAM yes." \
      "musl=$MUSL; UsePAM=$UP; PasswordAuthentication=$PA; OpenSSH=${SSHD_VER:-unknown}; patched=$PATCHED; sha_hashes=$HASHES"
    warn "VERDICT: UNPATCHED, but not all exploit conditions currently met — upgrade anyway."
    return 0
  fi
  set_state SSHOLE_STATUS indeterminate
  warn "VERDICT: INDETERMINATE — patch level unknown; review the findings above (run as root for a full verdict)."
  return 0
}

check_sshole


# ---------------------------------------------------------------------------
# Check 64 — Kernel usermode-helper write primitives
# ---------------------------------------------------------------------------
# The siblings of core_pattern (check 34): kernel features that run an
# attacker-controlled path as root on the host when their control file is
# writable from the container and the triggering event fires. All read-only
# (-w tests + value reads); never writes to any of them.
check_umh_primitives() {
  hdr "64. Kernel usermode-helper write primitives (modprobe_path / uevent_helper / binfmt_misc)"
  local found=no

  # modprobe_path --------------------------------------------------------
  if [[ -e /proc/sys/kernel/modprobe ]]; then
    local mp; mp=$(cat /proc/sys/kernel/modprobe 2>/dev/null)
    if [[ -w /proc/sys/kernel/modprobe ]]; then
      found=yes; crit "/proc/sys/kernel/modprobe is writable (modprobe_path = '${mp:-?}')"
      set_state MODPROBE_PATH_WRITABLE yes
      add_finding "modprobe_path_writable" "CRITICAL" \
        "Writable /proc/sys/kernel/modprobe (modprobe_path host code execution)" \
        "The modprobe_path sysctl (currently '${mp:-unknown}') is writable from this container. The kernel runs this program as root on the host whenever it needs to auto-load a module." \
        "Full host compromise. An attacker points modprobe_path at a script they control, then triggers a module auto-load — the kernel executes the script as root in the host context, escaping the container." \
        "Set modprobe_path to a root-owned attacker script, then trigger an autoload (e.g. create a socket for an unregistered protocol family, or run a binary with an unknown binfmt) so the kernel calls it. No valid credentials needed. This check does not perform it." \
        "Ensure /proc/sys is mounted read-only in the container and the container lacks CAP_SYS_ADMIN. Never run with a writable /proc/sys/kernel. Audit for privileged pods and hostPath mounts of /proc." \
        "modprobe_path='${mp:-?}'; /proc/sys/kernel/modprobe is writable"
    else
      ok "/proc/sys/kernel/modprobe not writable (modprobe_path = '${mp:-?}')"
      set_state MODPROBE_PATH_WRITABLE no
    fi
  fi

  # uevent_helper --------------------------------------------------------
  if [[ -e /sys/kernel/uevent_helper ]]; then
    local uh; uh=$(cat /sys/kernel/uevent_helper 2>/dev/null)
    if [[ -w /sys/kernel/uevent_helper ]]; then
      found=yes; crit "/sys/kernel/uevent_helper is writable (uevent_helper = '${uh:-empty}')"
      set_state UEVENT_HELPER_WRITABLE yes
      add_finding "uevent_helper_writable" "CRITICAL" \
        "Writable /sys/kernel/uevent_helper (uevent usermode-helper host code execution)" \
        "The legacy uevent_helper (currently '${uh:-empty}') is writable from this container. The kernel runs this program as root on the host on every device uevent." \
        "Full host compromise. An attacker writes a script path into uevent_helper and triggers a uevent (e.g. via a writable /sys device 'uevent' node), and the kernel runs it as root on the host." \
        "echo /path/to/attacker/script > /sys/kernel/uevent_helper, then echo change > /sys/.../uevent to fire it. Requires writable sysfs (typically CAP_SYS_ADMIN / privileged). This check does not perform it." \
        "Mount /sys read-only in containers, drop CAP_SYS_ADMIN, and prefer kernels built without CONFIG_UEVENT_HELPER (empty uevent_helper). Audit privileged pods and hostPath /sys mounts." \
        "uevent_helper='${uh:-empty}'; /sys/kernel/uevent_helper is writable"
    else
      ok "/sys/kernel/uevent_helper present but not writable"
      set_state UEVENT_HELPER_WRITABLE no
    fi
  else
    info "No /sys/kernel/uevent_helper (kernel built without CONFIG_UEVENT_HELPER, or sysfs not exposed)."
  fi

  # binfmt_misc register -------------------------------------------------
  local bfm=/proc/sys/fs/binfmt_misc/register
  if [[ -e "$bfm" ]]; then
    if [[ -w "$bfm" ]]; then
      found=yes; crit "$bfm is writable (binfmt_misc handler registration)"
      set_state BINFMT_MISC_REGISTER_WRITABLE yes
      add_finding "binfmt_misc_register_writable" "HIGH" \
        "Writable /proc/sys/fs/binfmt_misc/register (binfmt_misc host code execution)" \
        "The binfmt_misc registration interface is writable from this container. It lets a process register an interpreter that the kernel invokes (as root, in the host context with the 'C' credential flag) when a matching binary is executed." \
        "Host code execution. An attacker registers a handler whose interpreter is an attacker-controlled binary, then triggers execution of a matching file so the kernel runs the interpreter as root on the host." \
        "Mount a writable binfmt_misc, register a magic+interpreter pointing at an attacker binary, then exec a matching file. Needs CAP_SYS_ADMIN to mount binfmt_misc. This check does not perform it." \
        "Do not mount binfmt_misc writable in containers; drop CAP_SYS_ADMIN. If unused, keep the binfmt_misc filesystem unmounted." \
        "$bfm is writable"
    else
      ok "$bfm present but not writable"
      set_state BINFMT_MISC_REGISTER_WRITABLE no
    fi
  fi

  [[ "$found" == no ]] && ok "No writable usermode-helper primitives (modprobe_path / uevent_helper / binfmt_misc)."
  return 0
}

# ---------------------------------------------------------------------------
# Check 65 — Host block-device node exposure
# ---------------------------------------------------------------------------
# A normal unprivileged container's /dev holds only a handful of char devices
# (null, zero, random, full, tty, ...). A block special file for a host disk
# means the container can read/write — and mount — the host filesystem: the
# classic 'mount /dev/sda1 /mnt && chroot /mnt' escape. Read-only: enumerates
# block nodes with test -b and reads names only; mounts/opens nothing.
check_host_block_devices() {
  hdr "65. Host block-device node exposure"
  local found=""
  local d base
  shopt -s nullglob 2>/dev/null
  for d in /dev/sd* /dev/nvme*n* /dev/vd* /dev/xvd* /dev/dm-* /dev/md* /dev/mmcblk* /dev/mapper/* /dev/disk/by-uuid/* ; do
    [[ -b "$d" ]] || continue
    base=$(basename "$d")
    # skip obvious non-host pseudo devices
    case "$base" in control) continue ;; esac
    local acc="present"; [[ -r "$d" ]] && acc="readable"; [[ -w "$d" ]] && acc="writable"
    found="${found}${found:+ }${base}($acc)"
  done
  shopt -u nullglob 2>/dev/null

  if [[ -z "$found" ]]; then
    ok "No host block-device nodes present in /dev."
    set_state HOST_BLOCK_DEVICES none
    return 0
  fi
  crit "Host block-device node(s) present in /dev: $found"
  set_state HOST_BLOCK_DEVICES "$found"
  add_finding "host_block_device_nodes" "CRITICAL" \
    "Host block-device node(s) exposed in /dev: $found" \
    "Block special files for host storage are present in this container's /dev. A container normally has no host block devices; their presence implies a privileged container, a permissive device cgroup, or a hostPath/-v /dev mount." \
    "Full host compromise. The container can read or write the host's raw disk and mount the host root filesystem, bypassing all namespace isolation — operationally equivalent to root on the node." \
    "mount /dev/sda1 /mnt && chroot /mnt (or 'dd if=/dev/sda ...' to read/modify host data). Automated tools (deepce, CDK) detect and perform this. This check only enumerates the nodes; it does not open or mount them." \
    "Do not run privileged containers; set a restrictive device cgroup (default-deny); never mount host /dev or host block devices into pods. Audit: kubectl get pods -A -o json | jq '.items[]|select(.spec.containers[].securityContext.privileged==true)'." \
    "Block nodes in /dev: $found"
  return 0
}

# ---------------------------------------------------------------------------
# Check 66 — Shared process namespace / inter-container visibility
# ---------------------------------------------------------------------------
# Kubernetes shareProcessNamespace:true (or docker --pid=container:...) puts
# sibling containers in one PID namespace: each can see, signal, ptrace and
# read /proc/<pid>/{mem,environ,root} of the others — a lateral path to their
# secrets. Distinct from hostPID (check 3). Heuristic + honest 'likely'.
check_shared_pid_namespace() {
  hdr "66. Shared process namespace / inter-container visibility"
  [[ -r /proc/1/comm ]] || { info "Cannot read /proc (procfs restricted); skipping."; return 0; }

  # hostPID is check 3's job — if PID 1 looks like a host init, defer to it.
  local pid1; pid1=$(cat /proc/1/comm 2>/dev/null)
  case "$pid1" in
    systemd|init|systemd-*) info "PID 1 is '$pid1' (host init?) — host-PID is covered by check 3; not flagging shareProcessNamespace."; set_state SHARE_PID_NS deferred-to-hostpid; return 0 ;;
  esac

  # pause/sandbox as PID 1 is the strong signal of a shared-namespace pod.
  local pause=no
  case "$pid1" in pause|pause.*) pause=yes ;; esac
  [[ "$pause" == no && -r /proc/1/cmdline ]] && { tr '\0' ' ' < /proc/1/cmdline 2>/dev/null | grep -qiE '/pause( |$)|/pause$' && pause=yes; }

  # Count distinct container cgroup paths among visible userland PIDs.
  local our_cg; our_cg=$(sed -n '1p' /proc/self/cgroup 2>/dev/null)
  local -A cgset=(); local p cg others=0
  for p in /proc/[0-9]*; do
    [[ -r "$p/cgroup" ]] || continue
    cg=$(sed -n '1p' "$p/cgroup" 2>/dev/null)
    [[ -z "$cg" ]] && continue          # kernel threads have empty/root cgroup
    cgset["$cg"]=1
    [[ "$cg" != "$our_cg" ]] && others=$((others+1))
  done
  local distinct=${#cgset[@]}

  if [[ "$pause" == yes || "$distinct" -gt 1 ]]; then
    warn "Shared process namespace LIKELY (pause-as-PID1=$pause; distinct container cgroups visible=$distinct; foreign processes=$others)"
    set_state SHARE_PID_NS likely
    add_finding "shared_process_namespace" "MEDIUM" \
      "Shared process namespace — sibling containers are visible in this PID namespace" \
      "This container is not in the host PID namespace, but processes belonging to other containers are visible in its PID namespace (pause-as-PID1=$pause, distinct container cgroups=$distinct). This is Kubernetes shareProcessNamespace:true or docker --pid=container:<id>." \
      "Lateral movement between containers in the pod: an attacker can signal, ptrace and read /proc/<pid>/mem and /proc/<pid>/environ of sibling containers, extracting their secrets, tokens and in-memory data, and can interact with their root filesystem via /proc/<pid>/root." \
      "cat /proc/<sibling_pid>/environ, or ptrace/inject into a sibling process, to steal its credentials. No host escape by itself, but full cross-container compromise within the pod." \
      "Remove shareProcessNamespace: true unless genuinely required; if required, ensure every container in the pod is equally trusted, runs as non-root, and sets no_new_privs. Keep secrets out of process environments and memory where possible." \
      "pause_pid1=$pause; distinct_container_cgroups=$distinct; foreign_processes=$others"
  else
    ok "No sibling-container processes visible (own PID namespace; distinct cgroups=$distinct)."
    set_state SHARE_PID_NS no
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Check 67 — Host D-Bus / systemd private socket exposure
# ---------------------------------------------------------------------------
# A host system D-Bus or systemd private socket mounted into the container is
# a direct escape: D-Bus/systemd methods can start a unit or run a command as
# root on the host. Read-only: tests for socket files only.
check_host_ipc_sockets() {
  hdr "67. Host D-Bus / systemd private socket exposure"
  local found=""
  local s
  for s in /run/dbus/system_bus_socket /var/run/dbus/system_bus_socket /run/systemd/private /run/systemd/system/notify /run/systemd/notify; do
    [[ -S "$s" ]] && found="${found}${found:+ }${s}"
  done
  if [[ -z "$found" ]]; then
    ok "No host D-Bus / systemd private sockets present."
    set_state HOST_IPC_SOCKETS none
    return 0
  fi
  crit "Host D-Bus / systemd socket(s) present: $found"
  set_state HOST_IPC_SOCKETS "$found"
  add_finding "host_dbus_systemd_socket" "HIGH" \
    "Host D-Bus / systemd socket(s) exposed in container: $found" \
    "A host system D-Bus bus socket or systemd private/notify socket is reachable from this container (typically via a hostPath or -v mount of /run). These sockets expose privileged host service-management APIs." \
    "Container escape to host root. Via the system bus an attacker can call systemd (org.freedesktop.systemd1) to start a transient unit, or call other privileged services (e.g. to run a command, write a file, or manage packages) as root on the host." \
    "busctl --address=unix:path=/run/dbus/system_bus_socket call ... StartTransientUnit (or systemd-run against the private socket) to execute a payload as root on the host. This check only detects the socket; it issues no calls." \
    "Never mount the host's /run/dbus or /run/systemd into containers. If a service bus is needed, broker it through a constrained API. Audit hostPath mounts of /run and /var/run." \
    "Sockets: $found"
  return 0
}

# ---------------------------------------------------------------------------
# Check 68 — Writable container root filesystem
# ---------------------------------------------------------------------------
# readOnlyRootFilesystem is a core hardening control. A writable rootfs lets an
# attacker tamper with binaries/config for persistence and privilege gain.
# Read-only: parses mount options from /proc/self/mountinfo (no write probe).
check_rootfs_readonly() {
  hdr "68. Writable container root filesystem"
  [[ -r /proc/self/mountinfo ]] || { info "Cannot read /proc/self/mountinfo; skipping."; return 0; }
  local opts; opts=$(awk '$5=="/"{o=$6} END{print o}' /proc/self/mountinfo)
  if [[ -z "$opts" ]]; then
    info "Could not determine root mount options."
    set_state ROOTFS_WRITABLE unknown
    return 0
  fi
  case ",$opts," in
    *,ro,*)
      ok "Root filesystem is mounted read-only (readOnlyRootFilesystem effective)."
      set_state ROOTFS_WRITABLE no ;;
    *)
      warn "Root filesystem is mounted read-write (readOnlyRootFilesystem not set)"
      set_state ROOTFS_WRITABLE yes
      add_finding "rootfs_writable" "MEDIUM" \
        "Writable container root filesystem (readOnlyRootFilesystem not set)" \
        "The container root filesystem is mounted read-write (mount options: $opts). The securityContext.readOnlyRootFilesystem control is not in effect." \
        "A foothold in the container can modify on-disk binaries, libraries, cron entries, service-account token caches and startup files for persistence, and can stage tooling — raising the impact of any other finding here and easing privilege escalation." \
        "A compromised process overwrites an in-image binary or drops a payload on the writable rootfs. Not an escape by itself, but a force-multiplier for the other findings." \
        "Set securityContext.readOnlyRootFilesystem: true and mount explicit emptyDir/volume for the few paths that genuinely need to be writable (/tmp, caches). Pair with runAsNonRoot and a dropped capability set." \
        "root mount options: $opts"
      ;;
  esac
  return 0
}

# ---------------------------------------------------------------------------
# Check 69 — /proc/sysrq-trigger writability
# ---------------------------------------------------------------------------
# A writable sysrq-trigger lets a container issue magic SysRq commands to the
# host kernel: reboot, crash, kill-all, remount. Primarily a host-wide DoS.
# Read-only: -w test plus reading the sysrq mask.
check_sysrq_trigger() {
  hdr "69. /proc/sysrq-trigger writability"
  if [[ ! -e /proc/sysrq-trigger ]]; then
    ok "/proc/sysrq-trigger not present."
    set_state SYSRQ_TRIGGER_WRITABLE absent
    return 0
  fi
  local mask="?"; [[ -r /proc/sys/kernel/sysrq ]] && mask=$(cat /proc/sys/kernel/sysrq 2>/dev/null)
  if [[ -w /proc/sysrq-trigger ]]; then
    warn "/proc/sysrq-trigger is writable (kernel.sysrq mask = $mask)"
    set_state SYSRQ_TRIGGER_WRITABLE yes
    add_finding "sysrq_trigger_writable" "MEDIUM" \
      "Writable /proc/sysrq-trigger (host-wide denial of service)" \
      "The magic SysRq trigger is writable from this container (kernel.sysrq mask = $mask). Writing a command here acts on the host kernel, not the container." \
      "Host-wide denial of service and disruption: an attacker can crash ('c'), reboot ('b'), power off ('o'), kill all tasks ('e'/'i'), or remount-read-only ('u') the entire node, taking down every workload on it. No confidentiality breach, but a single container can halt the node." \
      "echo c > /proc/sysrq-trigger crashes the host; echo b reboots it immediately. This check performs no write." \
      "Mount /proc/sysrq-trigger read-only (or mask it) in containers; drop CAP_SYS_ADMIN; set kernel.sysrq to a restrictive value on nodes. Audit hostPath mounts of /proc." \
      "/proc/sysrq-trigger writable; kernel.sysrq=$mask"
  else
    ok "/proc/sysrq-trigger not writable (kernel.sysrq mask = $mask)."
    set_state SYSRQ_TRIGGER_WRITABLE no
  fi
  return 0
}

check_umh_primitives
check_host_block_devices
check_shared_pid_namespace
check_host_ipc_sockets
check_rootfs_readonly
check_sysrq_trigger


# ---------------------------------------------------------------------------
# Check 70 — NVIDIA GPU driver exposure & version (NvRoot / ForgePtr)
# ---------------------------------------------------------------------------
# Two NVIDIA open-kernel-module bugs (disclosed 2026-11-12 by Stealthium) let
# an unprivileged process in a GPU-enabled container reach host root with only
# access to the NVIDIA device nodes — no privileged container, no CAP_SYS_ADMIN:
#   NvRoot   (CVE-2026-47591) — GPU-side permission flaw -> page-cache write of
#                               read-only files. Fixed 610.57.04 / 595.91.07 /
#                               580.178.04 (per branch).
#   ForgePtr (CVE-2026-47501) — unchecked handle->pointer -> write primitive.
#                               Fixed 615.71.09.
# These are DRIVER-version bugs, so they cannot live in the kernel_version CVE
# engine; this check reads the NVIDIA driver version directly. Read-only: reads
# /sys, /proc and (if present) nvidia-smi; opens no GPU device, triggers nothing.
# NB: NVIDIA backports security fixes across supported branches; exact per-branch
# fixed versions beyond those above are in NVIDIA's 2026-09-30 bulletin — the
# verdict below is definitive where the branch fix point is known and otherwise
# flags "confirm against the bulletin" rather than guessing.
check_nvidia_gpu_driver() {
  hdr "70. NVIDIA GPU driver exposure & version (NvRoot CVE-2026-47591 / ForgePtr CVE-2026-47501)"
  nv_ver_lt() { [[ "$1" == "$2" ]] && return 1; [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" == "$1" ]]; }

  # 1. GPU device exposure --------------------------------------------------
  local nodes="" n
  shopt -s nullglob 2>/dev/null
  for n in /dev/nvidia[0-9]* /dev/nvidiactl /dev/nvidia-uvm /dev/nvidia-uvm-tools /dev/nvidia-caps /dev/nvidia-caps/* /dev/nvidia-modeset; do
    [[ -e "$n" ]] && nodes="${nodes}${nodes:+ }$(basename "$n")"
  done
  shopt -u nullglob 2>/dev/null
  if [[ -z "$nodes" ]]; then
    ok "No NVIDIA GPU device nodes present — not a GPU-enabled container (NvRoot/ForgePtr not reachable from here)."
    set_state NVIDIA_GPU_EXPOSED no
    return 0
  fi
  warn "NVIDIA GPU device node(s) exposed to this container: $nodes"
  set_state NVIDIA_GPU_EXPOSED yes
  set_state NVIDIA_GPU_NODES "$nodes"

  # 2. driver version -------------------------------------------------------
  local ver=""
  if [[ -r /sys/module/nvidia/version ]]; then
    ver=$(cat /sys/module/nvidia/version 2>/dev/null)
  elif [[ -r /proc/driver/nvidia/version ]]; then
    ver=$(grep -oE 'Kernel Module[^0-9]*[0-9]+\.[0-9]+(\.[0-9]+)?' /proc/driver/nvidia/version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)
  elif command -v nvidia-smi >/dev/null 2>&1; then
    ver=$(nvidia-smi --query-gpu=driver_version --format=csv,noheader 2>/dev/null | head -1 | tr -d '[:space:]')
  fi
  if [[ -z "$ver" ]]; then
    warn "GPU exposed but NVIDIA driver version is not readable here — confirm against NVIDIA's 2026-09-30 bulletin."
    set_state NVIDIA_DRIVER_VERSION unknown
    add_finding "nvidia_gpu_driver_version_unknown" "MEDIUM" \
      "NVIDIA GPU exposed to container; driver version unreadable (NvRoot / ForgePtr cannot be ruled out)" \
      "NVIDIA device nodes ($nodes) are present in this container, but the driver version could not be read (/sys/module/nvidia/version, /proc/driver/nvidia/version and nvidia-smi all unavailable)." \
      "If the host driver predates the fixes, an unprivileged process here can escape to host root via NvRoot (CVE-2026-47591) or ForgePtr (CVE-2026-47501) — no privileged container or CAP_SYS_ADMIN required, only GPU device access." \
      "Open the exposed NVIDIA device nodes and drive the vulnerable ioctl/mmap paths. This check does not attempt it." \
      "Determine the host NVIDIA driver version and compare against the fixed releases (ForgePtr: 615.71.09; NvRoot: 610.57.04 / 595.91.07 / 580.178.04, per branch). Upgrade the host display driver. Where GPUs are not needed, do not expose /dev/nvidia* to the container." \
      "NVIDIA nodes exposed: $nodes; driver version unreadable"
    return 0
  fi
  info "NVIDIA driver version: $ver"
  set_state NVIDIA_DRIVER_VERSION "$ver"
  local branch=${ver%%.*}

  # 3. verdict --------------------------------------------------------------
  # Three container-escape CVE families in the NVIDIA open GPU kernel modules:
  #   NvRoot family (CVE-2026-47591, and CVE-2026-47597 which shares the SAME
  #     per-branch fix versions; plus Bad UVM CVE-2026-47595 of the same bulletin)
  #     — fixed 610.57.04 / 595.91.07 / 580.178.04 / 615.71.09.
  #   ForgePtr (CVE-2026-47501) — fixed 615.71.09.
  #   CVE-2026-65152 (Dec 7 2026 bulletin) — fixed 580.196.11 / 595.112.13 /
  #     620.73.04 (HIGHER than the above, so a ForgePtr/NvRoot-fixed build can
  #     still be 65152-vulnerable).
  # NB: this NVIDIA driver escape class is being EXPLOITED IN THE WILD as of
  # Dec 2026 (NHN Cloud breach: GPU-container escapes into hypervisors).
  local forgeptr nvroot c65152
  # ForgePtr: fixed in 615.71.09.
  if nv_ver_lt "$ver" "615.71.09"; then forgeptr=vuln; else forgeptr=fixed; fi
  # NvRoot family (also covers CVE-2026-47597): per-branch fix points.
  if [[ "$branch" =~ ^[0-9]+$ ]]; then
    if   (( branch >= 616 )); then nvroot=fixed                       # past the whole NvRoot/ForgePtr family
    elif (( branch == 615 )); then nv_ver_lt "$ver" "615.71.09" && nvroot=vuln || nvroot=fixed
    elif (( branch == 610 )); then nv_ver_lt "$ver" "610.57.04"  && nvroot=vuln || nvroot=fixed
    elif (( branch == 595 )); then nv_ver_lt "$ver" "595.91.07"  && nvroot=vuln || nvroot=fixed
    elif (( branch == 580 )); then nv_ver_lt "$ver" "580.178.04" && nvroot=vuln || nvroot=fixed
    elif (( branch == 565 || branch == 570 || branch == 575 || branch == 590 )); then nvroot=vuln  # Stealthium: no fix on these
    else nvroot=unknown
    fi
  else
    nvroot=unknown
  fi
  # CVE-2026-65152: fixed 580.196.11 / 595.112.13 / 620.73.04 (only these
  # branches have published fix points; others => confirm against the bulletin).
  if [[ "$branch" =~ ^[0-9]+$ ]]; then
    if   (( branch >= 620 )); then nv_ver_lt "$ver" "620.73.04"  && c65152=vuln || c65152=fixed
    elif (( branch == 595 )); then nv_ver_lt "$ver" "595.112.13" && c65152=vuln || c65152=fixed
    elif (( branch == 580 )); then nv_ver_lt "$ver" "580.196.11" && c65152=vuln || c65152=fixed
    else c65152=unknown   # 565/570/575/590/610/615: 65152 fix point not published for this branch
    fi
  else
    c65152=unknown
  fi
  set_state NVIDIA_NVROOT_STATUS "$nvroot"
  set_state NVIDIA_FORGEPTR_STATUS "$forgeptr"
  set_state NVIDIA_CVE65152_STATUS "$c65152"

  # ForgePtr finding
  if [[ "$forgeptr" == vuln ]]; then
    crit "ForgePtr (CVE-2026-47501): NVIDIA driver $ver < 615.71.09 — container escape to host root"
    add_finding "cve_2026_47501_forgeptr" "HIGH" \
      "ForgePtr (CVE-2026-47501): NVIDIA GPU driver $ver is vulnerable (container escape to host root)" \
      "The NVIDIA open-kernel-module driver ($ver) predates the ForgePtr fix (615.71.09). A missing error check in the event-buffer setup path converts a caller-supplied handle to a kernel pointer without validation, yielding an arbitrary-decrement/write primitive. GPU nodes are exposed to this container: $nodes." \
      "Container-to-host-root escape. An unprivileged process with GPU device access (no privileged container, no CAP_SYS_ADMIN) corrupts kernel memory and, combined with a KASLR address leak, gains root on the host — collapsing isolation for every workload on the node. NVIDIA CVSS 7.8." \
      "Open the exposed NVIDIA device nodes, drive the event-buffer ioctl to trigger the unchecked handle->pointer, and build a write primitive; pair with a KASLR leak for the full chain. Stealthium demonstrated host root; no public PoC code as of 2026-11-20. This check does not attempt it." \
      "Upgrade the host NVIDIA display driver to 615.71.09 or later (confirm the fixed build for your branch / vGPU product in NVIDIA's 2026-09-30 security bulletin). Where GPUs are not required, do not expose /dev/nvidia* into the container; constrain GPU access to trusted, single-tenant nodes." \
      "driver=$ver branch=$branch forgeptr=vuln (fixed=615.71.09); nodes=$nodes"
  fi
  # NvRoot finding
  if [[ "$nvroot" == vuln ]]; then
    crit "NvRoot (CVE-2026-47591 / CVE-2026-47597): NVIDIA driver $ver (branch $branch) — container escape to host root"
    add_finding "cve_2026_47591_nvroot" "HIGH" \
      "NvRoot family (CVE-2026-47591 / CVE-2026-47597 / Bad UVM CVE-2026-47595): NVIDIA GPU driver $ver is vulnerable (container escape to host root)" \
      "The NVIDIA open-kernel-module driver ($ver) predates the NvRoot-family fix for its branch (610.57.04 / 595.91.07 / 580.178.04 / 615.71.09; branches R565/R570/R575/R590 had no fix at disclosure — R575 still unfixed for CVE-2026-47597). These flaws (memory-pinning permission-check / UVM read-only-memory write / open-kmod use-after-free) let a GPU-writable mapping overwrite CPU-read-only pages. GPU nodes are exposed: $nodes." \
      "Container-to-host-root escape. An unprivileged process with GPU device access overwrites a read-only host page (e.g. a setuid binary or config) and escalates to root on the host — no privileged container, host PID namespace or host networking required. NVIDIA CVSS 7.8 (Stealthium rates NvRoot 9.3; ZDI rates CVE-2026-47597 8.8). EXPLOITED IN THE WILD: the Dec 2026 NHN Cloud breach used NVIDIA GPU driver flaws to escape GPU containers into hypervisors." \
      "Open the exposed NVIDIA device nodes, create a GPU-writable mapping of a CPU-read-only target, and overwrite its page cache. Stealthium demonstrated root from a regular account; full PoC code withheld, but the class is being exploited in the wild. This check does not attempt it." \
      "Upgrade the host NVIDIA driver to the fixed build for your branch (610.57.04 / 595.91.07 / 580.178.04 / 615.71.09 or later; R575 must move to a fixed branch — confirm in NVIDIA's 2026-09-30 bulletin; vGPU needs 19.6 / 20.2). Where GPUs are not required, do not expose /dev/nvidia* into the container. NOTE: also check CVE-2026-65152 (newer, higher fix points) below." \
      "driver=$ver branch=$branch nvroot=vuln (covers CVE-2026-47591/47597/47595); nodes=$nodes"
  elif [[ "$nvroot" == unknown ]]; then
    warn "NvRoot (CVE-2026-47591): driver $ver on branch $branch — per-branch fix point not known to this check; confirm against NVIDIA's bulletin."
    add_finding "cve_2026_47591_nvroot_verify" "MEDIUM" \
      "NvRoot (CVE-2026-47591): NVIDIA driver $ver — confirm patch status against NVIDIA bulletin" \
      "NVIDIA driver $ver (branch $branch) is on a branch whose exact NvRoot fix point is not encoded in this check. GPU nodes are exposed: $nodes." \
      "If this branch's build predates its NvRoot backport, an unprivileged GPU-container process can escape to host root (CVE-2026-47591, NVIDIA CVSS 7.8)." \
      "See the main NvRoot finding — same page-cache-write primitive." \
      "Confirm the fixed driver version for branch $branch in NVIDIA's 2026-09-30 security bulletin and upgrade if below it. Known fix points: 610.57.04 / 595.91.07 / 580.178.04." \
      "driver=$ver branch=$branch nvroot=unknown (confirm per bulletin); nodes=$nodes"
  fi

  # CVE-2026-65152 finding (Dec 7 2026 bulletin; higher fix points)
  if [[ "$c65152" == vuln ]]; then
    crit "CVE-2026-65152: NVIDIA driver $ver (branch $branch) — kernel-mode driver read-only-memory write (container escape)"
    add_finding "cve_2026_65152_nvidia" "HIGH" \
      "CVE-2026-65152: NVIDIA GPU driver $ver is vulnerable (kernel-mode incorrect authorization; container escape)" \
      "The NVIDIA kernel-mode GPU display driver ($ver) predates the CVE-2026-65152 fix for its branch (580.196.11 / 595.112.13 / 620.73.04 — note these are HIGHER than the NvRoot/ForgePtr fixes, so a driver patched for those can still be vulnerable here). An incorrect-authorization flaw (CWE-863) lets a local unprivileged process with GPU device access modify read-only memory shared with the host. GPU nodes are exposed: $nodes." \
      "Container-to-host escape / local privilege escalation. A local, unprivileged attacker with access to the GPU device interfaces modifies host-shared read-only memory to execute code and escalate on the host. NVIDIA CVSS 8.8. Same driver-escape class as the Dec 2026 NHN Cloud in-the-wild breach." \
      "Access the GPU device interfaces and exploit the authorization gap to write host-shared read-only memory. Disclosed 2026-12-07; no public exploit code indexed as of 2026-12-08. This check does not attempt it." \
      "Upgrade the host NVIDIA driver to 580.196.11 / 595.112.13 / 620.73.04 or later (per NVIDIA's 2026-12-07 bulletin). Where GPUs are not required, do not expose /dev/nvidia* into the container." \
      "driver=$ver branch=$branch cve_2026_65152=vuln (fixed 580.196.11/595.112.13/620.73.04); nodes=$nodes"
  elif [[ "$c65152" == unknown ]]; then
    warn "CVE-2026-65152: driver $ver on branch $branch — 65152 fix point not published for this branch; confirm against NVIDIA's 2026-12-07 bulletin."
    add_finding "cve_2026_65152_nvidia_verify" "MEDIUM" \
      "CVE-2026-65152: NVIDIA driver $ver — confirm patch status against NVIDIA's 2026-12-07 bulletin" \
      "NVIDIA driver $ver (branch $branch) is on a branch whose CVE-2026-65152 fix point is not among the published ones (580.196.11 / 595.112.13 / 620.73.04). GPU nodes are exposed: $nodes." \
      "If this branch's build predates its CVE-2026-65152 fix, an unprivileged GPU-container process can modify host-shared read-only memory and escape to the host (NVIDIA CVSS 8.8); this driver-escape class is being exploited in the wild (NHN Cloud, Dec 2026)." \
      "See the main CVE-2026-65152 finding." \
      "Confirm the fixed driver version for branch $branch in NVIDIA's 2026-12-07 security bulletin and upgrade if below it. Published fix points: 580.196.11 / 595.112.13 / 620.73.04." \
      "driver=$ver branch=$branch cve_2026_65152=unknown (confirm per bulletin); nodes=$nodes"
  fi

  if [[ "$forgeptr" == fixed && "$nvroot" == fixed && "$c65152" == fixed ]]; then
    ok "NVIDIA driver $ver is at/above the ForgePtr (615.71.09), NvRoot-family, and CVE-2026-65152 (580.196.11/595.112.13/620.73.04) fixes — not vulnerable to the tracked NVIDIA driver-escape CVEs."
  elif [[ "$forgeptr" == fixed && "$nvroot" == fixed ]]; then
    info "NVIDIA driver $ver clears ForgePtr/NvRoot but CVE-2026-65152 status is '$c65152' (higher fix points: 580.196.11/595.112.13/620.73.04) — see above."
  fi
  return 0
}

check_nvidia_gpu_driver


# ---------------------------------------------------------------------------
# Check 71 — Userspace crypto (AF_ALG) reachability (mitigation posture)
# ---------------------------------------------------------------------------
# DEFENSIVE / READ-ONLY. AF_ALG (socket family 38) is the heap-grooming oracle
# the public CVE-2026-99567 (assoc_array keyring LPE) exploit relies on, and
# the direct attack surface for the AF_ALG CVE family (Copy Fail CVE-2026-31431,
# CVE-2025-39964). The researcher's named interim mitigation for CVE-2026-99567
# is to block unprivileged AF_ALG access. This check reports whether that
# mitigation is in place. It performs a capability probe ONLY: it opens an
# AF_ALG socket and immediately closes it — no bind() to any algorithm, no
# transform load, no crypto operation, no data, no exploitation of any kind.
check_afalg_mitigation() {
  hdr "71. Userspace crypto (AF_ALG) reachability — keyring-LPE heap-oracle mitigation"
  local status="unknown" detail=""
  if command -v python3 >/dev/null 2>&1; then
    detail=$(python3 - <<'PY' 2>/dev/null
import socket, sys, errno
AF_ALG = 38  # SOCK_SEQPACKET=5
try:
    s = socket.socket(AF_ALG, socket.SOCK_SEQPACKET, 0)
    s.close()            # capability probe only — never bind()/setsockopt()/crypto
    print("reachable:opened")
except OSError as e:
    n = e.errno
    # EAFNOSUPPORT(97): family absent/blocked; ENOSYS(38)/EPERM(1): seccomp/cap deny
    if n in (errno.EAFNOSUPPORT, errno.ENOSYS):
        print("blocked:errno%d" % n)
    elif n in (errno.EPERM, errno.EACCES):
        print("blocked:errno%d" % n)   # denied to this (unprivileged) context = mitigated here
    else:
        print("reachable:errno%d" % (n or 0))
except Exception as e:
    print("unknown:%s" % type(e).__name__)
PY
)
    case "$detail" in
      reachable:*) status="reachable" ;;
      blocked:*)   status="blocked" ;;
      *)           status="unknown" ;;
    esac
  else
    # Fallback without python3: infer from algif module availability (best-effort).
    if lsmod 2>/dev/null | grep -qE '^algif_' || ls /sys/module/algif_* >/dev/null 2>&1; then
      status="reachable"; detail="algif modules loaded (python3 unavailable — inferred)"
    else
      status="unknown"; detail="python3 unavailable and no algif_* modules visible — indeterminate"
    fi
  fi

  set_state AFALG_REACHABLE "$status"
  case "$status" in
    blocked)
      ok "AF_ALG userspace crypto is BLOCKED here ($detail) — the CVE-2026-99567 heap-oracle / AF_ALG CVE-family mitigation is in place." ;;
    reachable)
      warn "AF_ALG userspace crypto is REACHABLE ($detail) — heap-oracle mitigation for the keyring/AF_ALG CVE family is NOT in place."
      add_finding "mitigation_afalg_reachable" "LOW" \
        "Mitigation absent: AF_ALG userspace crypto is reachable (keyring-LPE heap oracle present)" \
        "An unprivileged process in this context can open AF_ALG (family 38) sockets. AF_ALG is the heap-grooming oracle the public CVE-2026-99567 (assoc_array keyring LPE) exploit relies on, and the attack surface for the AF_ALG CVE family (Copy Fail CVE-2026-31431, AF_ALG concurrent-write race CVE-2025-39964). This is a defence-in-depth hardening observation, not an exploitable finding on its own." \
        "On an unpatched kernel a reachable AF_ALG makes those LPE / container-escape chains materially easier and more reliable. Blocking it removes a key primitive even before patches land." \
        "Determined by opening and immediately closing an AF_ALG socket — a capability probe only; no algorithm bind, crypto operation, or exploitation performed." \
        "If userspace crypto (AF_ALG) is not needed by your workloads, block it: deny socket(AF_ALG) in the container's seccomp profile (the Docker/Kubernetes default seccomp profile does NOT block it), and/or blacklist the algif_* modules (algif_skcipher / algif_hash / algif_aead) on the node. This removes the CVE-2026-99567 heap oracle and the AF_ALG CVE-family surface. Pair with patching the kernel." \
        "AF_ALG probe: $detail"
      ;;
    *)
      info "AF_ALG reachability could not be determined ($detail) — verify whether socket(AF_ALG) is blocked by seccomp or the algif_* modules are blacklisted." ;;
  esac
  return 0
}

check_afalg_mitigation

# ===========================================================================
# v4.8.9 — checks 72-76 (2026-12-12 sweep)
# ---------------------------------------------------------------------------
# Every check below is READ-ONLY. Kubernetes API calls are GETs or
# SelfSubjectAccessReviews ("am I allowed to…?", which perform no action).
# Each check tests the vulnerable condition AND every mitigating factor that
# can be observed from inside the container, and it owns the finding for its
# CVE(s): it publishes CVE_OWNER_<cve> so the config-driven engine does not
# emit a second, static advisory for the same CVE.
# ===========================================================================

# has_state KEY — true if KEY was published (get_state cannot distinguish an
# unset key from one set to its default).
has_state() { [[ -n "${SYS_STATE[$1]+x}" ]]; }

# Generic version comparator for dotted versions (sort -V).
_cea_ver_lt() { [[ "$1" == "$2" ]] && return 1; [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" == "$1" ]]; }

# ---------------------------------------------------------------------------
# Shared Kubernetes API helpers (read-only)
# ---------------------------------------------------------------------------
K8S_API_READY=""
K8S_API="" K8S_TOKEN="" K8S_CA="" K8S_NS="" K8S_SA_DIR=""

# _k8s_api_init — 0 if a service-account token, curl and a reachable API exist.
_k8s_api_init() {
  if [[ -n "$K8S_API_READY" ]]; then [[ "$K8S_API_READY" == yes ]]; return; fi
  K8S_API_READY=no
  K8S_SA_DIR="${CEA_SA_DIR:-/var/run/secrets/kubernetes.io/serviceaccount}"
  [[ -r "$K8S_SA_DIR/token" ]] || return 1
  command -v curl >/dev/null 2>&1 || return 1
  K8S_TOKEN="$(cat "$K8S_SA_DIR/token" 2>/dev/null)"
  [[ -n "$K8S_TOKEN" ]] || return 1
  K8S_CA="$K8S_SA_DIR/ca.crt"
  K8S_API="${CEA_K8S_API:-https://${KUBERNETES_SERVICE_HOST:-kubernetes.default.svc}:${KUBERNETES_SERVICE_PORT:-443}}"
  K8S_NS="$(cat "$K8S_SA_DIR/namespace" 2>/dev/null || echo default)"
  local code; code="$(_k8s_get /version | tail -n1)"
  [[ "$code" =~ ^[2-4][0-9][0-9]$ ]] || return 1
  K8S_API_READY=yes
}

# _k8s_get PATH — prints the response body, then the HTTP status on the last line.
_k8s_get() {
  curl -s --max-time 4 --cacert "$K8S_CA" -H "Authorization: Bearer $K8S_TOKEN" \
    -w '\n%{http_code}' "${K8S_API}$1" 2>/dev/null || printf '\n000'
}

# _k8s_body / _k8s_code — split the _k8s_get output.
_k8s_body() { printf '%s' "${1%$'\n'*}"; }
_k8s_code() { printf '%s' "${1##*$'\n'}"; }

# _k8s_can VERB RESOURCE [GROUP] [NAMESPACE] [SUBRESOURCE] -> yes | no | unknown
# NAMESPACE "*" means cluster-wide (all namespaces). Read-only SSAR.
_k8s_can() {
  local verb="$1" res="$2" grp="${3:-}" ns="${4-$K8S_NS}" sub="${5:-}" attrs out
  attrs="\"verb\":\"$verb\",\"resource\":\"$res\""
  [[ -n "$grp" ]] && attrs+=",\"group\":\"$grp\""
  [[ -n "$ns" && "$ns" != "*" ]] && attrs+=",\"namespace\":\"$ns\""
  [[ -n "$sub" ]] && attrs+=",\"subresource\":\"$sub\""
  out="$(curl -s --max-time 4 --cacert "$K8S_CA" -H "Authorization: Bearer $K8S_TOKEN" \
    -H 'Content-Type: application/json' -X POST \
    -d "{\"kind\":\"SelfSubjectAccessReview\",\"apiVersion\":\"authorization.k8s.io/v1\",\"spec\":{\"resourceAttributes\":{${attrs}}}}" \
    "${K8S_API}/apis/authorization.k8s.io/v1/selfsubjectaccessreviews" 2>/dev/null)"
  if   grep -qE '"allowed"[[:space:]]*:[[:space:]]*true' <<< "$out"; then echo yes
  elif grep -qE '"allowed"[[:space:]]*:[[:space:]]*false' <<< "$out"; then echo no
  else echo unknown; fi
}

# _json_str KEY JSON — first string value for KEY (flat grep; no jq dependency).
_json_str() { grep -oE "\"$1\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" <<< "$2" | head -1 | sed -E 's/.*:[[:space:]]*"([^"]*)"/\1/'; }

# ---------------------------------------------------------------------------
# Check 72 — gVisor sandbox detection & escape exposure
# ---------------------------------------------------------------------------
# Detects whether this container runs under gVisor (runsc). If it does:
#  * reports the CVE-2026-96812 / Xint systrap+DirectFS chain exposure — the
#    runsc release is NOT visible inside the sandbox, so the verdict is
#    "confirm on the node", never a silent pass;
#  * publishes SANDBOX_RUNTIME=gvisor so the CVE engine stops issuing host-
#    kernel verdicts from gVisor's synthetic uname (which would be wrong in
#    both directions).
check_gvisor_sandbox() {
  hdr "72. gVisor sandbox detection & escape exposure (CVE-2026-96812 / Xint systrap+DirectFS chain)"
  local sigs=() dm=""
  dm="$(dmesg 2>/dev/null | head -n 3)"
  [[ "$dm" == *"Starting gVisor"* ]] && sigs+=("dmesg banner: 'Starting gVisor...'")
  grep -q 'Sun Jan 10 15:06:54 PST 2016' /proc/version 2>/dev/null && \
    sigs+=("/proc/version is gVisor's fixed synthetic string ($(uname -r 2>/dev/null))")
  set_state CVE_OWNER_CVE-2026-96812 "check 72"

  if [[ ${#sigs[@]} -eq 0 ]]; then
    set_state SANDBOX_RUNTIME "none-detected"
    ok "Not running under gVisor — CVE-2026-96812 and the Xint gVisor chain do not apply to this container"
    add_finding "cve_2026_96812_gvisor" "INFO" \
      "gVisor sandbox escape (CVE-2026-96812 / Xint chain) — not applicable (no gVisor sandbox detected)" \
      "Neither gVisor signal was present (dmesg 'Starting gVisor' banner, gVisor's synthetic /proc/version). This container uses a host-kernel runtime (runc/crun/Kata), so gVisor escape CVEs do not apply here." \
      "N/A" "N/A" "None for this container. If other workloads use RuntimeClass gvisor/runsc, audit those pods too." \
      "gVisor signals: none"
    return 0
  fi

  set_state SANDBOX_RUNTIME "gvisor"
  local sig_str; sig_str="$(printf '%s; ' "${sigs[@]}")"; sig_str="${sig_str%; }"

  # Context only: device nodes visible in the sandbox. CVE-2026-96812 is
  # described as a device-node escape; extra nodes are worth knowing about,
  # but their presence/absence does NOT prove reachability either way.
  local std=" null zero full random urandom tty console ptmx pts shm fd stdin stdout stderr core mqueue termination-log net "
  local extra=() d b
  for d in /dev/*; do b="${d##*/}"; [[ "$std" == *" $b "* ]] || extra+=("$b"); done
  local dev_note="no device nodes beyond the standard set"
  [[ ${#extra[@]} -gt 0 ]] && dev_note="non-standard device nodes visible: ${extra[*]}"

  warn "Running under gVisor (${sig_str}). The runsc release cannot be read from inside the sandbox — confirm it is release-20261130.0 or later (and watch the unconfirmed DirectFS-bypass report)."
  info "Host-kernel CVE verdicts will be marked 'not assessable here' — inside gVisor, uname is synthetic and app syscalls are served by the Sentry."
  add_finding "cve_2026_96812_gvisor" "MEDIUM" \
    "gVisor sandbox detected — confirm runsc ≥ release-20261130.0 (CVE-2026-96812 / Xint systrap+DirectFS escape chain)" \
    "This container runs under gVisor (${sig_str}). CVE-2026-96812 (CVSS 8.8) lets code in a sandbox reach host root via a device node, and Theori Xint's 2026-12-08 four-bug chain (three systrap flaws + one DirectFS flaw; affects release-20261019.0..release-20261109.0) escapes to host UID 0 with no non-default configuration. The runsc release is not exposed inside the sandbox, so patch status cannot be determined from here. Context: ${dev_note}." \
    "If runsc predates release-20261130.0, code running in this sandbox can escape to root on the node, defeating the reason gVisor was chosen. The DirectFS flaw was fixed in release-20261116.0 (#15597), but a bypass of that fix was reported on 2026-12-02 and is still under vendor review — unconfirmed, so even 20261130.0 may need a further release." \
    "Precondition is running attacker-controlled code/image inside the sandbox — which an attacker with a foothold in this container already has. No public exploit listed for CVE-2026-96812; the chain has a public technical write-up." \
    "1) On the node: 'runsc --version' (and the containerd-shim-runsc-v1 version) must be release-20261130.0 or later; track the DirectFS-bypass report (filed 2026-12-02, under vendor review) for any further release. 2) Mitigating factors to confirm on the node (not observable from inside): DirectFS disabled (--directfs=false) removes the DirectFS link of the chain; the systrap links need the patched release. 3) Restrict which images can run under the gVisor RuntimeClass. 4) Note: host-kernel CVE results in this report are marked not-assessable because uname inside gVisor is synthetic — audit the node or a runc pod on the same node for kernel exposure." \
    "gVisor signals: ${sig_str} | ${dev_note}"
  return 0
}

# ---------------------------------------------------------------------------
# Check 73 — Calico FlexVolume host-root mount escape (CVE-2026-129109)
# ---------------------------------------------------------------------------
# Tests, from inside the pod:
#   presence  : Calico's fixed 169.254.1.1 pod default gateway; calico-node
#               DaemonSet / Tigera Installation via the API (if readable)
#   version   : calico-node image tag + edition (OSS vs Enterprise)
#   mitigations (each tested and reported):
#     - FlexVolume driver not installed (no flexvol-driver init container,
#       or Installation spec.flexVolumePath: None)
#     - this identity cannot create pods/workloads (SSAR)
#     - this namespace enforces PSA 'restricted' ('baseline' does NOT block it)
#     - cluster-wide pod-create (which would bypass a per-namespace PSA) absent
_calico_ver_vuln() {  # EDITION VERSION -> vulnerable | fixed | unknown
  local ed="$1" v="${2#v}" mm
  [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]] || { echo unknown; return; }
  v="${BASH_REMATCH[0]}"; mm="${v%.*}"
  case "$ed" in
    oss)
      if   [[ "$mm" == "3.33" ]]; then [[ "$v" == "3.33.0" ]] && echo vulnerable || echo fixed
      elif [[ "$mm" == "3.32" ]]; then _cea_ver_lt "$v" "3.32.4" && echo vulnerable || echo fixed
      elif _cea_ver_lt "$mm" "3.32"; then echo vulnerable
      else echo fixed; fi ;;
    enterprise)
      if   [[ "$mm" == "3.23" ]]; then _cea_ver_lt "$v" "3.23.4" && echo vulnerable || echo fixed
      elif [[ "$mm" == "3.22" ]]; then _cea_ver_lt "$v" "3.22.9" && echo vulnerable || echo fixed
      elif _cea_ver_lt "$mm" "3.22"; then echo vulnerable
      else echo fixed; fi ;;
    *)
      local a b; a="$(_calico_ver_vuln oss "$v")"; b="$(_calico_ver_vuln enterprise "$v")"
      [[ "$a" == "$b" ]] && echo "$a" || echo unknown ;;
  esac
}

check_calico_flexvolume() {
  hdr "73. Calico FlexVolume host-root mount escape (CVE-2026-129109)"
  set_state CVE_OWNER_CVE-2026-129109 "check 73"
  local ev=() present=no ver="" edition="unknown" driver="unknown" can_pods="unknown" can_cluster="unknown" psa="unknown"

  # --- presence: Calico pods route via the link-local gateway 169.254.1.1 ----
  if awk 'NR>1 && $2=="00000000" && $3=="0101FEA9"{f=1} END{exit !f}' /proc/net/route 2>/dev/null; then
    present=yes; ev+=("default gateway 169.254.1.1 (Calico pod routing signature)")
  fi
  local p
  for p in /usr/libexec/kubernetes/kubelet-plugins/volume/exec/nodeagent~uds \
           /var/lib/kubelet/volumeplugins/nodeagent~uds \
           /var/lib/kubelet/volume-plugins/nodeagent~uds; do
    [[ -e "$p" ]] && { present=yes; driver="installed"; ev+=("FlexVolume driver path visible in this container: $p"); }
  done

  # --- API: DaemonSet image/version, flexvol init container, Installation ----
  if _k8s_api_init; then
    local nsx r body code
    for nsx in calico-system kube-system; do
      r="$(_k8s_get "/apis/apps/v1/namespaces/${nsx}/daemonsets/calico-node")"
      code="$(_k8s_code "$r")"; body="$(_k8s_body "$r")"
      if [[ "$code" == 200 ]]; then
        present=yes
        local img; img="$(grep -oE '"image"[[:space:]]*:[[:space:]]*"[^"]*(calico|cnx)[^"]*node[^"]*"' <<< "$body" | head -1 | sed -E 's/.*"([^"]*)"$/\1/')"
        [[ -n "$img" ]] && { ver="${img##*:}"; ev+=("calico-node DaemonSet ${nsx}: image ${img}"); }
        [[ "$img" == *cnx-node* || "$img" == *tigera/* ]] && edition="enterprise"
        [[ "$img" == *calico/node* ]] && edition="oss"
        if grep -q 'flexvol' <<< "$body"; then driver="installed"; ev+=("DaemonSet has a flexvol-driver init container (driver is installed on nodes)")
        elif [[ "$driver" != installed ]]; then driver="absent"; ev+=("DaemonSet has NO flexvol-driver init container (FlexVolume driver not deployed)"); fi
        break
      elif [[ "$code" == 403 ]]; then ev+=("calico-node DaemonSet in ${nsx}: forbidden to this identity")
      fi
    done
    r="$(_k8s_get "/apis/operator.tigera.io/v1/installations/default")"
    if [[ "$(_k8s_code "$r")" == 200 ]]; then
      body="$(_k8s_body "$r")"; present=yes
      local variant fvp
      variant="$(_json_str variant "$body")"; fvp="$(_json_str flexVolumePath "$body")"
      [[ "$variant" == "TigeraSecureEnterprise" ]] && edition="enterprise"
      [[ "$variant" == "Calico" ]] && edition="oss"
      ev+=("Tigera Installation: variant=${variant:-unset} flexVolumePath=${fvp:-default}")
      [[ "${fvp,,}" == "none" ]] && { driver="disabled"; ev+=("Installation spec.flexVolumePath=None — FlexVolume driver DISABLED"); }
      [[ -z "$ver" ]] && ver="$(_json_str calicoVersion "$body")"
    fi
    # --- attacker preconditions for THIS identity ---------------------------
    local wl any=no unk=no
    for wl in "pods|" "deployments|apps" "jobs|batch" "cronjobs|batch" "statefulsets|apps" "daemonsets|apps" "replicasets|apps"; do
      case "$(_k8s_can create "${wl%%|*}" "${wl#*|}")" in
        yes) any=yes; ev+=("SSAR: can create ${wl%%|*} in namespace ${K8S_NS}") ;;
        unknown) unk=yes ;;
      esac
    done
    if [[ "$any" == yes ]]; then can_pods=yes; elif [[ "$unk" == no ]]; then can_pods=no; fi
    can_cluster="$(_k8s_can create pods "" "*")"
    [[ "$can_cluster" == yes ]] && ev+=("SSAR: can create pods cluster-wide (any namespace) — a per-namespace PSA cannot contain this")
    # --- PSA level of this namespace -----------------------------------------
    r="$(_k8s_get "/api/v1/namespaces/${K8S_NS}")"
    if [[ "$(_k8s_code "$r")" == 200 ]]; then
      body="$(_k8s_body "$r")"
      psa="$(_json_str 'pod-security.kubernetes.io/enforce' "$body")"; psa="${psa:-none}"
      ev+=("namespace ${K8S_NS}: pod-security.kubernetes.io/enforce=${psa}")
    else
      ev+=("namespace ${K8S_NS} labels not readable (PSA level unknown)")
    fi
  else
    ev+=("Kubernetes API not reachable with a service-account token — version, driver and RBAC tests skipped")
  fi

  local evs; evs="$(printf '%s | ' "${ev[@]}")"; evs="${evs% | }"
  if [[ "$present" == no ]]; then
    ok "Calico not detected (no 169.254.1.1 pod gateway, no calico-node/Tigera objects readable) — CVE-2026-129109 not applicable here"
    add_finding "cve_2026_129109_calico" "INFO" \
      "Calico FlexVolume escape (CVE-2026-129109) — Calico not detected" \
      "No Calico signal was found from this pod. ${evs:-}" "N/A" "N/A" \
      "If the cluster does use Calico, check the calico-node image version on the cluster (fixed: OSS 3.32.4/3.33.1, Enterprise 3.22.9/3.23.4, Cloud 24.1.2)." "$evs"
    return 0
  fi

  local vv="unknown"; [[ -n "$ver" ]] && vv="$(_calico_ver_vuln "$edition" "$ver")"
  ev+=("version verdict: ${vv} (edition=${edition}, version=${ver:-unreadable})")
  evs="$(printf '%s | ' "${ev[@]}")"; evs="${evs% | }"

  local sev title mitig=()
  [[ "$driver" == absent || "$driver" == disabled ]] && mitig+=("FlexVolume driver ${driver}")
  [[ "$psa" == restricted && "$can_cluster" != yes ]] && mitig+=("namespace ${K8S_NS} enforces PSA restricted")
  [[ "$can_pods" == no && "$can_cluster" != yes ]] && mitig+=("this identity cannot create pods/workloads")

  if [[ "$vv" == fixed ]]; then
    ok "Calico ${ver} (${edition}) includes the CVE-2026-129109 fix"
    add_finding "cve_2026_129109_calico" "INFO" "Calico ${ver} — patched for CVE-2026-129109" \
      "calico-node ${ver} (${edition}) is at or above the fixed release." "N/A" "N/A" "None." "$evs"
    return 0
  fi

  if [[ "$driver" == absent || "$driver" == disabled ]]; then
    sev="LOW"; title="Calico ${ver:-version unknown} — CVE-2026-129109 MITIGATED: FlexVolume driver ${driver}"
  elif [[ "$vv" == vulnerable && "$can_pods" == yes && ( "$psa" != restricted || "$can_cluster" == yes ) ]]; then
    sev="CRITICAL"; title="Calico ${ver} vulnerable to CVE-2026-129109 AND this pod's identity can create pods in a non-restricted namespace — node root"
  elif [[ "$vv" == vulnerable && "$can_pods" == yes && "$psa" == restricted ]]; then
    sev="LOW"; title="Calico ${ver} vulnerable to CVE-2026-129109 — mitigated for this identity (namespace ${K8S_NS} enforces PSA restricted)"
  elif [[ "$vv" == vulnerable ]]; then
    sev="HIGH"; title="Calico ${ver} vulnerable to CVE-2026-129109 (node root for any user who can create pods in a non-restricted namespace)"
  elif [[ "$can_pods" == yes && "$psa" != restricted ]]; then
    sev="HIGH"; title="Calico detected (version unreadable) and this identity can create pods in a non-restricted namespace — verify CVE-2026-129109 patch"
  else
    sev="MEDIUM"; title="Calico detected — version unreadable from here; verify CVE-2026-129109 patch status"
  fi
  local mit_str="none observed"; [[ ${#mitig[@]} -gt 0 ]] && mit_str="$(IFS=';'; echo "${mitig[*]}")"
  case "$sev" in CRITICAL) crit "$title" ;; HIGH|MEDIUM) warn "$title" ;; *) ok "$title" ;; esac
  add_finding "cve_2026_129109_calico" "$sev" "$title" \
    "CVE-2026-129109 (CVSS 9.4): the Calico FlexVolume driver (nodeagent~uds/uds) that default Tigera-operator installs place on every Linux node, executed by kubelet as root, can be made to mount the host root filesystem into a pod. Version verdict: ${vv} (calico-node ${ver:-unreadable}, edition ${edition}). This identity: create-pods-in-namespace=${can_pods}, create-pods-cluster-wide=${can_cluster}; namespace PSA enforce=${psa}; FlexVolume driver=${driver}. Mitigating factors observed: ${mit_str}." \
    "Root on the node — every pod secret and service-account token on it, kubelet credentials, lateral movement. Needs only pod-create in one namespace not enforcing 'restricted'; 'baseline' PSA and NetworkPolicy do not stop it." \
    "Low complexity with pod-create rights; no privileged pod, hostPath or capability needed. No public exploit / ITW at disclosure (2026-12-04)." \
    "1) Upgrade Calico: Open Source 3.32.4 / 3.33.1, Enterprise 3.22.9 / 3.23.4, Cloud 24.1.2. 2) Until then: enforce PSA 'restricted' on every namespace untrusted users can deploy into (baseline is NOT enough), or disable the FlexVolume driver (Installation spec.flexVolumePath: None) if application-layer policy is unused. 3) Remove pod/workload create rights this workload does not need. 4) Hunt: FlexVolNodeAgent entries in node syslog and unexpected host mounts in /proc/mounts. To prove admission blocks it without creating anything: kubectl apply --dry-run=server with a pod that uses a flexVolume (driver nodeagent/uds) in each tenant namespace." \
    "$evs"
  return 0
}

# ---------------------------------------------------------------------------
# Check 74 — Kubernetes control plane: CVE-2026-124275 / CVE-2026-126533
# ---------------------------------------------------------------------------
# Version of kube-apiserver / controller-manager (via /version), whether THIS
# identity holds each CVE's preconditions, and whether the upstream
# ValidatingAdmissionPolicy mitigations are visible and bound.
_k8s_dec2026_verdict() {  # gitVersion -> vulnerable|fixed|defer|unknown
  local gv="$1" core sfx mm
  [[ "$gv" =~ ^v?([0-9]+\.[0-9]+\.[0-9]+)(.*)$ ]] || { echo unknown; return; }
  core="${BASH_REMATCH[1]}"; sfx="${BASH_REMATCH[2]}"; mm="${core%.*}"
  local v=fixed
  case "$mm" in
    1.37) _cea_ver_lt "$core" 1.37.4 && v=vulnerable ;;
    1.36) _cea_ver_lt "$core" 1.36.8 && v=vulnerable ;;
    1.35) _cea_ver_lt "$core" 1.35.12 && v=vulnerable ;;
    *) _cea_ver_lt "$mm" 1.35 && v=vulnerable ;;   # 1.34 and older: no fix
  esac
  # Managed providers can hotfix without changing the patch number.
  if [[ "$v" == vulnerable && ( "$sfx" == *-eks-* || "$sfx" == *-gke.* || "$sfx" == *-aks* ) ]]; then v=defer; fi
  echo "$v"
}

check_k8s_controlplane_dec2026() {
  hdr "74. Kubernetes control plane: CRD JSONPath RCE (CVE-2026-124275) / GC token leak (CVE-2026-126533)"
  set_state CVE_OWNER_CVE-2026-124275 "check 74"
  set_state CVE_OWNER_CVE-2026-126533 "check 74"
  if ! _k8s_api_init; then
    ok "No reachable Kubernetes API with a service-account token — control-plane CVE checks not applicable from this container"
    add_finding "k8s_dec2026_controlplane" "INFO" \
      "Kubernetes control-plane CVEs (CVE-2026-124275 / CVE-2026-126533) — not assessable (no API access)" \
      "No mounted service-account token, no curl, or the API server is unreachable. From this foothold neither CVE's preconditions can be exercised (both need authenticated API access)." \
      "N/A from this container." "N/A" \
      "Check the control-plane version separately (fixed 1.37.4 / 1.36.8 / 1.35.12). Keeping automountServiceAccountToken: false is itself a mitigating factor here." \
      "API access: none"
    return 0
  fi
  local r body gv vd
  r="$(_k8s_get /version)"; body="$(_k8s_body "$r")"
  gv="$(_json_str gitVersion "$body")"
  vd="$(_k8s_dec2026_verdict "${gv:-}")"
  local ev=("API server gitVersion=${gv:-unreadable} -> ${vd}")

  # --- preconditions ----------------------------------------------------------
  local crd_w=no crd_unk=no vb
  for vb in create update patch; do
    case "$(_k8s_can "$vb" customresourcedefinitions apiextensions.k8s.io "*")" in
      yes) crd_w=yes; ev+=("SSAR: can ${vb} customresourcedefinitions") ;;
      unknown) crd_unk=yes ;;
    esac
  done
  [[ "$crd_w" == no && "$crd_unk" == yes ]] && crd_w=unknown
  local own_w=no own_unk=no rs
  for rs in configmaps secrets services pods persistentvolumeclaims serviceaccounts; do
    case "$(_k8s_can create "$rs" "")" in
      yes) own_w=yes; ev+=("SSAR: can create ${rs} in ${K8S_NS} (can set ownerReferences)"); break ;;
      unknown) own_unk=yes ;;
    esac
  done
  [[ "$own_w" == no && "$own_unk" == yes ]] && own_w=unknown

  # --- mitigations: upstream ValidatingAdmissionPolicies + bindings ---------
  local m124=unknown m126=unknown pol bind pcode bcode
  r="$(_k8s_get /apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies)"
  pcode="$(_k8s_code "$r")"; pol="$(_k8s_body "$r")"
  r="$(_k8s_get /apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings)"
  bcode="$(_k8s_code "$r")"; bind="$(_k8s_body "$r")"
  _pol_bound() {  # NAME_REGEX -> bound | unbound | absent | unknown
    local name; name="$(grep -oE "\"name\"[[:space:]]*:[[:space:]]*\"[^\"]*($1)[^\"]*\"" <<< "$pol" | head -1 | sed -E 's/.*"([^"]*)"$/\1/')"
    [[ -z "$name" ]] && { echo absent; return; }
    [[ "$bcode" != 200 ]] && { echo unknown; return; }
    grep -qE "\"policyName\"[[:space:]]*:[[:space:]]*\"${name}\"" <<< "$bind" && echo bound || echo unbound
  }
  if [[ "$pcode" == 200 ]]; then
    m124="$(_pol_bound 'crd-printer-column-range|printer-column')"
    local a b; a="$(_pol_bound 'ownerreference')"; b="$(_pol_bound 'garbage-collector-proxy|gc-proxy')"
    if [[ "$a" == bound || "$b" == bound ]]; then m126=bound; elif [[ "$a" == unbound || "$b" == unbound ]]; then m126=unbound; else m126=absent; fi
    ev+=("VAP mitigations: CVE-2026-124275 policy=${m124}; CVE-2026-126533 ownerReference policy=${a}, GC-proxy deny policy=${b}")
  else
    ev+=("ValidatingAdmissionPolicies not readable by this identity (HTTP ${pcode}) — mitigation policies could not be verified (Kyverno/Gatekeeper equivalents also not checked)")
  fi
  local evs; evs="$(printf '%s | ' "${ev[@]}")"; evs="${evs% | }"

  if [[ "$vd" == fixed ]]; then
    ok "API server ${gv} includes the fixes for CVE-2026-124275 and CVE-2026-126533"
    add_finding "k8s_dec2026_controlplane" "INFO" "Kubernetes ${gv} — patched for CVE-2026-124275 / CVE-2026-126533" \
      "kube-apiserver reports ${gv}, at or above 1.37.4 / 1.36.8 / 1.35.12." "N/A" "N/A" \
      "Keep the deny-garbage-collector-proxy admission policy as defence in depth; rebuild operators/CLIs against client-go 0.37.4 / 0.36.8 / 0.35.12." "$evs"
    return 0
  fi

  # One finding per CVE, each with its own precondition/mitigation logic.
  _cp_emit() {  # ID CVE CVSS PRECOND MITIG DESC IMPACT
    local id="$1" cve="$2" cvss="$3" pre="$4" mit="$5" desc="$6" imp="$7" sev title
    local vtxt="API server ${gv:-version unreadable}"
    if   [[ "$vd" == unknown ]]; then sev=MEDIUM; title="${cve}: API server version unreadable — verify control-plane patch"
    elif [[ "$mit" == bound ]]; then sev=LOW; title="${cve}: ${vtxt} unpatched — MITIGATED by a bound admission policy"
    elif [[ "$pre" == yes && "$vd" == vulnerable ]]; then sev=HIGH; title="${cve}: ${vtxt} vulnerable AND this pod's identity holds the preconditions"
    elif [[ "$pre" == yes ]]; then sev=MEDIUM; title="${cve}: managed control plane ${gv} — confirm provider hotfix; this identity holds the preconditions"
    elif [[ "$pre" == unknown ]]; then sev=MEDIUM; title="${cve}: ${vtxt} ${vd} — preconditions for this identity could not be determined"
    else sev=LOW; title="${cve}: ${vtxt} ${vd} — this identity lacks the preconditions (other identities may not)"; fi
    [[ "$mit" == unbound ]] && title="${title} [mitigation policy present but NOT bound]"
    case "$sev" in HIGH|MEDIUM) warn "$title" ;; *) ok "$title" ;; esac
    add_finding "$id" "$sev" "$title" \
      "${desc} Version verdict: ${vd} (${gv:-unreadable}; fixed 1.37.4 / 1.36.8 / 1.35.12; 1.34 and older have no fix). Preconditions held by this identity: ${pre}. Upstream admission-policy mitigation: ${mit}." \
      "$imp" "CVSS ${cvss}. No public exploit or ITW at disclosure (2026-12-08)." \
      "1) Upgrade the control plane to 1.37.4 / 1.36.8 / 1.35.12 (managed: GKE GCP-2026-094, AKS-2026-0009 hotfix; confirm EKS platform version). 2) Interim: deploy and BIND the upstream ValidatingAdmissionPolicies (disallow-crd-printer-column-range; restrict-ownerreference-names; deny-garbage-collector-proxy — keep the last one after patching). 3) Remove CRD write and unnecessary namespaced create rights from workload service accounts; automountServiceAccountToken: false where the API is not needed. 4) Not observable from a pod but also mitigating for CVE-2026-126533: garbage collector disabled, controller-manager --use-service-account-credentials=false with a client cert, or no controller-manager egress beyond the API server." \
      "$evs"
  }
  _cp_emit "cve_2026_124275_k8s" "CVE-2026-124275" "8.0" "$crd_w" "$m124" \
    "CVE-2026-124275: a data race in the client-go JSONPath evaluator used by kube-apiserver for CRD additionalPrinterColumns ('range' keyword) can give code execution inside kube-apiserver. Needs CRD create/update rights plus read of that CRD's custom resources." \
    "Code execution in the API server — full cluster compromise."
  _cp_emit "cve_2026_126533_k8s" "CVE-2026-126533" "8.8" "$own_w" "$m126" \
    "CVE-2026-126533: a crafted ownerReference name redirects the garbage collector's lookup to the proxy subresource of a pod/Service/node the attacker controls (this compromised pod qualifies), leaking the collector's service-account token. Needs any namespaced create that can set ownerReferences." \
    "The GC token can get/list/watch/update/patch/delete */* — cluster takeover, and it can update CRDs, chaining into CVE-2026-124275."
  unset -f _cp_emit _pol_bound
  return 0
}

# ---------------------------------------------------------------------------
# Check 75 — glibc OUTPUT_CHARSET setuid LPE (CVE-2026-136270)
# ---------------------------------------------------------------------------
# Userspace (image) CVE. Tests glibc presence/version against upstream and
# distro fixes, then each mitigating factor: musl (N/A), already root,
# no_new_privs, setuid-root binaries present, nosuid rootfs, translated
# message catalogs present (exploitation precondition), and userns remap.
check_glibc_output_charset() {
  hdr "75. glibc OUTPUT_CHARSET setuid privilege escalation (CVE-2026-136270)"
  set_state CVE_OWNER_CVE-2026-136270 "check 75"
  local libc="" gver="" pkg="" pkgv="" osid="" osver="" oscn="" ev=()
  gver="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}')"
  if [[ -z "$gver" ]]; then
    if (ldd --version 2>&1 || true) | grep -qi musl || ls /lib/ld-musl-* >/dev/null 2>&1; then libc=musl; fi
  else libc=glibc; fi
  if [[ -r /etc/os-release ]]; then
    osid="$(awk -F= '/^ID=/{gsub(/"/,"",$2);print $2;exit}' /etc/os-release)"
    osver="$(awk -F= '/^VERSION_ID=/{gsub(/"/,"",$2);print $2;exit}' /etc/os-release)"
    oscn="$(awk -F= '/^VERSION_CODENAME=/{gsub(/"/,"",$2);print $2;exit}' /etc/os-release)"
  fi
  if [[ "$libc" == musl ]]; then
    ok "Image uses musl libc — CVE-2026-136270 (glibc) does not apply"
    add_finding "cve_2026_136270_glibc" "INFO" "glibc OUTPUT_CHARSET LPE (CVE-2026-136270) — not applicable (musl libc)" \
      "The image uses musl (e.g. Alpine), which is not affected." "N/A" "N/A" "None (unless glibc is installed separately, e.g. gcompat/glibc packages)." "libc=musl os=${osid}/${osver}"
    return 0
  fi
  if [[ -z "$libc" ]]; then
    info "No C library version could be determined (static/distroless image?) — CVE-2026-136270 not assessed"
    add_finding "cve_2026_136270_glibc" "INFO" "glibc OUTPUT_CHARSET LPE (CVE-2026-136270) — libc not identified" \
      "getconf GNU_LIBC_VERSION and ldd were unavailable and no musl loader was found (possibly a distroless/static image)." "N/A" "N/A" \
      "If the image ships glibc 2.2-2.44 and any setuid binary, rebuild on a fixed base image." "libc=unidentified os=${osid}/${osver}"
    return 0
  fi
  ev+=("glibc ${gver} (os ${osid:-?}/${osver:-?}${oscn:+/$oscn})")

  # --- version verdict: upstream, then distro package --------------------------
  local vd="vulnerable" fixed=""
  if ! _cea_ver_lt "$gver" "2.45"; then vd="fixed"
  elif command -v dpkg-query >/dev/null 2>&1 && pkgv="$(dpkg-query -W -f='${Version}' libc6 2>/dev/null)" && [[ -n "$pkgv" ]]; then
    pkg="libc6 ${pkgv}"
    case "${osid}:${osver}:${oscn}" in
      ubuntu:26.10:*) fixed="2.44-1ubuntu2.2" ;;
      ubuntu:26.04:*) fixed="2.43-2ubuntu2.8" ;;
      ubuntu:24.04:*) fixed="2.39-0ubuntu8.13" ;;
      ubuntu:22.04:*) fixed="2.35-0ubuntu3.19" ;;
      debian:*:trixie|debian:13:*)   fixed="2.41-12+deb13u6" ;;
      debian:*:bookworm|debian:12:*) fixed="2.36-9+deb12u15" ;;
    esac
    if [[ -n "$fixed" ]]; then
      if dpkg --compare-versions "$pkgv" ge "$fixed" 2>/dev/null; then vd="fixed"; else vd="vulnerable"; fi
      ev+=("package ${pkg} vs fixed ${fixed} -> ${vd}")
    else
      vd="defer"; ev+=("package ${pkg}: no fixed build recorded for ${osid} ${osver}${oscn:+/$oscn} (e.g. Ubuntu 20.04/18.04 'needs evaluation', Debian forky pending) -> check vendor tracker")
    fi
  elif command -v rpm >/dev/null 2>&1 && pkgv="$(rpm -q --qf '%{VERSION}-%{RELEASE}' glibc 2>/dev/null)" && [[ -n "$pkgv" ]]; then
    pkg="glibc ${pkgv}"; vd="defer"; ev+=("package ${pkg}: RPM distro — backports possible; confirm with the vendor advisory")
  else
    ev+=("no package manager metadata — upstream ${gver} < 2.45 treated as vulnerable")
  fi

  if [[ "$vd" == fixed ]]; then
    ok "glibc ${gver}${pkg:+ (${pkg})} includes the CVE-2026-136270 fix"
    add_finding "cve_2026_136270_glibc" "INFO" "glibc — patched for CVE-2026-136270" \
      "$(printf '%s; ' "${ev[@]}")" "N/A" "N/A" "Restart long-running processes after glibc updates (they keep the old library mapped)." "$(printf '%s | ' "${ev[@]}")"
    return 0
  fi

  # --- mitigating factors ------------------------------------------------------
  local mit=() reduce=() uid nnp suids rootopts mo
  uid="$(id -u 2>/dev/null || echo unknown)"
  nnp="$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status 2>/dev/null)"
  [[ "$nnp" == 1 ]] && mit+=("no_new_privs is set (setuid bits cannot raise privileges)")
  suids="$(find / -xdev -perm -4000 -user root -type f 2>/dev/null | head -20 | tr '\n' ' ')"
  if [[ -z "${suids// }" ]]; then mit+=("no setuid-root binaries on the root filesystem")
  else ev+=("setuid-root binaries: ${suids% }"); fi
  rootopts="$(awk '$5=="/"{print $6; exit}' /proc/self/mountinfo 2>/dev/null)"
  [[ ",${rootopts}," == *",nosuid,"* ]] && mit+=("root filesystem mounted nosuid")
  mo="$(find /usr/share/locale /usr/share/locale-langpack /usr/lib/locale -name '*.mo' -print -quit 2>/dev/null)"
  [[ -z "$mo" ]] && reduce+=("no translated message catalogs (.mo) installed — the published technique needs a translated message, so this precondition is absent")
  [[ "$(get_state USERNS_REMAPPED)" == true ]] && reduce+=("user-namespace remapping active — container root is not host root")
  ev+=("uid=${uid} NoNewPrivs=${nnp:-?} rootfs-opts=${rootopts:-?} catalogs=${mo:+present}${mo:-absent}")

  local sev title mit_s="none" red_s="none"
  [[ ${#mit[@]} -gt 0 ]] && mit_s="$(IFS=';'; echo "${mit[*]}")"
  [[ ${#reduce[@]} -gt 0 ]] && red_s="$(IFS=';'; echo "${reduce[*]}")"
  if [[ "$uid" == 0 ]]; then
    sev="INFO"; title="glibc ${gver} unpatched for CVE-2026-136270 — no escalation from this context (already root)"
  elif [[ ${#mit[@]} -gt 0 ]]; then
    sev="LOW"; title="glibc ${gver} unpatched for CVE-2026-136270 — MITIGATED here (${mit[0]})"
  elif [[ -z "$mo" ]]; then
    sev="MEDIUM"; title="glibc ${gver} unpatched for CVE-2026-136270 with setuid-root binaries — published technique's catalog precondition absent"
  elif [[ "$vd" == defer ]]; then
    sev="MEDIUM"; title="glibc ${gver} (${pkg}) — confirm CVE-2026-136270 backport; non-root user + setuid-root binaries present"
  else
    sev="HIGH"; title="glibc ${gver}${pkg:+ (${pkg})} vulnerable to CVE-2026-136270 — non-root foothold can escalate to container root via setuid binaries"
  fi
  case "$sev" in HIGH|MEDIUM) warn "$title" ;; *) ok "$title" ;; esac
  add_finding "cve_2026_136270_glibc" "$sev" "$title" \
    "CVE-2026-136270 (CVSS 7.8): glibc 2.2-2.44 honours OUTPUT_CHARSET for setuid (AT_SECURE) programs; with a non-ASCII-compatible charset and a translated message reaching printf as a format string, a local user escalates through a standard setuid program. Verdict: ${vd}. Blocking mitigations observed: ${mit_s}. Risk-reducing factors: ${red_s}." \
    "Non-root -> root inside the container, unlocking this report's root-gated escape paths (and host UID 0 if there is no user-namespace remapping)." \
    "Local; needs a setuid-root program, control of its environment, and installed translations. No public exploit or ITW at disclosure (2026-12-09)." \
    "1) Rebuild the image on a fixed glibc (Ubuntu 26.10 2.44-1ubuntu2.2 / 26.04 2.43-2ubuntu2.8 / 24.04 2.39-0ubuntu8.13 / 22.04 2.35-0ubuntu3.19; Debian trixie 2.41-12+deb13u6 / bookworm 2.36-9+deb12u15; upstream 2.45) and redeploy. 2) Set securityContext.allowPrivilegeEscalation: false (no_new_privs) — this alone blocks the escalation. 3) Strip setuid bits from images and run as non-root. Note the three other glibc CVEs disclosed alongside (CVE-2026-146837, -146838, -145112) are not fixed by these updates." \
    "$(printf '%s | ' "${ev[@]}")"
  return 0
}

# ---------------------------------------------------------------------------
# Check 76 — Use-After-Rebirth mitigation posture (CVE-2026-143204/143466)
# ---------------------------------------------------------------------------
# The version verdicts for both CVEs come from the CVE engine. This check
# tests the only observable mitigation — whether AF_INET6 sockets can be
# created (CVE-2026-143466 needs IPv6) — and publishes it so the engine
# downgrades a version-vulnerable CVE-2026-143466 verdict to "mitigated".
# Probe: create an AF_INET6 TCP socket and close it. If created, a single
# setsockopt(IPV6_ADDRFORM) on that never-connected socket is attempted:
# the kernel rejects it with ENOTCONN before any conversion on pre-fix
# kernels, and the option is removed by the fix — recorded as supporting
# evidence only. No connection, bind, listen or conversion ever happens.
# ---------------------------------------------------------------------------
# Check 77 — Dirty Wrap (CVE-2026-145930) kTLS reachability & mitigation
# ---------------------------------------------------------------------------
# Version/distro verdict comes from the CVE engine. This check decides whether
# the bug is reachable from THIS container and tests each mitigating factor:
#   - kTLS ULP blocked by seccomp/LSM                        -> mitigated
#   - tls not loaded AND no way to load it from here         -> mitigated
#       (loading paths: CAP_NET_ADMIN auto-load; unprivileged user namespaces,
#        which let the exploit pull tls in via bonding)
#   - tls loaded or built in (CONFIG_TLS=y; cannot be blocked)-> exposed
# A host-side 'install tls /bin/false' is invisible from inside a container;
# it is reported as "not verifiable here" rather than assumed.
check_dirty_wrap_ktls() {
  hdr "77. Dirty Wrap (CVE-2026-145930) — kTLS reachability & mitigation"
  _ktls_probe
  local userns; userns="$(get_state USERNS_RESTRICTED)"
  local can_load="no" why=()
  [[ "$KTLS_NETADMIN" == yes ]] && { can_load="yes"; why+=("CAP_NET_ADMIN (kernel auto-loads ULP modules)"); }
  [[ "$userns" != true ]] && { can_load="yes"; why+=("unprivileged user namespaces not restricted (USERNS_RESTRICTED=${userns}) — exploit can pull tls in via bonding"); }
  local why_s="none"; [[ ${#why[@]} -gt 0 ]] && why_s="$(IFS=';'; echo "${why[*]}")"
  local dw_ev="tls module: ${KTLS_MODSTATE} | probe: ${KTLS_PROBE} (${KTLS_PROBE_DETAIL}) | CAP_NET_ADMIN=${KTLS_NETADMIN} | load paths from here: ${why_s}"
  set_state KTLS_REACH "$KTLS_PROBE"
  set_state KTLS_MODULE "$KTLS_MODSTATE"

  local mtxt=""
  if [[ "$KTLS_PROBE" == blocked ]]; then
    mtxt="setsockopt(TCP_ULP,\"tls\") is denied here (seccomp/LSM) — the kTLS socket the exploit needs cannot be created"
  elif [[ "$KTLS_MODSTATE" == unavailable && "$KTLS_PROBE" != reachable ]]; then
    mtxt="kernel has no loadable-module support (no /proc/modules) and kTLS is not built in — the tls ULP cannot exist on this kernel"
  elif [[ ( "$KTLS_PROBE" == absent || "$KTLS_PROBE" == skipped ) && "$KTLS_MODSTATE" == not-loaded && "$can_load" == no ]]; then
    mtxt="tls module not loaded and no way to load it from this context (no CAP_NET_ADMIN, user namespaces restricted)"
  fi

  if [[ -n "$mtxt" ]]; then
    set_state MITIGATION_CVE-2026-145930 "$mtxt"
    ok "Dirty Wrap not reachable from here: ${mtxt}"
    info "Protection is only as durable as the host: anything that later loads tls (bonding, kTLS offload in nginx/haproxy, another privileged pod) re-exposes every container on the node. Block it on the host: 'install tls /bin/false'."
    add_finding "dirtywrap_ktls_reach" "INFO" \
      "Dirty Wrap (CVE-2026-145930) — kTLS not reachable from this container (mitigated here)" \
      "${mtxt}. The kernel-version verdict for CVE-2026-145930 is reported separately by the CVE engine and is downgraded to 'mitigated' on the strength of this test." \
      "None from this container while the condition holds. Other containers on the same node may still be exposed, and the condition changes if anything loads the tls module later." \
      "Read-only probe: one setsockopt(TCP_ULP) on a never-connected socket (rejected before any TLS state is created); skipped entirely where it could auto-load the module." \
      "Patch the node kernel regardless. Make the condition durable on the host with 'install tls /bin/false' (a blacklist line alone is not enough — bonding pulls tls in) and verify with 'grep -w ^tls /proc/modules'." \
      "$dw_ev"
    return 0
  fi

  local sev title detail
  case "$KTLS_MODSTATE:$KTLS_PROBE" in
    builtin:*)
      sev="HIGH"; title="Dirty Wrap precondition met: kTLS is built into the kernel (CONFIG_TLS=y) — module blocking cannot mitigate"
      detail="/sys/module/tls exists without a /proc/modules entry, so tls is compiled in. 'install tls /bin/false' has no effect; only a kernel update (or a seccomp deny of TCP_ULP) closes CVE-2026-145930." ;;
    loaded:reachable|loaded:untestable|loaded:skipped)
      sev="HIGH"; title="Dirty Wrap precondition met: tls module is LOADED and kTLS is reachable from this container"
      detail="The tls module is loaded on the node (as Ubuntu 22.04/24.04 and SLES do at boot) and setsockopt(TCP_ULP,\"tls\") reached it. This is exactly the configuration in which the public exploit escaped a default Docker container to host root." ;;
    *:reachable)
      sev="HIGH"; title="Dirty Wrap precondition met: kTLS is reachable from this container"
      detail="setsockopt(TCP_ULP,\"tls\") reached the tls ULP (module state: ${KTLS_MODSTATE}). This is the configuration the public exploit needs." ;;
    *)
      sev="MEDIUM"; title="Dirty Wrap: tls module not loaded now, but loadable from this container"
      detail="kTLS is not currently registered (${KTLS_PROBE}), but this context can load it: ${why_s}. On Debian/Proxmox the exploit loads tls itself through user namespaces, so 'not loaded' is not 'safe'. A host-side 'install tls /bin/false' would block this but cannot be seen from inside a container." ;;
  esac
  warn "$title"
  add_finding "dirtywrap_ktls_reach" "$sev" "$title" \
    "${detail} The kernel-version verdict for CVE-2026-145930 is reported by the CVE engine (fixed: 6.1.195 / 6.6.165 / 6.12.122 / 6.18.68 / 7.3.9 or the distro package)." \
    "On an unpatched kernel: overwrite the page cache of any readable file (e.g. a setuid-root binary) -> root on the node; at least cross-container file tampering via shared image layers." \
    "Public PoC (github.com/agusnicco/DirtyWrap); deterministic on >=6.5. Default Docker seccomp does not block the needed calls." \
    "1) Patch the node kernel and reboot. 2) Until then, on the HOST: 'install tls /bin/false' in /etc/modprobe.d/, 'modprobe -r bonding tls', drop caches (check bonding and kTLS offload users first). 3) Restrict unprivileged user namespaces. 4) Deny setsockopt(TCP_ULP) in the pod seccomp profile for workloads that do not use kTLS. 5) After patching, drop caches/reboot to discard any tampered cached pages." \
    "$dw_ev"
  return 0
}

# ---------------------------------------------------------------------------
# Check 78 — Sysbox runtime escape (CVE-2026-138002 "SyncJack")
# ---------------------------------------------------------------------------
# Detects Sysbox from inside the container: sysbox-fs mounts a FUSE file
# system over /proc/sys (LXCFS, the other common FUSE procfs helper, never
# covers /proc/sys); backups are a 'sysboxfs' mount source and mount roots
# under /var/lib/sysbox. Then tests the mitigating factors observable here:
#   - container root (the symlink swap needs it)
#   - special volumes actually mounted (the sync-out path only exists for them)
#   - inner Docker data-root traversal ('..' in daemon.json) — the companion
#     GHSA-29f3-v999-h2q5 precondition and an indicator of a malicious image
# The Sysbox release and the sysbox-fs/sysbox-mgr workaround flags are not
# visible inside the container and are reported as "confirm on the node".
check_sysbox_syncjack() {
  hdr "78. Sysbox runtime escape (CVE-2026-138002 'SyncJack' + GHSA-29f3-v999-h2q5)"
  set_state CVE_OWNER_CVE-2026-138002 "check 78"
  local mi="${CEA_MOUNTINFO:-/proc/self/mountinfo}" sigs=()
  awk '{for(i=7;i<=NF;i++) if($i=="-"){ if($5=="/proc/sys" && $(i+1) ~ /^fuse/) f=1; break}} END{exit !f}' "$mi" 2>/dev/null && sigs+=("FUSE file system mounted over /proc/sys (sysbox-fs)")
  grep -q ' sysboxfs ' "$mi" 2>/dev/null && sigs+=("mount source 'sysboxfs'")
  awk '$4 ~ /\/var\/lib\/sysbox\//{f=1} END{exit !f}' "$mi" 2>/dev/null && sigs+=("mount roots under /var/lib/sysbox (Sysbox special volumes)")

  if [[ ${#sigs[@]} -eq 0 ]]; then
    set_state SANDBOX_SYSBOX no
    ok "Not running under Sysbox — CVE-2026-138002 does not apply to this container"
    add_finding "cve_2026_138002_sysbox" "INFO" "Sysbox escape (CVE-2026-138002) — not applicable (Sysbox not detected)" \
      "No sysbox-fs FUSE mount over /proc/sys, no 'sysboxfs' mount source and no /var/lib/sysbox mount roots were found." "N/A" "N/A" \
      "None for this container. Docker Desktop with Enhanced Container Isolation also uses Sysbox (fixed in 4.101.0)." "Sysbox signals: none"
    return 0
  fi
  set_state SANDBOX_SYSBOX yes
  local sig_s; sig_s="$(printf '%s; ' "${sigs[@]}")"; sig_s="${sig_s%; }"
  local uid sv dr="" drbad="" f
  uid="$(id -u 2>/dev/null || echo unknown)"
  sv="$(awk '$5 ~ /^\/var\/lib\/(docker|containerd|kubelet|k0s|rancher\/k3s|rancher\/rke2|buildkit)$/ {printf "%s ", $5}' "$mi" 2>/dev/null)"; sv="${sv% }"
  f="${CEA_DOCKER_DAEMON_JSON:-/etc/docker/daemon.json}"
  if [[ -r "$f" ]]; then
    dr="$(grep -oE '"data-root"[[:space:]]*:[[:space:]]*"[^"]*"' "$f" | head -1 | sed -E 's/.*"([^"]*)"$/\1/')"
    [[ -n "$dr" && ( "$dr" == *..* || "$dr" != /* ) ]] && drbad="$dr"
  fi
  local ev="Sysbox signals: ${sig_s} | uid in container=${uid} | special-volume mounts: ${sv:-none} | inner daemon.json data-root=${dr:-unset}"
  local sev title
  if [[ -n "$drbad" ]]; then
    sev=HIGH; title="Sysbox: inner Docker data-root '${drbad}' is not a clean absolute path — GHSA-29f3-v999-h2q5 traversal precondition / malicious-image indicator"
  elif [[ "$uid" != 0 ]]; then
    sev=LOW; title="Sysbox detected — CVE-2026-138002 needs container root; this process is uid ${uid} (confirm Sysbox version on the node)"
  elif [[ -z "$sv" ]]; then
    sev=LOW; title="Sysbox detected — no special volumes mounted, so the sync-out path is not in use here (confirm Sysbox version on the node)"
  else
    sev=MEDIUM; title="Sysbox detected with container root and special volume(s) ${sv} — confirm Sysbox CE ≥ 0.7.2 / EE ≥ 0.7.10 / Docker Desktop ≥ 4.101.0 (CVE-2026-138002)"
  fi
  case "$sev" in HIGH|MEDIUM) warn "$title" ;; *) ok "$title" ;; esac
  add_finding "cve_2026_138002_sysbox" "$sev" "$title" \
    "This container runs under Sysbox (${sig_s}). CVE-2026-138002 (CVSS v4 7.1): root inside the container can replace a special volume such as /var/lib/docker with a symlink to a host directory; when the container stops, sysbox-mgr syncs out with rsync --delete as host root and follows the link. GHSA-29f3-v999-h2q5 (sysbox-runc, no CVE): an image's inner daemon.json data-root containing '..' makes sync-in read outside the container at creation. Chained as 'SyncJack', they gave host root on a shared AI-agent cloud. Observed here: container uid=${uid}; special volumes mounted: ${sv:-none}; inner data-root: ${dr:-unset}. The Sysbox release cannot be read from inside the container." \
    "Host root on the node (and every co-located tenant) on unpatched Sysbox. Sysbox's user namespace does not help: sysbox-mgr itself performs the privileged write." \
    "Container root + a stop of the container triggers the write; the traversal needs only a crafted image. No public exploit or ITW reported (EPSS ~0.3%)." \
    "1) Upgrade Sysbox CE to 0.7.2+, Sysbox EE to 0.7.10+, Docker Desktop (ECI) to 4.101.0+ — confirm with 'sysbox-runc --version' on the node. 2) If you cannot upgrade: sysbox-fs --allow-immutable-unmounts=false (blocks the symlink bug, not the traversal); sysbox-mgr --disable-inner-image-preload (blocks the symlink write, not the traversal read); reject images whose daemon.json data-root contains '..' or is not a clean absolute path. These flags are not visible from inside the container. 3) Rotate credentials reachable from affected nodes if untrusted tenants ran there." \
    "$ev"
  return 0
}

check_use_after_rebirth_posture() {
  hdr "76. Use-After-Rebirth posture (CVE-2026-143204 / CVE-2026-143466) — IPv6 reachability"
  local res="unknown" detail=""
  if command -v python3 >/dev/null 2>&1; then
    detail="$(python3 -I - <<'PY' 2>/dev/null
import socket, errno
try:
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
except OSError as e:
    print("blocked:errno%d" % (e.errno or 0)); raise SystemExit
try:
    # Never-connected socket: pre-fix kernels return ENOTCONN before any
    # conversion; the fix removes the option. AF_INET == 2.
    s.setsockopt(socket.IPPROTO_IPV6, 1, 2)   # IPV6_ADDRFORM = 1
    print("reachable:addrform-accepted")
except OSError as e:
    print("reachable:addrform-errno%d" % (e.errno or 0))
finally:
    s.close()
PY
)"
    case "$detail" in blocked:*) res="blocked" ;; reachable:*) res="reachable" ;; esac
  fi
  if [[ "$res" == unknown ]]; then
    if grep -qw 'ipv6.disable=1' /proc/cmdline 2>/dev/null; then res="blocked"; detail="kernel cmdline ipv6.disable=1 (python3 unavailable)"
    elif [[ -e /proc/net/if_inet6 ]]; then res="reachable"; detail="/proc/net/if_inet6 present (python3 unavailable — inferred)"
    else detail="${detail:-python3 unavailable and no IPv6 procfs signal}"; fi
  fi
  local addrform_note=""
  case "$detail" in
    *addrform-errno107*) addrform_note=" IPV6_ADDRFORM still present (ENOTCONN) — consistent with a pre-fix kernel." ;;
    *addrform-errno92*) addrform_note=" IPV6_ADDRFORM rejected as unknown — consistent with the upstream fix being present (supporting evidence only)." ;;
  esac
  set_state IPV6_SOCKETS "$res"
  [[ -r /proc/cmdline ]] && grep -qw 'ipv6.disable=1' /proc/cmdline && detail="${detail}; cmdline ipv6.disable=1"
  case "$res" in
    blocked)
      set_state MITIGATION_CVE-2026-143466 "AF_INET6 sockets cannot be created here (${detail}) — CVE-2026-143466 needs IPv6"
      ok "AF_INET6 is unavailable (${detail}) — CVE-2026-143466 mitigated; CVE-2026-143204 (IPv4 TCP) has no mitigation besides patching" ;;
    reachable)
      warn "AF_INET6 sockets can be created (${detail}).${addrform_note} No interim mitigation for CVE-2026-143466 in place; none exists for CVE-2026-143204."
      add_finding "mitigation_uar_ipv6_reachable" "LOW" \
        "Mitigation absent: IPv6 sockets reachable (CVE-2026-143466 Use-After-Rebirth precondition)" \
        "This context can create AF_INET6 sockets, the precondition for CVE-2026-143466. The only published interim control is removing IPv6 (ipv6.disable=1) or denying AF_INET6/IPV6_ADDRFORM via seccomp. CVE-2026-143204 (IPv4 TCP) has no interim mitigation, and neither needs user namespaces.${addrform_note}" \
        "On an unpatched kernel both bugs give local root and container escape (public PoCs). The kernel-version verdicts are in the CVE section of this report." \
        "Probe opened and closed an AF_INET6 socket and attempted IPV6_ADDRFORM only on a never-connected socket (rejected before any conversion). No exploitation." \
        "Patch the node kernel (CVE-2026-143204: 6.1.194/6.6.164/6.12.120/6.18.66/7.3.7; CVE-2026-143466: 6.1.194/6.6.164/6.12.121/6.18.67/7.3.8). If IPv6 is unused, disable it at boot or deny AF_INET6 in the pod seccomp profile. Restricting user namespaces does NOT help." \
        "IPv6 probe: ${detail}" ;;
    *)
      info "IPv6 socket availability could not be determined (${detail}) — CVE-2026-143466 mitigation status unknown" ;;
  esac
  return 0
}

check_gvisor_sandbox
check_calico_flexvolume
check_k8s_controlplane_dec2026
check_glibc_output_charset
check_use_after_rebirth_posture
check_dirty_wrap_ktls
check_sysbox_syncjack

run_cve_checks "$CVE_CONF"

# ---------------------------------------------------------------------------
# System-state registry dump (--dump-state)
# ---------------------------------------------------------------------------
# Prints the generic system-state facts published by the standard checks. This
# is the shared signal layer that composite CVE checks (step 2) will consume;
# exposing it makes the inputs to those verdicts inspectable and aids debugging.
if [[ "$DUMP_STATE" == true && "$OUTPUT_JSON" == false ]]; then
  echo ""
  echo -e "${BOLD}${CYAN}=============== SYSTEM-STATE REGISTRY ===============${RESET}"
  if [[ "${#SYS_STATE[@]}" -eq 0 ]]; then
    echo "  (empty — no standard checks published state)"
  else
    for k in $(printf '%s\n' "${!SYS_STATE[@]}" | sort); do
      printf "  %-22s %s\n" "$k" "${SYS_STATE[$k]}"
    done
  fi
  echo ""
fi

# ---------------------------------------------------------------------------
# Terminal summary
# ---------------------------------------------------------------------------
if [[ "$OUTPUT_JSON" == false ]]; then
  echo ""
  echo -e "${BOLD}${CYAN}==================== SUMMARY ====================${RESET}"
  local_crit=0; local_high=0; local_med=0; local_info=0
  for id in "${FINDING_ORDER[@]}"; do
    IFS="$SEP" read -r sev title _ _ _ _ _ <<< "${FINDINGS[$id]}"
    case "$sev" in
      CRITICAL) (( local_crit++ )); echo -e "  ${RED}[CRITICAL]${RESET} $title" ;;
      HIGH)     (( local_high++ )); echo -e "  ${YELLOW}[HIGH    ]${RESET} $title" ;;
      MEDIUM)   (( local_med++  )); echo -e "  ${YELLOW}[MEDIUM  ]${RESET} $title" ;;
      INFO)     (( local_info++ )) ;;
    esac
  done
  echo ""
  echo -e "  ${RED}CRITICAL${RESET}: $local_crit  |  ${YELLOW}HIGH${RESET}: $local_high  |  ${YELLOW}MEDIUM${RESET}: $local_med  |  ${CYAN}INFO${RESET}: $local_info"
  echo ""
fi

write_report
[[ "$OUTPUT_JSON" == true ]] && emit_json
