#!/usr/bin/env bash
# Controlled cross-user verification for socket-lb takeover v2.
# Usage: run_controlled_test.sh <takeover_server-binary> <work-dir> <artifact-dir>
set -euo pipefail

BIN="$1"
WORK="$2"
ART="$3"

mkdir -p "$WORK" "$ART"
chmod 777 "$WORK"

echo "=== host ==="
uname -a
id
sudo -n true
echo "sudo_ok"

if ! id svcacct >/dev/null 2>&1; then
  sudo useradd -m -s /bin/bash svcacct
fi
if ! id attacker >/dev/null 2>&1; then
  sudo useradd -m -s /bin/bash attacker
fi
SVC_UID=$(id -u svcacct)
SVC_GID=$(id -g svcacct)
ATK_UID=$(id -u attacker)
ATK_GID=$(id -g attacker)
echo "svcacct uid=$SVC_UID gid=$SVC_GID"
echo "attacker uid=$ATK_UID gid=$ATK_GID"

cp "$(dirname "$0")/attacker.py" "$WORK/attacker.py"
chmod 644 "$WORK/attacker.py"

run_case() {
  local case_name="$1"
  local confirm_mode="$2"
  local port path old_log atk_log result_json old_pid_file sudo_pid old_pid rc

  port=$(python3 -c 'import socket; s=socket.socket(socket.AF_INET6, socket.SOCK_STREAM); s.bind(("::", 0)); print(s.getsockname()[1]); s.close()')
  path="sg_verify_${case_name}_$$_${RANDOM}"
  old_log="$WORK/${case_name}_old.log"
  atk_log="$WORK/${case_name}_attacker.log"
  result_json="$WORK/${case_name}_attacker_result.json"
  old_pid_file="$WORK/${case_name}_old.pid"
  rm -f "$old_pid_file" "$result_json"

  echo "=== case=$case_name port=$port takeover_path=$path confirm_mode=$confirm_mode ==="

  # Start the actual pinned example as unprivileged service user svcacct.
  sudo -u svcacct bash -c 'echo $$ > "$0"; shift; exec "$@"' \
    "$old_pid_file" "$BIN" \
    --mode=old \
    --port="$port" \
    --takeover_path="$path" \
    --takeover_timeout=60 \
    --logtostderr \
    --v=2 >"$old_log" 2>&1 &
  sudo_pid=$!

  for _ in $(seq 1 100); do
    [[ -s "$old_pid_file" ]] && break
    sleep 0.05
  done
  old_pid=$(cat "$old_pid_file")
  echo "old_pid=$old_pid"
  ps -o pid,uid,user,cmd -p "$old_pid" || true

  for _ in $(seq 1 100); do
    grep -q "@socket_lb_takeover_v2_${path}" /proc/net/unix && break
    sleep 0.1
  done
  if ! grep -q "@socket_lb_takeover_v2_${path}" /proc/net/unix; then
    echo "ERROR: abstract takeover socket did not appear in /proc/net/unix"
    cat "$old_log"
    kill "$old_pid" 2>/dev/null || true
    wait "$sudo_pid" 2>/dev/null || true
    return 1
  fi
  echo "abstract socket present in /proc/net/unix:"
  grep "@socket_lb_takeover_v2_${path}" /proc/net/unix

  # Attacker runs as a different unprivileged local user.
  sudo -u attacker python3 "$WORK/attacker.py" \
    --path "$path" \
    --port "$port" \
    --old-pid "$old_pid" \
    --confirm-mode "$confirm_mode" \
    --result "$result_json" >"$atk_log" 2>&1 || true

  for _ in $(seq 1 100); do
    if ! kill -0 "$old_pid" 2>/dev/null; then
      break
    fi
    sleep 0.1
  done
  if kill -0 "$old_pid" 2>/dev/null; then
    echo "WARN: old process still alive after attacker completion; terminating"
    kill "$old_pid" 2>/dev/null || true
  fi

  set +e
  wait "$sudo_pid"
  rc=$?
  set -e
  echo "old_process_exit_code=$rc"

  echo "=== ${case_name} old.log ==="
  cat "$old_log"
  echo "=== ${case_name} attacker.log ==="
  cat "$atk_log"

  SVC_UID="$SVC_UID" ATK_UID="$ATK_UID" OLD_RC="$rc" OLD_LOG="$old_log" \
    python3 - "$result_json" "$case_name" <<'PY'
import json, os, sys
res = json.load(open(sys.argv[1], encoding="utf-8"))
case = sys.argv[2]
svc_uid = int(os.environ["SVC_UID"])
atk_uid = int(os.environ["ATK_UID"])
old_rc = int(os.environ["OLD_RC"])
old_log = open(os.environ["OLD_LOG"], encoding="utf-8", errors="replace").read()
checks = {}
checks["attacker_uid"] = res.get("uid") == atk_uid
checks["attacker_uid_distinct_and_unprivileged"] = (
    atk_uid != svc_uid and atk_uid != 0 and svc_uid != 0
)
checks["connected"] = res.get("connected") is True
checks["version_negotiated"] = (
    res.get("confirmed_version", {}).get("version_byte") == 2
)
checks["received_fds_ge_2"] = res.get("received_fds", 0) >= 2
checks["tcp_listener_found"] = res.get("tcp_listener_found") is True
checks["unix_listener_found"] = res.get("unix_listener_found") is True
old_uids = res.get("old_proc_uids_before")
checks["old_process_uid_matches_svcacct"] = (
    isinstance(old_uids, list) and bool(old_uids) and old_uids[0] == svc_uid
)
checks["old_alive_before_confirm"] = res.get("old_alive_before_confirm") is True
checks["old_exited_after_confirm"] = res.get("old_exited_after_confirm") is True
checks["old_exit_code_zero"] = old_rc == 0
checks["old_log_takeover_complete"] = "Takeover complete" in old_log
checks["old_log_old_process_exiting"] = "Old process exiting" in old_log
if case == "full":
    checks["accept_succeeded"] = res.get("accept_succeeded") is True
    checks["client_got_echo"] = res.get("client_got_echo") is True
    checks["accepted_data"] = res.get("accepted_data") == "HELLO_FROM_CLIENT\n"
elif case == "minimal":
    checks["confirmation_len_zero"] = res.get("confirmation_hex") == "0400000000"
failed = [k for k, v in checks.items() if not v]
for k, v in checks.items():
    print(f"{k}: {'PASS' if v else 'FAIL'}")
print("ALL_CHECKS_PASSED" if not failed else "FAILED_CHECKS=" + ",".join(failed))
sys.exit(0 if not failed else 1)
PY

  cp "$old_log" "$atk_log" "$result_json" "$ART/" 2>/dev/null || true
}

run_case full address
run_case minimal empty
echo "=== ALL CONTROLLED TESTS PASSED ==="
