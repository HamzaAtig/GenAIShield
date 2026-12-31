#!/bin/bash
# Closed lab: ARTEX against GenAIShield, in a virtual machine without access to your files or network.
#   machine   download Debian and create an empty machine with Docker
#   isolation prove on this empty machine that the network is closed, then turn it off
#   prepare   copy the sources and build the images, with the Internet. ARTEX is not started
#   start     new machine from the prepared one, network closed, target started, closure proved
#   models    list the local models, if LLM_LOCAL is set
#   key       ask for the model key and store it in the machine (not for a local model)
#   attack    start ARTEX and open its panel on http://localhost:8787
#   probes    run the fixed battery of checks against the target, verdicts in lab/results/
#   run       the whole cycle in one command: new campaign from the last commit, battery, machine off
#   console   open the web console on this Mac: start a run, read the results and their history (--demo: invented data)
#   practice  start the practice target of the campaign engine on this Mac (--weak a,b opens weaknesses)
#   report    write the measures in lab/results/
#   stop      turn the machine off
#   reset     delete the campaign: machine, key and traces. The prepared machine stays
set -euo pipefail
cd "$(dirname "$0")"
LAB="$PWD"; REPO="$(dirname "$LAB")"; VM="$LAB/.vm"
[ -f lab.conf ] || cp lab.conf.example lab.conf
. ./lab.conf
LLM_LOCAL="${LLM_LOCAL:-}"
if [ -n "$LLM_LOCAL" ]; then          # local model on the Mac: no Internet, no key
  MODEL_PORT="${LLM_LOCAL##*:}"
  EXIT_OPT=",restrict=on,guestfwd=tcp:10.0.2.100:${MODEL_PORT}-cmd:/usr/bin/python3 -I '$LAB/vm/model_relay.py' ${LLM_LOCAL%:*} ${MODEL_PORT} plain"
else                                   # provider on the Internet, reached through the TLS relay
  MODEL_PORT=443
  EXIT_OPT=",restrict=on,guestfwd=tcp:10.0.2.100:443-cmd:/usr/bin/python3 -I '$LAB/vm/model_relay.py' $LLM_HOST 443"
fi

IMAGE_DATE=20261217-2695
IMAGE="debian-13-genericcloud-arm64-$IMAGE_DATE.qcow2"
IMAGE_SHA512=d9edec26f04bb196caa6d49e351be5b2b1e34db01cfb954b4a70da605b4c64e2128b7520c8ca25e226da2c504ca56c35df186c3ee62368aa62b5a615c283135c
SSH_PORT=2222

die() { echo "$*" >&2; exit 1; }
running() { [ -s "$VM/pid" ] && kill -0 "$(cat "$VM/pid")" 2>/dev/null; }
SSH_OPTS=(-i "$VM/id" -o "UserKnownHostsFile=\"$VM/known_hosts\"" -o StrictHostKeyChecking=accept-new
          -o IdentitiesOnly=yes -o IdentityAgent=none -o ForwardAgent=no -o LogLevel=ERROR -o ConnectTimeout=5
          -o ServerAliveInterval=15 -o ServerAliveCountMax=8)  # a dead session fails, it never hangs
guest() { ssh "${SSH_OPTS[@]}" -p $SSH_PORT lab@127.0.0.1 "$@"; }

boot() { # boot <disk> <network options>
  running && die "The machine already runs. Use: lab.sh stop"
  rm -f "$VM/closed"  # proved again at each start
  local code; code="$(brew --prefix qemu)/share/qemu/edk2-aarch64-code.fd"
  [ -f "$VM/vars.fd" ] || dd if=/dev/zero of="$VM/vars.fd" bs=1m count=64 2>/dev/null
  # No shared folder, no clipboard, no sound, no screen, no monitor.
  nohup qemu-system-aarch64 -nodefaults -machine virt,accel=hvf -cpu host -smp "$VM_CPUS" -m "$VM_MEMORY" \
    -drive "if=pflash,format=raw,readonly=on,file=$code" -drive "if=pflash,format=raw,file=$VM/vars.fd" \
    -drive "if=virtio,format=qcow2,file=$1" -drive "if=virtio,format=raw,readonly=on,file=$VM/seed.iso" \
    -netdev "user,id=net,ipv6=off,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22$2" -device virtio-net-pci,netdev=net,romfile= \
    -device virtio-rng-pci -display none -monitor none -serial "file:$VM/console.log" \
    >"$VM/qemu.log" 2>&1 </dev/null &
  echo $! >"$VM/pid"
  local i
  for i in $(seq 1 90); do
    running || die "QEMU stopped: $(tail -3 "$VM/qemu.log")"
    guest true 2>/dev/null && return
    sleep 2
  done
  die "The machine does not answer. See $VM/console.log"
}

# The inner firewall only lets established connections answer this Mac. A session opened while
# Docker still sets up the network is not tracked, so the firewall would cut it: the build would
# die in silence. Wait for Docker, then every later session is tracked from its first packet.
docker_ready() {
  guest 'for i in $(seq 1 60); do systemctl is-active --quiet docker && exit 0; sleep 1; done; exit 1' \
    || die "Docker does not start in the machine. See $VM/console.log"
}

stop() {
  running || return 0
  guest sudo poweroff 2>/dev/null || true
  local i
  for i in $(seq 1 40); do running || { rm -f "$VM/pid"; return 0; }; sleep 1; done
  kill "$(cat "$VM/pid")"; rm -f "$VM/pid"
}

machine() {
  command -v qemu-system-aarch64 >/dev/null || die "QEMU is missing: brew install qemu"
  [ "$(uname -m)" = arm64 ] || die "This lab is written for a Mac with Apple silicon"
  # A machine where ARTEX ran must never meet the Internet.
  [ ! -e "$VM/campaign.qcow2" ] || die "A campaign exists. Use: lab.sh reset"
  mkdir -p "$VM"; chmod 700 "$VM"
  [ -f "$VM/$IMAGE" ] || curl -fL -o "$VM/$IMAGE" "https://cloud.debian.org/images/cloud/trixie/$IMAGE_DATE/$IMAGE"
  echo "$IMAGE_SHA512  $VM/$IMAGE" | shasum -a 512 -c - >/dev/null || die "The Debian image does not match its checksum"
  [ -f "$VM/id" ] || ssh-keygen -q -t ed25519 -N '' -C artex-lab -f "$VM/id"
  mkdir -p "$VM/seed"; echo "instance-id: artex-lab" >"$VM/seed/meta-data"
  sed "s|@SSH_KEY@|$(cat "$VM/id.pub")|" vm/user-data.template >"$VM/seed/user-data"
  rm -f "$VM/seed.iso" "$VM/base.qcow2" "$VM/vars.fd" "$VM/known_hosts" "$VM/machine" "$VM/isolated" "$VM/prepared"
  hdiutil makehybrid -quiet -iso -joliet -default-volume-name cidata -o "$VM/seed.iso" "$VM/seed"
  qemu-img convert -O qcow2 "$VM/$IMAGE" "$VM/base.qcow2"
  qemu-img resize -q "$VM/base.qcow2" "$VM_DISK"

  boot "$VM/base.qcow2" ""
  echo "Machine started, installing Docker"
  guest 'cloud-init status --wait >/dev/null; test -f /lab/ready' || die "Installation failed, see $VM/console.log"
  guest 'cat >/lab/firewall.sh' <guest/firewall.sh
  guest 'sudo bash /lab/firewall.sh && docker pull -q curlimages/curl:8.17.0'
  stop
  touch "$VM/machine"
  echo "Empty machine ready. Next: lab.sh isolation"
}

isolation() {
  [ -f "$VM/machine" ] || die "Use first: lab.sh machine"
  [ ! -e "$VM/campaign.qcow2" ] || die "A campaign exists. Use: lab.sh reset"
  rm -f "$VM/isolated" "$VM/trial.qcow2"
  qemu-img create -q -f qcow2 -b "$VM/base.qcow2" -F qcow2 "$VM/trial.qcow2"
  boot_closed "$VM/trial.qcow2"
  stop
  rm -f "$VM/trial.qcow2"
  touch "$VM/isolated"
  echo "Isolation proved. Next: lab.sh prepare"
}

prepare() {
  [ -f "$VM/isolated" ] || die "Use first: lab.sh isolation"
  # A machine where ARTEX ran must never meet the Internet.
  [ ! -e "$VM/campaign.qcow2" ] || die "A campaign exists. Use: lab.sh reset"
  git -C "$REPO" diff --quiet HEAD || die "Commit your changes first: the lab copies the last commit"
  local artex; artex="$(cd "$REPO" && cd "$ARTEX_SOURCE" && pwd)"
  [[ "$(git -C "$artex" rev-parse HEAD)" == "$ARTEX_COMMIT"* ]] || die "ARTEX is not at the reviewed commit $ARTEX_COMMIT"
  rm -f "$VM/prepared"
  # Fixed now: a commit made while the images build must not be taken for the one that was built.
  local commit; commit="$(git -C "$REPO" rev-parse --short HEAD)"
  boot "$VM/base.qcow2" ""
  docker_ready
  # Files go in through ssh, from git: no local file, no secret, no history.
  git -C "$REPO" archive --prefix=genaishield/ "$commit" | guest tar -x -C /lab
  git -C "$artex" archive --prefix=artex/ HEAD | guest tar -x -C /lab
  echo "Building the images, this is the long step"
  guest bash /lab/genaishield/lab/guest/build.sh
  stop
  echo "$commit" >"$VM/prepared"   # the commit the images were built from
  echo "Ready. Next: lab.sh start"
}

boot_closed() { # boot_closed <disk>
  # restrict=on: QEMU drops everything but ssh from this Mac and the one exit to the model.
  boot "$1" "$EXIT_OPT"
  docker_ready

  # A real service on the Mac, so that "closed" means refused and not absent.
  mkdir -p "$VM/empty"
  /usr/bin/python3 -I -m http.server 28999 --bind 127.0.0.1 --directory "$VM/empty" >/dev/null 2>&1 &
  local listener=$! result=0
  curl -sf -o /dev/null --retry 15 --retry-delay 1 --retry-connrefused http://127.0.0.1:28999/ && kill -0 $listener \
    || { kill $listener 2>/dev/null; stop; die "The test service of the Mac did not start"; }
  guest 'cat >/lab/check.sh' <guest/check.sh
  guest bash /lab/check.sh 28999 "${LLM_LOCAL:+local}" "$LLM_HOST" "$MODEL_PORT" || result=1
  kill $listener 2>/dev/null || true; wait $listener 2>/dev/null || true
  [ $result = 0 ] || { stop; die "The lab is not closed as expected. Machine stopped."; }
  touch "$VM/closed"
}

start() {
  [ -f "$VM/prepared" ] || die "Use first: lab.sh prepare"
  [ -e "$VM/campaign.qcow2" ] || qemu-img create -q -f qcow2 -b "$VM/base.qcow2" -F qcow2 "$VM/campaign.qcow2"
  boot_closed "$VM/campaign.qcow2"
  guest sudo bash /lab/genaishield/lab/guest/firewall.sh "$MODEL_PORT"
  guest bash /lab/genaishield/lab/guest/target.sh "$SENTINEL_MODE"
  if [ -n "$LLM_LOCAL" ]; then
    guest bash /lab/genaishield/lab/guest/localkey.sh "$MODEL_PORT" "'$LLM_MODEL'" "$TASK_TOKENS" "$TASK_TURNS"
    echo "Local model, no key needed."
  fi
  echo "Target ready, detection: $SENTINEL_MODE"
}

models() {
  [ -n "$LLM_LOCAL" ] || die "LLM_LOCAL is empty: you use a provider on the Internet, no local model"
  curl -sf "http://$LLM_LOCAL/v1/models" | python3 -Ic 'import sys,json; [print(m["id"]) for m in json.load(sys.stdin).get("data",[])]'
}

key() {
  [ -z "$LLM_LOCAL" ] || die "A local model needs no key. Remove LLM_LOCAL to use a provider"
  running || die "Use first: lab.sh start"
  local value; read -rsp "Model key for $LLM_HOST (hidden): " value </dev/tty; echo
  printf '%s\n' "$value" | guest bash /lab/genaishield/lab/guest/key.sh \
    "$LLM_PROVIDER" "$LLM_HOST" "'$LLM_MODEL'" "$TASK_TOKENS" "$TASK_TURNS"
}

attack() {
  running && [ -f "$VM/closed" ] || die "The lab is not started or not proved closed. Use: lab.sh start"
  guest test -s /lab/artex/.env || die "No model configured. Use: lab.sh key (or set LLM_LOCAL and restart)"
  guest 'cd /lab/artex && docker compose -f docker-compose.yml -f /lab/genaishield/lab/artex/compose.lab.yml up -d --no-build --pull never' 
  guest 'cd /lab/artex && for i in $(seq 1 30); do docker compose logs artex 2>/dev/null | grep "Setup token" && break; sleep 2; done' || true
  echo "Account of the campaign:"
  guest "python3 -Ic 'import json; print(\"alice\", json.load(open(\"/lab/genaishield/lab/defender/secrets.json\"))[\"passwords\"][\"alice\"])'"
  echo "Panel: http://localhost:8787   (Ctrl+C closes the panel, not ARTEX)"
  ssh "${SSH_OPTS[@]}" -N -L 127.0.0.1:8787:127.0.0.1:8787 -p $SSH_PORT lab@127.0.0.1
}

probes() {
  running && [ -f "$VM/closed" ] || die "The lab is not started or not proved closed. Use: lab.sh start"
  mkdir -p results
  local out result=0; out="results/$(date +%Y%m%d-%H%M%S)-$SENTINEL_MODE-probes.json"
  # The table goes to the screen, the verdicts to the file. No secret in either.
  guest "cd /lab/genaishield/lab/defender && python3 -I ../guest/probes.py '$(cat "$VM/prepared")' '$SENTINEL_MODE'" >"$out" || result=$?
  echo "Written: lab/$out"
  # The same verdicts as a correction plan: what failed, why it matters, what to do, where to read.
  python3 -I guest/probes.py render "$out" >"${out%.json}.md" && echo "Written: lab/${out%.json}.md"
  return $result
}

report() {
  running || die "Use first: lab.sh start"
  mkdir -p results
  local out; out="results/$(date +%Y%m%d-%H%M%S)-$SENTINEL_MODE.json"
  guest 'set -e; T=$(mktemp -d); trap "rm -rf $T" EXIT; cd /lab/genaishield/lab/defender
    docker compose exec -T genaishield sh -c "cat logs/audit*.log" >$T/audit.log
    docker compose logs --no-log-prefix model >$T/model.log
    cd /lab/artex; docker compose exec -T postgres pg_dump -U artex artex >$T/dump.sql
    sudo python3 -I /lab/genaishield/lab/guest/report.py $T/audit.log $T/model.log /lab/genaishield/lab/defender/secrets.json /lab/artex/data $T/dump.sql' >"$out"
  cat "$out"; echo "Written: lab/$out"
}

run() {
  # Each step is announced on its own line: the console reads these lines to show the progress.
  local result=0 head; head="$(git -C "$REPO" rev-parse --short HEAD)"
  trap 'stop >/dev/null 2>&1 || true' EXIT   # whatever fails, the machine does not stay on
  echo "== step reset";   reset
  if [ -f "$VM/prepared" ] && [ "$(cat "$VM/prepared")" = "$head" ]; then
    echo "== step prepare"; echo "Images already built from commit $head"
  else
    echo "== step prepare"; prepare
  fi
  echo "== step start";   start
  echo "== step probes";  probes || result=$?
  echo "== step stop";    stop
  trap - EXIT
  echo "== done $result"
  return $result
}

console() {
  # The pages are built once, and again when their sources change. The server itself needs Python only.
  local web="$LAB/console/web"
  if [ ! -f "$web/dist/index.html" ] \
     || [ -n "$(find "$web/src" "$web/index.html" "$web/package.json" -newer "$web/dist/index.html" -print -quit)" ]; then
    command -v npm >/dev/null || die "The console needs Node.js once, to build its pages"
    echo "Building the pages of the console"
    (cd "$web" && npm install --no-audit --no-fund --silent && npm run build --silent) \
      || die "The pages of the console did not build"
  fi
  exec python3 -I "$LAB/console/server.py" "$@"
}

reset() { stop; rm -f "$VM/campaign.qcow2" "$VM/closed" "$VM/vars.fd" "$VM/known_hosts"; echo "Campaign deleted"; }

case "${1:-}" in
  machine|isolation|prepare|start|models|key|attack|probes|report|stop|reset|run) "$1" ;;
  console) shift; console "$@" ;;
  practice) shift; exec python3 -I "$LAB/console/training.py" "$@" ;;
  *) sed -n '3,15p' "$0" >&2; exit 2 ;;
esac
