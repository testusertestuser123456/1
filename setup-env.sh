#!/usr/bin/env bash
# 検証環境: 最新のCowrie と、同じOS・同じSSH版の本物
#   Cowrie : SSH 2222  / Telnet 2223
#   本物   : SSH 22222 / Telnet 22223
# 使い方: bash setup-env.sh [up|check|logs|down]
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)/cowrie-env"
die() { echo "エラー: $*" >&2; exit 1; }
command -v docker >/dev/null 2>&1 || die "Dockerがありません。"
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 がありません。"
docker info >/dev/null 2>&1 || die "Dockerに接続できません。起動するか、sudo bash setup-env.sh で実行してください。"

make_files() {
  # Cowrieの公式の保存先(var/log/cowrie, var/lib/cowrie)をそのままPC側に置く
  mkdir -p "$DIR/real" "$DIR/var/log/cowrie" "$DIR/var/lib/cowrie/downloads" "$DIR/var/lib/cowrie/tty" "$DIR/var/run"
  # コンテナ内の利用者(uid 999)が書けるようにする。所有者が変わった後の再実行では何もしない
  chmod 777 "$DIR/var/log/cowrie" "$DIR/var/lib/cowrie" "$DIR/var/lib/cowrie/downloads" "$DIR/var/lib/cowrie/tty" "$DIR/var/run" 2>/dev/null || true
  cat > "$DIR/docker-compose.yml" <<'EOF'
name: cowrie-env
services:
  cowrie:
    image: cowrie/cowrie:latest
    environment:
      COWRIE_TELNET_ENABLED: "yes"        # Telnetは既定で無効のため。ほかは既定のまま
    # 公式イメージの起動コマンドと同じ。出力先だけを画面から var/log/cowrie/cowrie.log に変更
    command: ["/cowrie/cowrie-env/bin/twistd", "-n", "--umask=0022", "--pidfile=", "--logger", "cowrie.python.logfile.logger", "cowrie"]
    ports: ["127.0.0.1:2222:2222", "127.0.0.1:2223:2223"]
    volumes: ["./var:/cowrie/cowrie-git/var"]
    restart: unless-stopped
  real:
    build: { context: ./real, pull: true }
    hostname: svr04                       # Cowrieの既定のホスト名と同じ
    ports: ["127.0.0.1:22222:22", "127.0.0.1:22223:23"]
    restart: unless-stopped
EOF
  cat > "$DIR/real/Dockerfile" <<'EOF'
FROM debian:12
# Cowrieが名乗る 9.2p1-2+deb12u3 を、Debianの過去版置き場から入れる。取れないときは現在の9.2p1を使う
RUN set -e; V=1:9.2p1-2+deb12u3; L=/etc/apt/sources.list.d/snapshot.list; \
    echo 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20240702T000000Z/ bookworm-security main' > $L; \
    if apt-get update && apt-get install -y --allow-downgrades --no-install-recommends openssh-server=$V openssh-client=$V openssh-sftp-server=$V; \
    then rm $L; else rm $L; apt-get update; apt-get install -y --no-install-recommends openssh-server openssh-client; fi; \
    apt-get update; apt-get install -y --no-install-recommends inetutils-telnetd openbsd-inetd login procps
RUN mkdir -p /run/sshd && echo 'root:labpass-A1' | chpasswd && \
    printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/lab.conf && \
    echo '23 stream tcp nowait root /usr/sbin/telnetd telnetd' > /etc/inetd.conf
CMD ["sh","-c","/usr/sbin/inetd && exec /usr/sbin/sshd -D -e"]
EOF
}

banner() {                                # SSHのバナーを1行返す(最大60秒待つ)
  local i l
  for i in $(seq 60); do
    l=""
    if { exec 3<>"/dev/tcp/127.0.0.1/$1"; } 2>/dev/null; then IFS= read -r -t 3 l <&3 || true; exec 3>&-; fi
    case "$l" in SSH-*) printf '%s\n' "${l%$'\r'}"; return 0 ;; esac
    sleep 1
  done
  return 1
}
port_open() { if { exec 3<>"/dev/tcp/127.0.0.1/$1"; } 2>/dev/null; then exec 3>&-; echo OK; else echo NG; fi; }

check() {
  local a b
  a="$(banner 2222)"  || { docker compose logs --tail 20 cowrie; tail -n 20 var/log/cowrie/cowrie.log 2>/dev/null; die "Cowrieが応答しません。"; }
  b="$(banner 22222)" || { docker compose logs --tail 20 real; die "本物のSSHが応答しません。"; }
  echo "Cowrie  SSH 2222  : $a"
  echo "本物    SSH 22222 : $b"
  if [ "$a" = "$b" ]; then echo "  → SSHの版は完全に一致"; else echo "  → 一致していません(末尾の番号だけの違いなら、OpenSSHの版は同じ)"; fi
  echo "Telnet  2223: $(port_open 2223) / 22223: $(port_open 22223)"
  if [ -s var/log/cowrie/cowrie.json ]; then echo "ログ    $DIR/var/log/cowrie/cowrie.json ($(wc -l < var/log/cowrie/cowrie.json)行)"; else echo "ログ    まだありません(書き込めない場合もここで分かります)"; fi
}

case "${1:-up}" in
  up)
    make_files; cd "$DIR"
    docker compose pull cowrie
    docker compose up -d --build
    echo; check ;;
  check) cd "$DIR" 2>/dev/null || die "先に bash setup-env.sh を実行してください。"; check ;;
  logs)  cd "$DIR" 2>/dev/null || die "先に bash setup-env.sh を実行してください。"; tail -n 20 -f var/log/cowrie/cowrie.json ;;
  down)  cd "$DIR" 2>/dev/null || die "先に bash setup-env.sh を実行してください。"; docker compose down ;;
  *) echo "使い方: bash setup-env.sh [up|check|logs|down]" >&2; exit 2 ;;
esac
