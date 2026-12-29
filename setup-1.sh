#!/usr/bin/env bash
# Cowrie と本物の SSH/Telnet の差分検証環境を作って実行する。
#   bash setup.sh [all|up|scan|check|down] [検査ID ...]
# 作成先を変える場合: LAB_DIR=/path/to/dir bash setup.sh
set -euo pipefail
LAB_DIR="${LAB_DIR:-$PWD/cowrie-diff-lab}"
MODE="${1:-all}"; [ $# -gt 0 ] && shift
say() { printf '\n==> %s\n' "$*"; }
die() { printf '\nエラー: %s\n' "$*" >&2; exit 1; }

case "$MODE" in all|up|scan|check|down) ;; *) die "使い方: bash setup.sh [all|up|scan|check|down]";; esac
command -v docker >/dev/null 2>&1 || die "Docker がありません。Docker Desktop か Docker Engine を入れてください"
docker compose version >/dev/null 2>&1 || die "docker compose (v2) が使えません"
docker info >/dev/null 2>&1 || die "Docker に接続できません。Docker を起動するか、権限を確認してください"

write_files() {
mkdir -p "$LAB_DIR/reference" "$LAB_DIR/tester" "$LAB_DIR/results"
cat > "$LAB_DIR/docker-compose.yml" <<'__LAB_EOF__'
# ローカル検証専用。公開ポートはすべて 127.0.0.1 に限定している。
name: cowrie-diff-lab
services:
  cowrie:                       # 検証対象: Cowrie 最新リリース
    image: cowrie/cowrie:latest
    pull_policy: ${COWRIE_PULL:-always}   # 起動のたびに最新を取り直す
    environment:
      COWRIE_TELNET_ENABLED: "yes"   # Telnet は既定で無効
    ports:
      - "127.0.0.1:2222:2222"   # 偽 SSH
      - "127.0.0.1:2223:2223"   # 偽 Telnet
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]

  reference:                    # 対照: 本物の OpenSSH / telnetd / bash
    build: ./reference
    init: true
    ports:
      - "127.0.0.1:2224:22"     # 本物の SSH
      - "127.0.0.1:2225:23"     # 本物の Telnet

  check:                        # 差分の自動採取
    build: ./tester
    profiles: ["check"]
    depends_on: [cowrie, reference]
    volumes:
      - ./results:/results
__LAB_EOF__
cat > "$LAB_DIR/reference/Dockerfile" <<'__LAB_EOF__'
# Cowrie 3.1.14 が名乗る "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3" と同じ版を入れる。
# この版は現在の Debian の配布元にはないため、公式の過去保管庫 snapshot.debian.org から取る。
FROM debian:bookworm-slim
ARG OPENSSH_VERSION=1:9.2p1-2+deb12u3
ARG SNAPSHOT=20240910T000000Z
ENV DEBIAN_FRONTEND=noninteractive
RUN set -eux; \
    echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${SNAPSHOT} bookworm main" \
      > /etc/apt/sources.list.d/snapshot.list; \
    apt-get -o Acquire::Retries=5 update; \
    apt-get install -y --no-install-recommends --allow-downgrades \
      "openssh-server=${OPENSSH_VERSION}" "openssh-client=${OPENSSH_VERSION}" \
      "openssh-sftp-server=${OPENSSH_VERSION}" \
      inetutils-telnetd inetutils-inetd \
      bash busybox openssl procps iproute2 file perl python3-minimal gawk; \
    rm -rf /var/lib/apt/lists/*
RUN echo 'root:probe123' | chpasswd; mkdir -p /run/sshd; \
    printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/lab.conf; \
    echo '23 stream tcp nowait root /usr/sbin/telnetd telnetd' > /etc/lab-inetd.conf
COPY start.sh /start.sh
EXPOSE 22 23
CMD ["bash", "/start.sh"]
__LAB_EOF__
cat > "$LAB_DIR/reference/start.sh" <<'__LAB_EOF__'
#!/bin/bash
set -e
ssh-keygen -A >/dev/null
inetutils-inetd /etc/lab-inetd.conf
exec /usr/sbin/sshd -D -e
__LAB_EOF__
cat > "$LAB_DIR/tester/Dockerfile" <<'__LAB_EOF__'
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates python3-minimal libpython3-stdlib openssh-client sshpass nmap netcat-openbsd telnet \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY diffcheck.py scan.py probes.json ./
ENTRYPOINT ["python3"]
CMD ["/app/diffcheck.py"]
__LAB_EOF__
cat > "$LAB_DIR/tester/diffcheck.py" <<'__LAB_EOF__'
#!/usr/bin/env python3
"""Cowrie と実物の sshd/telnetd に同じ入力を送り、応答の差を並べる。
自分のローカル検証環境専用。接続先は環境変数で変えられる。"""
import json, os, re, socket, struct, subprocess, sys, time

E = os.environ.get
T = {
 "cowrie": dict(ssh=(E("COWRIE_HOST", "cowrie"), int(E("COWRIE_SSH", "2222"))),
                telnet=(E("COWRIE_HOST", "cowrie"), int(E("COWRIE_TELNET", "2223"))),
                user=E("COWRIE_USER", "root"), pw=E("COWRIE_PASS", "probe123")),
 "real": dict(ssh=(E("REAL_HOST", "reference"), int(E("REAL_SSH", "22"))),
              telnet=(E("REAL_HOST", "reference"), int(E("REAL_TELNET", "23"))),
              user=E("REAL_USER", "root"), pw=E("REAL_PASS", "probe123")),
}
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = E("OUT_DIR", "/results")

def ssh_exec(t, cmd):
    h, p = t["ssh"]
    a = ["sshpass", "-p", t["pw"], "ssh", "-F", "/dev/null", "-p", str(p),
         "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
         "-o", "LogLevel=ERROR", "-o", "PubkeyAuthentication=no",
         "-o", "ConnectTimeout=10", f"{t['user']}@{h}", cmd]
    try:
        r = subprocess.run(a, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=25)
        return r.stdout.decode("utf-8", "backslashreplace").replace("\r\n", "\n").rstrip("\n") + f"\n[exit {r.returncode}]"
    except subprocess.TimeoutExpired:
        return "[timeout]"

def recv_all(s, wait=3.0):
    b = b""; s.settimeout(wait)
    try:
        while True:
            d = s.recv(4096)
            if not d:
                return b + b"<EOF>"
            b += d
    except (socket.timeout, TimeoutError):
        return b
    except OSError as e:
        return b + f"<{type(e).__name__}>".encode()

def kexinit(pad=None, mod=8):
    """KEXINIT パケット。mod=13 なら RFC 4253 違反の長さになる。"""
    lists = ["curve25519-sha256", "ssh-ed25519,rsa-sha2-256", "aes128-ctr", "aes128-ctr",
             "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""]
    pl = b"\x14" + b"\0" * 16 + b"".join(struct.pack(">I", len(x)) + x.encode() for x in lists) + b"\0" + b"\0" * 4
    n = mod - (5 + len(pl)) % mod
    if n < 4: n += mod
    if mod != 8 and (5 + len(pl) + n) % 8 == 0: n += mod
    return struct.pack(">IB", len(pl) + n + 1, n) + pl + b"\0" * n

def raw(addr, *chunks, wait=3.0, first=True):
    s = socket.create_connection(addr, 10)
    b = recv_all(s, 1.0) if first else b""
    for c in chunks:
        try: s.sendall(c)
        except OSError: break
        time.sleep(.3)
    b2 = recv_all(s, wait); s.close()
    return b, b2

def show(b, n=300):
    return b[:n].decode("latin1").encode("unicode_escape").decode()

def server_kex(b):
    i = b.find(b"\n") + 1; p = b[i:]
    if len(p) < 6: return {}
    ln, pad = struct.unpack(">IB", p[:5]); body = p[5:4 + ln]
    if len(body) < 17 or body[0] != 20: return {}
    o = 17; r = {}
    for k in ["kex", "hostkey", "cipher_c2s", "cipher_s2c", "mac_c2s", "mac_s2c", "comp_c2s", "comp_s2c"]:
        n = struct.unpack(">I", body[o:o+4])[0]; r[k] = body[o+4:o+4+n].decode(); o += 4 + n
    pd = p[4 + ln - pad:4 + ln]
    r["padding"] = "all NUL" if not pd.strip(b"\0") else "random/non-NUL"
    return r

def proto(t):
    a = t["ssh"]; r = {}
    b, _ = raw(a, wait=.2)
    r["P01"] = show(b.split(b"\n")[0], 120)
    b, b2 = raw(a, b"SSH-2.0-OpenSSH_9.2p1\r\n"); k = server_kex(b + b2)
    for i, f in enumerate(["kex", "hostkey", "cipher_s2c", "mac_s2c", "comp_s2c", "padding"], 2):
        r[f"P{i:02d}"] = k.get(f, "(取得不可)")
    def after(x):
        # 正規の KEXINIT は中身を省略して読みやすくする
        i = x.find(b"\x14"); q = x
        try:
            if x[5] == 20:
                n = struct.unpack(">I", x[:4])[0]; q = b"[KEXINIT]" + x[4+n:]
        except IndexError: pass
        return show(q) or "(無応答・接続維持)"
    def tail(*c):
        b, b2 = raw(a, *c); full = b + b2; return after(full[full.find(b"\n")+1:])
    r["P08"] = tail(b"SSH-2.2-OpenSSH \r\n")
    r["P09"] = tail(b"GET / HTTP/1.0\r\n\r\n")
    r["P10"] = tail(b"SSH-1.5-OpenSSH\r\n")
    r["P11"] = tail(b"SSH-2.0-OpenSSH_9.2p1\r\n", kexinit(mod=13))
    r["P12"] = tail(b"SSH-2.0-OpenSSH_9.2p1\r\n", b"\xff\xff\xff\xff" + b"A" * 28)
    return r

IAC = 255
def tn_neg(b, s):
    """オプション交渉はすべて断る。文字データだけ返す。"""
    o = bytearray(); i = 0
    while i < len(b):
        if b[i] != IAC: o.append(b[i]); i += 1; continue
        if i + 1 >= len(b): break
        c = b[i+1]
        if c in (251, 252, 253, 254) and i + 2 < len(b):
            if c == 253: s.sendall(bytes([IAC, 252, b[i+2]]))
            if c == 252 and b[i+2] in (1, 3): s.sendall(bytes([IAC, 254, b[i+2]]))
            if c == 251 and b[i+2] not in (1, 3): s.sendall(bytes([IAC, 254, b[i+2]]))
            if c == 251 and b[i+2] in (1, 3): s.sendall(bytes([IAC, 253, b[i+2]]))
            i += 3
        elif c == 250:
            j = b.find(b"\xff\xf0", i); i = len(b) if j < 0 else j + 2
        else: i += 2
    return bytes(o)

class Telnet:
    def __init__(s, t):
        s.s = socket.create_connection(t["telnet"], 10); s.buf = b""
        s.until(rb"ogin: ?$"); s.s.sendall(t["user"].encode() + b"\r\0")
        s.until(rb"assword: ?$"); s.s.sendall(t["pw"].encode() + b"\r\0")
        s.until(rb"[#$] ?(\x1b\[[0-9;?]*[a-z])*$", 15)
    def until(s, pat, wait=10):
        end = time.time() + wait
        while time.time() < end:
            if re.search(pat, s.buf): r, s.buf = s.buf, b""; return r
            s.s.settimeout(max(.1, end - time.time()))
            try: d = s.s.recv(4096)
            except (socket.timeout, TimeoutError): break
            if not d: break
            s.buf += tn_neg(d, s.s)
        r, s.buf = s.buf, b""; raise TimeoutError(show(r))
    def run(s, cmd):
        s.s.sendall(cmd.encode() + b"; echo ZZ''END\r\0")
        r = s.until(rb"(?s)ZZEND\r*\n.*[#$] ?(\x1b\[[0-9;?]*[a-z])*$", 20)
        x = re.sub(rb"\x1b\[[0-9;?]*[a-zA-Z]", b"", r).decode("utf-8", "backslashreplace").replace("\r", "")
        x = x.split("ZZEND")[0]
        return x.split("echo ZZ''END\n", 1)[-1].rstrip("\n")

def telnet_cmd(t, cmd):
    try: c = Telnet(t); r = c.run(cmd); c.s.close(); return r
    except Exception as e: return f"[telnet error] {type(e).__name__}: {e}"

OPT = {0:"BINARY",1:"ECHO",3:"SGA",5:"STATUS",18:"LOGOUT",24:"TTYPE",31:"NAWS",32:"TSPEED",33:"LFLOW",34:"LINEMODE",35:"XDISPLOC",36:"OLD-ENVIRON",37:"AUTH",38:"ENCRYPT",39:"NEW-ENVIRON"}
def opts(b):
    v = {251:"WILL",252:"WONT",253:"DO",254:"DONT"}; o = []; i = 0
    while i < len(b) - 2:
        if b[i] == IAC and b[i+1] in v: o.append(f"{v[b[i+1]]} {OPT.get(b[i+2], b[i+2])}"); i += 3
        else: i += 1
    return ", ".join(o) or "(交渉なし)"

def telnet_proto(t):
    a = t["telnet"]; r = {}
    b, b2 = raw(a, wait=.5); r["T01"] = opts(b + b2)
    b, b2 = raw(a, b"\xff\xfb\x00\xff\xfb\x12"); r["T02"] = opts(b2)
    s = socket.create_connection(a, 10); s.settimeout(3); x = b""; e = time.time() + 8
    while time.time() < e and b"ogin:" not in x:
        try: d = s.recv(4096)
        except (socket.timeout, TimeoutError): break
        if not d: break
        x += tn_neg(d, s)
    s.close(); r["T03"] = show(x)
    return r

def verdict(p, c, r):
    if c == r: return "同じ"
    m = p.get("real")
    if not m: return "差あり"
    okc, okr = bool(re.search(m, c, re.S)), bool(re.search(m, r, re.S))
    if okr and not okc: return "**差あり**"
    if okr and okc: return "値だけ違う"
    return "要確認(実物も想定外)"

def wait_up():
    """起動直後の接続失敗を避けるため、4つの待受が開くまで最大60秒待つ。"""
    for k, t in T.items():
        for name in ("ssh", "telnet"):
            for _ in range(60):
                try: socket.create_connection(t[name], 2).close(); break
                except OSError: time.sleep(1)
            else: sys.exit(f"{k} の {name} {t[name]} に接続できません")

def run():
    wait_up()
    P = {p["id"]: p for p in json.load(open(os.path.join(HERE, "probes.json"), encoding="utf-8"))}
    pick = set(sys.argv[1:]); out = {k: {} for k in T}
    for k, t in T.items():
        print(f"[{k}] ssh={t['ssh']} telnet={t['telnet']}", file=sys.stderr)
        out[k].update(proto(t)); out[k].update(telnet_proto(t))
        for i, p in P.items():
            if (pick and i not in pick) or p["via"] == "proto": continue
            out[k][i] = (telnet_cmd if p["via"] == "telnet" else ssh_exec)(t, p["cmd"])
    rows = []
    for i, p in P.items():
        if pick and i not in pick: continue
        c, r = out["cowrie"].get(i, ""), out["real"].get(i, "")
        rows.append(dict(id=i, title=p["title"], cmd=p["cmd"], via=p["via"], why=p["why"],
                         verdict=verdict(p, c, r), cowrie=c, real=r))
    return rows

if __name__ == "__main__":
    rows = run(); os.makedirs(OUT, exist_ok=True)
    json.dump(rows, open(f"{OUT}/result.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    with open(f"{OUT}/report.md", "w", encoding="utf-8") as f:
        f.write("# Cowrie と実物の差分\n\n| ID | 項目 | 判定 |\n|---|---|---|\n")
        for r in rows: f.write(f"| {r['id']} | {r['title']} | {r['verdict']} |\n")
        for r in rows:
            f.write(f"\n## {r['id']} {r['title']}: {r['verdict'].strip('*')}\n\n~~~sh\n{r['cmd']}\n~~~\n\n{r['why']}\n\n"
                    f"実物:\n\n~~~text\n{r['real'][:1500]}\n~~~\n\nCowrie:\n\n~~~text\n{r['cowrie'][:1500]}\n~~~\n")
    for r in rows: print(f"{r['id']:4} {r['verdict'].strip('*'):10} {r['title']}")
__LAB_EOF__
cat > "$LAB_DIR/tester/scan.py" <<'__LAB_EOF__'
#!/usr/bin/env python3
"""ログインせずに外側から調べ、Cowrie らしさを点数にする。
接続先は diffcheck.py と同じ環境変数。自分の検証環境専用で、公開アドレスは拒否する。"""
import ipaddress, json, os, re, socket, subprocess, sys, time
import diffcheck as d

def guard():
    for t in d.T.values():
        ip = ipaddress.ip_address(socket.gethostbyname(t["ssh"][0]))
        if ip.is_global: sys.exit(f"{ip} は公開アドレスです。検証環境の中だけで使ってください")

SSH = ["ssh", "-F", "/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10"]
def ssh_info(t):
    h, p = t["ssh"]
    r = subprocess.run(SSH + ["-v", "-p", str(p), "-o", "PreferredAuthentications=none", f"root@{h}"],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30).stderr
    g = lambda x: (re.findall(x, r) or [""])[0]
    return g(r"server-sig-algs=<(.*?)>"), g(r"can continue: (\S+)")

def fail_time(t, n=3):
    """わざと間違えたパスワードで、拒否されるまでの秒数（中央値）。"""
    h, p = t["ssh"]; v = []
    for _ in range(n):
        a = time.time()
        subprocess.run(["sshpass", "-p", "123456"] + SSH + ["-p", str(p), "-o", "PubkeyAuthentication=no",
                       "-o", "NumberOfPasswordPrompts=1", f"root@{h}", "true"],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        v.append(time.time() - a)
    return sorted(v)[n // 2]

def nmap(t):
    h, a, b = t["ssh"][0], t["ssh"][1], t["telnet"][1]
    try:
        return subprocess.run(["nmap", "-Pn", "-sV", "--host-timeout", "150s", "-p", f"{a},{b}", "--script",
            "banner,ssh2-enum-algos,ssh-hostkey,ssh-auth-methods", h], capture_output=True, text=True, timeout=180).stdout
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        return f"nmap 失敗: {type(e).__name__}"

def ver(b):
    m = re.search(r"OpenSSH_(\d+)\.(\d+)", b); return (int(m[1]), int(m[2])) if m else (0, 0)

# (ID, 点, 見る点, 判定, 表示する値, 理由)
RULES = [
 ("S01", 3, "名乗る版にない鍵交換方式", lambda x: (0, 0) < ver(x["P01"]) < (9, 9) and "mlkem768" in x["P02"], "P02",
  "mlkem768x25519 は OpenSSH 9.9 で入った方式。古い版を名乗るなら矛盾"),
 ("S02", 3, "RSA が ssh-rsa だけ", lambda x: "ssh-rsa" in x["P03"].split(",") and "rsa-sha2" not in x["P03"], "P03",
  "OpenSSH は 7.2 から rsa-sha2 に対応し、8.8 から ssh-rsa を既定で無効にした"),
 ("S03", 2, "古い暗号があり chacha20 がない", lambda x: re.search("cast128|3des", x["P04"]) and "chacha20" not in x["P04"], "P04",
  "Cowrie の既定の暗号一覧は現在の OpenSSH の既定と違う"),
 ("S04", 2, "hmac-md5 があり umac と etm がない", lambda x: "hmac-md5" in x["P05"] and not re.search("umac|etm", x["P05"]), "P05",
  "Cowrie の既定の MAC 一覧は現在の OpenSSH の既定と違う"),
 ("S05", 3, "版 2.2 を名乗ると切断する", lambda x: "major versions differ" in x["P08"], "P08", "OpenSSH は主番号が 2 なら続行する"),
 ("S06", 3, "エラー文の行末が LF だけ", lambda x: re.search(r"string\.\\n", x["P09"]), "P09", "OpenSSH は CR LF で返す"),
 ("S07", 3, "bad packet mod という文言", lambda x: "bad packet mod" in x["P11"], "P11", "通信部品の Twisted Conch に特有の文言"),
 ("S08", 1, "署名方式の一覧に ssh-rsa がある", lambda x: "ssh-rsa" in x["sig"].split(","), "sig", "OpenSSH 8.8 以降の既定では出ない"),
 ("S09", 2, "Telnet の最初の要求が NAWS だけ", lambda x: x["T01"] == "DO NAWS", "T01", "本物の telnetd は端末種別なども尋ねる"),
 ("S10", 1, "Telnet のログイン前にホスト名がない", lambda x: x["T03"].strip() == "login:", "T03", "多くの Linux は「ホスト名 login:」と出す"),
]

def main():
    guard(); d.wait_up(); X = {}; N = {}
    for k, t in d.T.items():
        print(f"[{k}] スキャン中 ...", file=sys.stderr, flush=True)
        x = d.proto(t); x.update(d.telnet_proto(t)); x["sig"], x["auth"] = ssh_info(t)
        x["fail"] = f"{fail_time(t):.1f} 秒"; X[k] = x; N[k] = nmap(t)
    tot = sum(r[1] for r in RULES); out = ["# スキャン結果（ログインなし）\n"]; res = {}
    for k in X:
        hit = [r for r in RULES if r[3](X[k])]; s = sum(r[1] for r in hit); pc = round(100 * s / tot)
        v = "Cowrie の可能性が高い" if pc >= 60 else "要確認" if pc >= 20 else "Cowrie の特徴はほぼない"
        res[k] = dict(score=s, max=tot, percent=pc, verdict=v, hits=[r[0] for r in hit], data=X[k])
        line = f"{k}: {s}/{tot} 点 ({pc}%) {v}"; print(line); out.append(f"- {line}")
    out.append("\n| ID | 点 | 見る点 | cowrie | real |\n|---|---|---|---|---|")
    m = lambda k, r: "**該当**" if r[3](X[k]) else "なし"
    for r in RULES:
        out.append(f"| {r[0]} | {r[1]} | {r[2]} | {m('cowrie', r)} | {m('real', r)} |")
        print(f"  {r[0]} {'該当' if r[3](X['cowrie']) else 'なし':3} / {'該当' if r[3](X['real']) else 'なし':3} {r[2]}")
    print("  (左: cowrie / 右: real)")
    print(f"  参考: 認証失敗までの時間 cowrie {X['cowrie']['fail']} / real {X['real']['fail']}")
    out.append("\n## 実際の応答と理由\n")
    for r in RULES:
        out.append(f"### {r[0]} {r[2]}\n\n理由: {r[5]}\n\n~~~text\ncowrie: {X['cowrie'][r[4]]}\nreal:   {X['real'][r[4]]}\n~~~\n")
    out.append("### 参考（点数に入れない）\n\n~~~text\n" + "\n".join(
        f"{n}: cowrie={X['cowrie'][i]} / real={X['real'][i]}" for n, i in
        [("バナー", "P01"), ("認証方式", "auth"), ("認証失敗までの時間", "fail"), ("圧縮方式", "P06"), ("詰め物", "P07")]) + "\n~~~\n")
    for k in N: out.append(f"## nmap の出力: {k}\n\n~~~text\n{N[k].strip()}\n~~~\n")
    os.makedirs(d.OUT, exist_ok=True)
    open(f"{d.OUT}/scan.md", "w", encoding="utf-8").write("\n".join(out))
    json.dump(res, open(f"{d.OUT}/scan.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)

if __name__ == "__main__": main()
__LAB_EOF__
cat > "$LAB_DIR/tester/probes.json" <<'__LAB_EOF__'
[
 {
  "id": "A01",
  "group": "A 矛盾を突く（比較相手がなくても分かる）",
  "via": "ssh",
  "title": "名乗るSSHの版と中のSSHの版",
  "cmd": "ssh -V 2>&1",
  "real": "^OpenSSH_9\\.",
  "why": "バナーは9.2p1なのに `ssh -V` は7.9p1と答える。バナーは [ssh] version、`ssh -V` は [shell] ssh_version という別々の設定値から出ている。"
 },
 {
  "id": "A02",
  "group": "A 矛盾を突く（比較相手がなくても分かる）",
  "via": "ssh",
  "title": "BusyBoxの版",
  "cmd": "busybox | head -1",
  "real": "^BusyBox v1\\.3",
  "why": "Debian 12を名乗るのに、BusyBoxは2012年頃の1.20.2と表示する。commands/busybox.py に固定文字列で書かれている。`head -1` も効かず全文が出る。"
 },
 {
  "id": "A03",
  "group": "A 矛盾を突く（比較相手がなくても分かる）",
  "via": "ssh",
  "title": "同じファイルの大きさが食い違う",
  "cmd": "ls -lL /bin/ls; wc -c < /bin/ls",
  "real": "root (\\d+) .*\\n\\1\\n",
  "why": "`ls` は偽ファイルシステムに登録されたサイズ（151344）、`wc` は実際に入っている短い代用データ（336バイト）を数える。本物は必ず一致する。"
 },
 {
  "id": "A04",
  "group": "A 矛盾を突く（比較相手がなくても分かる）",
  "via": "ssh",
  "title": "置いたはずのプログラムが無言で成功",
  "cmd": "cp /bin/echo /tmp/e1; /tmp/e1 hi",
  "real": "^hi",
  "why": "Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。"
 },
 {
  "id": "A05",
  "group": "A 矛盾を突く（比較相手がなくても分かる）",
  "via": "ssh",
  "title": "別の接続からファイルが見えるか (1) 書く",
  "cmd": "echo ok > /tmp/persist_t; cat /tmp/persist_t",
  "real": "^ok",
  "why": "準備。直後に読むのは両方とも成功する。"
 },
 {
  "id": "A06",
  "group": "A 矛盾を突く（比較相手がなくても分かる）",
  "via": "ssh",
  "title": "別の接続からファイルが見えるか (2) 読む",
  "cmd": "cat /tmp/persist_t",
  "real": "^ok",
  "why": "Cowrieの偽ファイルシステムは接続ごとに独立しており、切断すると書き込みが消える。A05の後に、別の接続で実行する。"
 },
 {
  "id": "B01",
  "group": "B 計算・読み取り（出力が空になる）",
  "via": "ssh",
  "title": "連番",
  "cmd": "seq 3",
  "real": "^1\n2\n3",
  "why": "Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。"
 },
 {
  "id": "B02",
  "group": "B 計算・読み取り（出力が空になる）",
  "via": "ssh",
  "title": "ハッシュ",
  "cmd": "echo test | md5sum",
  "real": "^d8e8fca2dc0f896fd7cb4cb0031ba249",
  "why": "Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。"
 },
 {
  "id": "B03",
  "group": "B 計算・読み取り（出力が空になる）",
  "via": "ssh",
  "title": "Python",
  "cmd": "python3 -c 'print(6*7)'",
  "real": "^42",
  "why": "Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。"
 },
 {
  "id": "B04",
  "group": "B 計算・読み取り（出力が空になる）",
  "via": "ssh",
  "title": "awk",
  "cmd": "awk 'BEGIN{print 6*7}'",
  "real": "^42",
  "why": "Cowrieのawkは独自の簡易実装（commands/awk.py）で、`BEGIN` の処理がない。"
 },
 {
  "id": "B05",
  "group": "B 計算・読み取り（出力が空になる）",
  "via": "ssh",
  "title": "Perl",
  "cmd": "perl -e 'print 6*7'",
  "real": "^42",
  "why": "Cowrieのperlは見せかけの実装（commands/perl.py）で、`-e` のプログラムを実行しない。"
 },
 {
  "id": "B06",
  "group": "B 計算・読み取り（出力が空になる）",
  "via": "ssh",
  "title": "ELFの先頭4バイト",
  "cmd": "head -c 4 /bin/ls | od -An -c",
  "real": "177\\s+E\\s+L\\s+F",
  "why": "Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。"
 },
 {
  "id": "B07",
  "group": "B 計算・読み取り（出力が空になる）",
  "via": "ssh",
  "title": "自分自身の実行ファイル",
  "cmd": "head -c 4 /proc/self/exe | od -An -c",
  "real": "177\\s+E\\s+L\\s+F",
  "why": "Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。"
 },
 {
  "id": "B08",
  "group": "B 計算・読み取り（出力が空になる）",
  "via": "ssh",
  "title": "引数の分割",
  "cmd": "echo a b c | xargs -n1 echo",
  "real": "^a\nb\nc",
  "why": "Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。"
 },
 {
  "id": "B09",
  "group": "B 計算・読み取り（出力が空になる）",
  "via": "ssh",
  "title": "ファイル情報",
  "cmd": "stat -c %s /etc/passwd",
  "real": "^\\d+",
  "why": "Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。"
 },
 {
  "id": "C01",
  "group": "C Bashの構文",
  "via": "ssh",
  "title": "連番展開",
  "cmd": "echo {1..5}",
  "real": "^1 2 3 4 5",
  "why": "CowrieのシェルはBashそのものではなく、Pythonで書いた構文解析器。この書き方に対応していない。"
 },
 {
  "id": "C02",
  "group": "C Bashの構文",
  "via": "ssh",
  "title": "配列",
  "cmd": "a=(x y z); echo ${a[1]} ${#a[@]}",
  "real": "^y 3",
  "why": "CowrieのシェルはBashそのものではなく、Pythonで書いた構文解析器。この書き方に対応していない。"
 },
 {
  "id": "C03",
  "group": "C Bashの構文",
  "via": "ssh",
  "title": "文字列置換",
  "cmd": "x=hello; echo ${x/l/L} ${x^^} ${x:1:3}",
  "real": "^heLlo HELLO ell",
  "why": "CowrieのシェルはBashそのものではなく、Pythonで書いた構文解析器。この書き方に対応していない。"
 },
 {
  "id": "C04",
  "group": "C Bashの構文",
  "via": "ssh",
  "title": "拡張テスト",
  "cmd": "[[ abc =~ ^a ]] && echo yes",
  "real": "^yes",
  "why": "CowrieのシェルはBashそのものではなく、Pythonで書いた構文解析器。この書き方に対応していない。"
 },
 {
  "id": "C05",
  "group": "C Bashの構文",
  "via": "ssh",
  "title": "プロセス置換",
  "cmd": "cat <(echo hi)",
  "real": "^hi",
  "why": "CowrieのシェルはBashそのものではなく、Pythonで書いた構文解析器。この書き方に対応していない。"
 },
 {
  "id": "C06",
  "group": "C Bashの構文",
  "via": "ssh",
  "title": "計算コマンド",
  "cmd": "((x=5)); echo $x",
  "real": "^5",
  "why": "CowrieのシェルはBashそのものではなく、Pythonで書いた構文解析器。この書き方に対応していない。"
 },
 {
  "id": "C07",
  "group": "C Bashの構文",
  "via": "ssh",
  "title": "パイプの終了値",
  "cmd": "false | true; echo ${PIPESTATUS[@]}",
  "real": "^1 0",
  "why": "CowrieのシェルはBashそのものではなく、Pythonで書いた構文解析器。この書き方に対応していない。"
 },
 {
  "id": "C08",
  "group": "C Bashの構文",
  "via": "ssh",
  "title": "Bash専用の変数",
  "cmd": "echo \"[$BASH_VERSION]\"; echo \"[$RANDOM]\"",
  "real": "^\\[5\\.\\d.*\\]\\n\\[\\d+\\]",
  "why": "Bashが自動で用意する特殊変数を、Cowrieは設定していないため空になる。"
 },
 {
  "id": "D01",
  "group": "D Bashの組み込みコマンド",
  "via": "ssh",
  "title": "種類の確認",
  "cmd": "type cd",
  "real": "shell builtin",
  "why": "Bashの組み込みコマンドだが、Cowrieには実装がないため外部コマンドとして探し、見つからない。"
 },
 {
  "id": "D02",
  "group": "D Bashの組み込みコマンド",
  "via": "ssh",
  "title": "式の評価",
  "cmd": "eval 'echo ev'",
  "real": "^ev",
  "why": "Bashの組み込みコマンドだが、Cowrieには実装がないため外部コマンドとして探し、見つからない。"
 },
 {
  "id": "D03",
  "group": "D Bashの組み込みコマンド",
  "via": "ssh",
  "title": "終了時処理",
  "cmd": "trap 'echo bye' EXIT; echo hi",
  "real": "hi\nbye",
  "why": "Bashの組み込みコマンドだが、Cowrieには実装がないため外部コマンドとして探し、見つからない。"
 },
 {
  "id": "D04",
  "group": "D Bashの組み込みコマンド",
  "via": "ssh",
  "title": "変数の宣言",
  "cmd": "declare -p HOME",
  "real": "^declare -x HOME",
  "why": "Bashの組み込みコマンドだが、Cowrieには実装がないため外部コマンドとして探し、見つからない。"
 },
 {
  "id": "D05",
  "group": "D Bashの組み込みコマンド",
  "via": "ssh",
  "title": "整数計算",
  "cmd": "let x=3+4; echo $x",
  "real": "^7",
  "why": "Bashの組み込みコマンドだが、Cowrieには実装がないため外部コマンドとして探し、見つからない。"
 },
 {
  "id": "D06",
  "group": "D Bashの組み込みコマンド",
  "via": "ssh",
  "title": "権限マスク",
  "cmd": "umask",
  "real": "^0022",
  "why": "Cowrieでは `umask` が「何もしないコマンド」として登録されている（commands/base.py の Command_nop）。"
 },
 {
  "id": "E01",
  "group": "E システム情報・時間",
  "via": "ssh",
  "title": "乱数UUID",
  "cmd": "cat /proc/sys/kernel/random/uuid",
  "real": "^[0-9a-f]{8}-",
  "why": "カーネルが読み取りのたびに作るファイル。偽ファイルシステムに登録がない。"
 },
 {
  "id": "E02",
  "group": "E システム情報・時間",
  "via": "ssh",
  "title": "開いているファイル",
  "cmd": "ls /proc/self/fd",
  "real": "^0\\n1\\n2",
  "why": "本物のプロセスなら標準入出力の0〜2が必ずある。Cowrieには実プロセスがない。"
 },
 {
  "id": "E03",
  "group": "E システム情報・時間",
  "via": "ssh",
  "title": "ページサイズ",
  "cmd": "getconf PAGE_SIZE",
  "real": "^(4096|16384|65536)",
  "why": "引数に関係なく `32` と返す。data/txtcmds/usr/bin/getconf の中身が固定で `32`。"
 },
 {
  "id": "E04",
  "group": "E システム情報・時間",
  "via": "ssh",
  "title": "制限時間付き実行",
  "cmd": "timeout 1 sleep 5; echo $?",
  "real": "^124",
  "why": "本物は1秒で打ち切って124を返す。Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。"
 },
 {
  "id": "E05",
  "group": "E システム情報・時間",
  "via": "ssh",
  "title": "指定時刻の表示",
  "cmd": "date -u -d @0",
  "real": "1970",
  "why": "`-d` の指定を無視して現在時刻を表示する。"
 },
 {
  "id": "E06",
  "group": "E システム情報・時間",
  "via": "ssh",
  "title": "小数秒のsleep",
  "cmd": "sleep 0.1; echo $?",
  "real": "^0",
  "why": "GNU sleepは小数を受け付けるが、Cowrieの実装は拒否する。"
 },
 {
  "id": "E07",
  "group": "E システム情報・時間",
  "via": "ssh",
  "title": "opensslの有無",
  "cmd": "openssl passwd -1 -salt ab test",
  "real": "^\\$1\\$ab\\$",
  "why": "Cowrieのコマンド一覧にも偽ファイルシステムにも存在しない。対照側には検証用に導入済みなので、単独では弱い手がかり。 実際の攻撃者も判別に使っていた（SANS ISC 30604）。"
 },
 {
  "id": "E08",
  "group": "E システム情報・時間",
  "via": "ssh",
  "title": "ipコマンドの有無",
  "cmd": "ip addr | head -1",
  "real": "LOOPBACK",
  "why": "Cowrieのコマンド一覧にも偽ファイルシステムにも存在しない。対照側には検証用に導入済みなので、単独では弱い手がかり。"
 },
 {
  "id": "Z01",
  "group": "Z 以前は差が出たが、最新版では差が出ない（対照用）",
  "via": "ssh",
  "title": "算術展開",
  "cmd": "echo $((712*177+50))",
  "real": "^126074",
  "why": "3.1.4では差が出たが、3.1.5で修正された。古いCowrieの検出にだけ使える。"
 },
 {
  "id": "Z02",
  "group": "Z 以前は差が出たが、最新版では差が出ない（対照用）",
  "via": "ssh",
  "title": "プロセス番号",
  "cmd": "echo $$",
  "real": "^\\d+",
  "why": "3.1.4では差が出たが、3.1.5で修正された。古いCowrieの検出にだけ使える。 値は毎回変わる。"
 },
 {
  "id": "Z03",
  "group": "Z 以前は差が出たが、最新版では差が出ない（対照用）",
  "via": "ssh",
  "title": "位置引数",
  "cmd": "set -- a b; echo \"$#|$1|$2\"",
  "real": "^2\\|a\\|b",
  "why": "3.1.4では差が出たが、3.1.5で修正された。古いCowrieの検出にだけ使える。"
 },
 {
  "id": "P01",
  "group": "P SSHの通信（ログイン不要）",
  "via": "proto",
  "title": "バナー",
  "cmd": "nc -w 3 HOST PORT </dev/null",
  "real": "^SSH-2\\.0-OpenSSH_9",
  "why": "設定値をそのまま表示しているだけなので、ここは一致しうる。見るべきはP02以降との整合性。"
 },
 {
  "id": "P02",
  "group": "P SSHの通信（ログイン不要）",
  "via": "proto",
  "title": "鍵交換方式",
  "cmd": "nmap -sV -p PORT --script ssh2-enum-algos HOST",
  "real": "^(?!.*mlkem768)",
  "why": "Cowrieは `mlkem768x25519-sha256` を出す。OpenSSHがこれに対応したのは9.9で、9.2p1を名乗るサーバーからは出ないはず。通信部分が実際にはTwisted Conch 26.10.0だから。"
 },
 {
  "id": "P03",
  "group": "P SSHの通信（ログイン不要）",
  "via": "proto",
  "title": "ホスト鍵の署名方式",
  "cmd": "（P02と同じ出力）",
  "real": "rsa-sha2-512",
  "why": "CowrieはRSAを `ssh-rsa`（SHA-1）だけで出す。OpenSSHは8.8以降、これを既定で無効にし、`rsa-sha2-512/256` を出す。"
 },
 {
  "id": "P04",
  "group": "P SSHの通信（ログイン不要）",
  "via": "proto",
  "title": "暗号方式",
  "cmd": "（P02と同じ出力）",
  "real": "chacha20-poly1305",
  "why": "Cowrieには `chacha20-poly1305` がなく、代わりに `3des-cbc` や `cast128-cbc` がある。[ssh] ciphers の既定値。"
 },
 {
  "id": "P05",
  "group": "P SSHの通信（ログイン不要）",
  "via": "proto",
  "title": "MAC方式",
  "cmd": "（P02と同じ出力）",
  "real": "umac-|etm@",
  "why": "OpenSSH既定の `umac-*` や `*-etm` がなく、`hmac-md5` がある。[ssh] macs の既定値。"
 },
 {
  "id": "P06",
  "group": "P SSHの通信（ログイン不要）",
  "via": "proto",
  "title": "圧縮方式",
  "cmd": "（P02と同じ出力）",
  "real": "^none,",
  "why": "OpenSSHは `none` を先頭に出す。Cowrieは `zlib` を優先し、旧来の `zlib` も出す。"
 },
 {
  "id": "P07",
  "group": "P SSHの通信（ログイン不要）",
  "via": "proto",
  "title": "KEXINITの詰め物",
  "cmd": "（diffcheck.py が測定）",
  "real": "NUL",
  "why": "過去は乱数で見分けられたが、修正済みで現在は同じ。"
 },
 {
  "id": "P08",
  "group": "P SSHの通信（ログイン不要）",
  "via": "proto",
  "title": "プロトコル版2.2を送る",
  "cmd": "printf 'SSH-2.2-OpenSSH \\r\\n' | nc -w 3 HOST PORT",
  "real": "KEXINIT",
  "why": "OpenSSHは主番号が2なら続行する。Cowrieは切断する。2018年の論文の「bad version 2.2」とは文言が変わったが、切断する点は今も同じ。"
 },
 {
  "id": "P09",
  "group": "P SSHの通信（ログイン不要）",
  "via": "proto",
  "title": "SSH以外の文字列を送る",
  "cmd": "(sleep 1; printf 'GET / HTTP/1.0\\r\\n\\r\\n'; sleep 1) | nc -w 3 HOST PORT | od -c | tail -3",
  "real": "string\\.\\\\r\\\\n",
  "why": "文言は同じだが、OpenSSHの行末は `\\r\\n`、Cowrieは `\\n`。ssh/transport.py に `\\n` で書かれている。"
 },
 {
  "id": "P10",
  "group": "P SSHの通信（ログイン不要）",
  "via": "proto",
  "title": "プロトコル版1.5を送る",
  "cmd": "(sleep 1; printf 'SSH-1.5-x\\r\\n'; sleep 1) | nc -w 3 HOST PORT | od -c | tail -3",
  "real": "differ\\.\\\\r\\\\n",
  "why": "P09と同じく行末が違う。"
 },
 {
  "id": "P11",
  "group": "P SSHの通信（ログイン不要）",
  "via": "proto",
  "title": "規格外の長さのパケット",
  "cmd": "（diffcheck.py が送信）",
  "real": "^(?!.*bad packet mod)",
  "why": "Cowrieは「bad packet mod」という詳しい理由を返す。これはTwisted Conch特有の文言。"
 },
 {
  "id": "P12",
  "group": "P SSHの通信（ログイン不要）",
  "via": "proto",
  "title": "巨大なパケット長",
  "cmd": "（diffcheck.py が送信）",
  "real": "",
  "why": "最新版では差が出なかった項目。"
 },
 {
  "id": "T01",
  "group": "T Telnet",
  "via": "proto",
  "title": "最初の交渉",
  "cmd": "nc -w 3 HOST PORT </dev/null | od -An -tx1",
  "real": "TTYPE",
  "why": "inetutilsのtelnetdは端末種別などを次々に尋ねる。Cowrieは画面サイズ（NAWS）だけ。"
 },
 {
  "id": "T02",
  "group": "T Telnet",
  "via": "proto",
  "title": "BINARYを提案する",
  "cmd": "printf '\\377\\373\\000\\377\\373\\022' | nc -w 3 HOST PORT | od -An -tx1",
  "real": "DO BINARY",
  "why": "本物は受け入れ、Cowrieは断る。2018年の論文が最も有効とした検査を応用したもの。"
 },
 {
  "id": "T03",
  "group": "T Telnet",
  "via": "proto",
  "title": "ログイン前の表示",
  "cmd": "telnet HOST PORT",
  "real": "\\w+ login: ?$",
  "why": "本物はホスト名付きの `名前 login:`。Cowrieは `login:` だけ。"
 },
 {
  "id": "T04",
  "group": "T Telnet",
  "via": "telnet",
  "title": "ログイン後の端末名",
  "cmd": "tty",
  "real": "/dev/pts/\\d+",
  "why": "Telnetなら仮想端末が割り当てられ、名前が必ずある。Cowrieは空。"
 },
 {
  "id": "T05",
  "group": "T Telnet",
  "via": "telnet",
  "title": "端末の種類",
  "cmd": "echo \"[$TERM]\"",
  "real": "\\[\\w+\\]",
  "why": "本物はTelnetの交渉で決まった値が入る。Cowrieは空。"
 },
 {
  "id": "T06",
  "group": "T Telnet",
  "via": "telnet",
  "title": "端末サイズ",
  "cmd": "stty size",
  "real": "^\\d+ \\d+",
  "why": "本物は行数と桁数を返す。Cowrieの `stty` は中身が空の固定ファイル（data/txtcmds/bin/stty が0バイト）。"
 }
]
__LAB_EOF__
cat > "$LAB_DIR/README.md" <<'__LAB_EOF__'
# Cowrie 差分検証キット

最新のCowrieと、Cowrieが名乗るものと同じ版の本物のSSH、本物のTelnetを並べて動かし、同じ入力への応答を比べます。

## 使い方

```sh
bash setup.sh          # フォルダ作成、最新版の取得、起動、スキャン、コマンド比較まで全部
bash setup.sh scan     # ログインなしのスキャン判定だけ
bash setup.sh check    # ログイン後のコマンド比較だけ
bash setup.sh check A01 B02   # 一部だけ
bash setup.sh down     # 停止と削除（結果は残る）
```

結果は `cowrie-diff-lab/results/` に出ます。

| ファイル | 内容 |
|---|---|
| `scan.md` | ログインなしの判定。点数、応答の比較、nmapの出力 |
| `report.md` | ログイン後のコマンド比較 |
| `scan.json` `result.json` | 同じ内容の機械処理用 |

## スキャンの点数

10項目、合計23点です。60%以上で「可能性が高い」、20%以上で「要確認」とします。境目は目安として私が決めた値です。既定設定のCowrie 3.1.14を元に作った項目なので、設定を変えたCowrieや将来の版では点数が下がります。測定では、Cowrieが23点、本物が0点でした。

## 接続先

| | SSH | Telnet | ログイン |
|---|---|---|---|
| Cowrie | 127.0.0.1:2222 | 127.0.0.1:2223 | root / probe123 |
| 本物 | 127.0.0.1:2224 | 127.0.0.1:2225 | root / probe123 |

手で試す例（鍵の記録を残さない指定付き）:

```sh
ssh -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@127.0.0.1
ssh -p 2224 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@127.0.0.1
```

## 本当に最新か確かめる

```sh
docker compose pull cowrie
docker compose exec cowrie /cowrie/cowrie-env/bin/python3 -c "from cowrie._version import version; print(version)"
curl -s https://pypi.org/pypi/cowrie/json | python3 -c "import json,sys; print(json.load(sys.stdin)['info']['version'])"
```

2つの版が同じなら最新です。2026年12月30日時点の最新は3.1.14でした。公式の設定では、`latest` は最新のリリースに付きます。

## 版のそろえ方

| 部品 | Cowrie 3.1.14 が名乗る版 | 対照側 | 一致 |
|---|---|---|---|
| SSH | OpenSSH 9.2p1 Debian-2+deb12u3 | 同じ版を過去保管庫から導入 | 完全一致 |
| OS | Debian 12.5 | Debian 12の現行版 | 系列のみ一致 |
| シェル | bash（版は表示しない） | Debian 12のbash 5.2系 | 比較できる版がない |
| Telnet | 版を名乗らない | GNU inetutils telnetd | 推定 |
| カーネル | 6.1.0-21-amd64 | 手元のDockerのもの | そろえられない |

Telnetにinetutilsを選んだのは、Cowrieの設定にinetutils telnetdの脆弱性（CVE-2026-24061）を模す項目があり、Debian 12の標準的なtelnetdでもあるためです。

コンテナはホストのカーネルを共有するので、`uname` や `/proc/version` の差は検査に入れていません。

## 測定条件

以下の「結果」は、Cowrie 3.1.14を実際に動かして得たものです。測定時の対照はUbuntu 24.04（OpenSSH 9.6p1、bash 5.2.21、inetutils telnetd）です。Debian 12の対照イメージは、作成環境からDocker Hubに接続できず、未実行です。手元で `check` を実行した結果を正としてください。

58項目のうち、51項目で差が出ました。

## コマンド集

SSHの項目は、両方にログインして同じ行を実行します。`HOST` と `PORT` は接続先に置き換えます。

### A 矛盾を突く（比較相手がなくても分かる）

**A01 名乗るSSHの版と中のSSHの版**（差あり）

```sh
ssh -V 2>&1
```

本物:

```text
OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024
[exit 0]
```

Cowrie:

```text
OpenSSH_7.9p1, OpenSSL 1.1.1a  20 Nov 2018
[exit 0]
```

理由: バナーは9.2p1なのに `ssh -V` は7.9p1と答える。バナーは [ssh] version、`ssh -V` は [shell] ssh_version という別々の設定値から出ている。

**A02 BusyBoxの版**（差あり）

```sh
busybox | head -1
```

本物:

```text
BusyBox v1.36.1 (Ubuntu 1:1.36.1-6ubuntu3.1) multi-call binary.
[exit 0]
```

Cowrie:

```text
BusyBox v1.20.2 (Debian 1:1.20.0-7) multi-call binary.
Copyright (C) 1998-2011 Erik Andersen, Rob Landley, Denys Vlasenko
and others. Licensed under GPLv2.
See source distribution for full notice.

Usage: busybox [function] [arguments]...
   or: busybox --list …(略)
```

理由: Debian 12を名乗るのに、BusyBoxは2012年頃の1.20.2と表示する。commands/busybox.py に固定文字列で書かれている。`head -1` も効かず全文が出る。

**A03 同じファイルの大きさが食い違う**（差あり）

```sh
ls -lL /bin/ls; wc -c < /bin/ls
```

本物:

```text
-rwxr-xr-x 1 root root 142312 Aug 26 00:09 /bin/ls
142312
[exit 0]
```

Cowrie:

```text
-rwxr-xr-x 1 root root 151344 2022-09-21 00:27 /bin/ls
336
[exit 0]
```

理由: `ls` は偽ファイルシステムに登録されたサイズ（151344）、`wc` は実際に入っている短い代用データ（336バイト）を数える。本物は必ず一致する。

**A04 置いたはずのプログラムが無言で成功**（差あり）

```sh
cp /bin/echo /tmp/e1; /tmp/e1 hi
```

本物:

```text
hi
[exit 0]
```

Cowrie:

```text

[exit 0]
```

理由: Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。

**A05 別の接続からファイルが見えるか (1) 書く**（同じ）

```sh
echo ok > /tmp/persist_t; cat /tmp/persist_t
```

本物:

```text
ok
[exit 0]
```

Cowrie:

```text
ok
[exit 0]
```

理由: 準備。直後に読むのは両方とも成功する。

**A06 別の接続からファイルが見えるか (2) 読む**（差あり）

```sh
cat /tmp/persist_t
```

本物:

```text
ok
[exit 0]
```

Cowrie:

```text
cat: /tmp/persist_t: No such file or directory
[exit 1]
```

理由: Cowrieの偽ファイルシステムは接続ごとに独立しており、切断すると書き込みが消える。A05の後に、別の接続で実行する。

### B 計算・読み取り（出力が空になる）

**B01 連番**（差あり）

```sh
seq 3
```

本物:

```text
1
2
3
[exit 0]
```

Cowrie:

```text

[exit 0]
```

理由: Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。

**B02 ハッシュ**（差あり）

```sh
echo test | md5sum
```

本物:

```text
d8e8fca2dc0f896fd7cb4cb0031ba249  -
[exit 0]
```

Cowrie:

```text

[exit 0]
```

理由: Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。

**B03 Python**（差あり）

```sh
python3 -c 'print(6*7)'
```

本物:

```text
42
[exit 0]
```

Cowrie:

```text

[exit 0]
```

理由: Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。

**B04 awk**（差あり）

```sh
awk 'BEGIN{print 6*7}'
```

本物:

```text
42
[exit 0]
```

Cowrie:

```text

[exit 0]
```

理由: Cowrieのawkは独自の簡易実装（commands/awk.py）で、`BEGIN` の処理がない。

**B05 Perl**（差あり）

```sh
perl -e 'print 6*7'
```

本物:

```text
42
[exit 0]
```

Cowrie:

```text

[exit 0]
```

理由: Cowrieのperlは見せかけの実装（commands/perl.py）で、`-e` のプログラムを実行しない。

**B06 ELFの先頭4バイト**（差あり）

```sh
head -c 4 /bin/ls | od -An -c
```

本物:

```text
 177   E   L   F
[exit 0]
```

Cowrie:

```text

[exit 0]
```

理由: Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。

**B07 自分自身の実行ファイル**（差あり）

```sh
head -c 4 /proc/self/exe | od -An -c
```

本物:

```text
 177   E   L   F
[exit 0]
```

Cowrie:

```text

[exit 0]
```

理由: Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。

**B08 引数の分割**（差あり）

```sh
echo a b c | xargs -n1 echo
```

本物:

```text
a
b
c
[exit 0]
```

Cowrie:

```text

[exit 0]
```

理由: Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。

**B09 ファイル情報**（差あり）

```sh
stat -c %s /etc/passwd
```

本物:

```text
2918
[exit 0]
```

Cowrie:

```text

[exit 0]
```

理由: Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。

### C Bashの構文

**C01 連番展開**（差あり）

```sh
echo {1..5}
```

本物:

```text
1 2 3 4 5
[exit 0]
```

Cowrie:

```text
{1..5}
[exit 0]
```

理由: CowrieのシェルはBashそのものではなく、Pythonで書いた構文解析器。この書き方に対応していない。

**C02 配列**（差あり）

```sh
a=(x y z); echo ${a[1]} ${#a[@]}
```

本物:

```text
y 3
[exit 0]
```

Cowrie:

```text
bash: -c: line 1: syntax error: unexpected end of file
[exit 2]
```

理由: CowrieのシェルはBashそのものではなく、Pythonで書いた構文解析器。この書き方に対応していない。

**C03 文字列置換**（差あり）

```sh
x=hello; echo ${x/l/L} ${x^^} ${x:1:3}
```

本物:

```text
heLlo HELLO ell
[exit 0]
```

Cowrie:

```text
bash: -c: line 1: syntax error: unexpected end of file
[exit 2]
```

理由: CowrieのシェルはBashそのものではなく、Pythonで書いた構文解析器。この書き方に対応していない。

**C04 拡張テスト**（差あり）

```sh
[[ abc =~ ^a ]] && echo yes
```

本物:

```text
yes
[exit 0]
```

Cowrie:

```text
bash: line 1: [[: command not found
[exit 127]
```

理由: CowrieのシェルはBashそのものではなく、Pythonで書いた構文解析器。この書き方に対応していない。

**C05 プロセス置換**（差あり）

```sh
cat <(echo hi)
```

本物:

```text
hi
[exit 0]
```

Cowrie:

```text
bash: -c: line 1: syntax error near unexpected token `(echo'
bash: -c: line 1: `cat <(echo hi)'
[exit 2]
```

理由: CowrieのシェルはBashそのものではなく、Pythonで書いた構文解析器。この書き方に対応していない。

**C06 計算コマンド**（差あり）

```sh
((x=5)); echo $x
```

本物:

```text
5
[exit 0]
```

Cowrie:

```text

[exit 0]
```

理由: CowrieのシェルはBashそのものではなく、Pythonで書いた構文解析器。この書き方に対応していない。

**C07 パイプの終了値**（差あり）

```sh
false | true; echo ${PIPESTATUS[@]}
```

本物:

```text
1 0
[exit 0]
```

Cowrie:

```text
bash: -c: line 1: syntax error: unexpected end of file
[exit 2]
```

理由: CowrieのシェルはBashそのものではなく、Pythonで書いた構文解析器。この書き方に対応していない。

**C08 Bash専用の変数**（差あり）

```sh
echo "[$BASH_VERSION]"; echo "[$RANDOM]"
```

本物:

```text
[5.2.21(1)-release]
[22355]
[exit 0]
```

Cowrie:

```text
[]
[]
[exit 0]
```

理由: Bashが自動で用意する特殊変数を、Cowrieは設定していないため空になる。

### D Bashの組み込みコマンド

**D01 種類の確認**（差あり）

```sh
type cd
```

本物:

```text
cd is a shell builtin
[exit 0]
```

Cowrie:

```text
bash: line 1: type: command not found
[exit 127]
```

理由: Bashの組み込みコマンドだが、Cowrieには実装がないため外部コマンドとして探し、見つからない。

**D02 式の評価**（差あり）

```sh
eval 'echo ev'
```

本物:

```text
ev
[exit 0]
```

Cowrie:

```text
bash: line 1: eval: command not found
[exit 127]
```

理由: Bashの組み込みコマンドだが、Cowrieには実装がないため外部コマンドとして探し、見つからない。

**D03 終了時処理**（差あり）

```sh
trap 'echo bye' EXIT; echo hi
```

本物:

```text
hi
bye
[exit 0]
```

Cowrie:

```text
hi
bash: line 1: trap: command not found
[exit 0]
```

理由: Bashの組み込みコマンドだが、Cowrieには実装がないため外部コマンドとして探し、見つからない。

**D04 変数の宣言**（差あり）

```sh
declare -p HOME
```

本物:

```text
declare -x HOME="/root"
[exit 0]
```

Cowrie:

```text
bash: line 1: declare: command not found
[exit 127]
```

理由: Bashの組み込みコマンドだが、Cowrieには実装がないため外部コマンドとして探し、見つからない。

**D05 整数計算**（差あり）

```sh
let x=3+4; echo $x
```

本物:

```text
7
[exit 0]
```

Cowrie:

```text

bash: line 1: let: command not found
[exit 0]
```

理由: Bashの組み込みコマンドだが、Cowrieには実装がないため外部コマンドとして探し、見つからない。

**D06 権限マスク**（差あり）

```sh
umask
```

本物:

```text
0022
[exit 0]
```

Cowrie:

```text

[exit 0]
```

理由: Cowrieでは `umask` が「何もしないコマンド」として登録されている（commands/base.py の Command_nop）。

### E システム情報・時間

**E01 乱数UUID**（差あり）

```sh
cat /proc/sys/kernel/random/uuid
```

本物:

```text
2630a8e6-7936-4a5b-b87f-61e968c5fa9d
[exit 0]
```

Cowrie:

```text
cat: /proc/sys/kernel/random/uuid: No such file or directory
[exit 1]
```

理由: カーネルが読み取りのたびに作るファイル。偽ファイルシステムに登録がない。

**E02 開いているファイル**（差あり）

```sh
ls /proc/self/fd
```

本物:

```text
0
1
2
3
[exit 0]
```

Cowrie:

```text

[exit 0]
```

理由: 本物のプロセスなら標準入出力の0〜2が必ずある。Cowrieには実プロセスがない。

**E03 ページサイズ**（差あり）

```sh
getconf PAGE_SIZE
```

本物:

```text
4096
[exit 0]
```

Cowrie:

```text
32
[exit 0]
```

理由: 引数に関係なく `32` と返す。data/txtcmds/usr/bin/getconf の中身が固定で `32`。

**E04 制限時間付き実行**（差あり）

```sh
timeout 1 sleep 5; echo $?
```

本物:

```text
124
[exit 0]
```

Cowrie:

```text
0
[exit 0]
```

理由: 本物は1秒で打ち切って124を返す。Cowrieは「実在するが中身を再現していないプログラム」を、何も出力せず成功扱いにする（shell/protocol.py の is_native_elf 分岐）。本物は実際に計算・読み取りをする。

**E05 指定時刻の表示**（差あり）

```sh
date -u -d @0
```

本物:

```text
Thu Jan  1 00:00:00 UTC 1970
[exit 0]
```

Cowrie:

```text
Tue Dec 29 21:52:33 UTC 2026
[exit 0]
```

理由: `-d` の指定を無視して現在時刻を表示する。

**E06 小数秒のsleep**（差あり）

```sh
sleep 0.1; echo $?
```

本物:

```text
0
[exit 0]
```

Cowrie:

```text
1
sleep: invalid time interval ‘0.1’
Try 'sleep --help' for more information.
[exit 0]
```

理由: GNU sleepは小数を受け付けるが、Cowrieの実装は拒否する。

**E07 opensslの有無**（差あり）

```sh
openssl passwd -1 -salt ab test
```

本物:

```text
$1$ab$GR5WgfqnahyU5qOIirFwN0
[exit 0]
```

Cowrie:

```text
bash: line 1: openssl: command not found
[exit 127]
```

理由: Cowrieのコマンド一覧にも偽ファイルシステムにも存在しない。対照側には検証用に導入済みなので、単独では弱い手がかり。 実際の攻撃者も判別に使っていた（SANS ISC 30604）。

**E08 ipコマンドの有無**（差あり）

```sh
ip addr | head -1
```

本物:

```text
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
[exit 0]
```

Cowrie:

```text
bash: line 1: ip: command not found
[exit 0]
```

理由: Cowrieのコマンド一覧にも偽ファイルシステムにも存在しない。対照側には検証用に導入済みなので、単独では弱い手がかり。

### Z 以前は差が出たが、最新版では差が出ない（対照用）

**Z01 算術展開**（同じ）

```sh
echo $((712*177+50))
```

本物:

```text
126074
[exit 0]
```

Cowrie:

```text
126074
[exit 0]
```

理由: 3.1.4では差が出たが、3.1.5で修正された。古いCowrieの検出にだけ使える。

**Z02 プロセス番号**（値だけ違う）

```sh
echo $$
```

本物:

```text
20905
[exit 0]
```

Cowrie:

```text
12866
[exit 0]
```

理由: 3.1.4では差が出たが、3.1.5で修正された。古いCowrieの検出にだけ使える。 値は毎回変わる。

**Z03 位置引数**（同じ）

```sh
set -- a b; echo "$#|$1|$2"
```

本物:

```text
2|a|b
[exit 0]
```

Cowrie:

```text
2|a|b
[exit 0]
```

理由: 3.1.4では差が出たが、3.1.5で修正された。古いCowrieの検出にだけ使える。

### P SSHの通信（ログイン不要）

**P01 バナー**（値だけ違う）

```sh
nc -w 3 HOST PORT </dev/null
```

本物:

```text
SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20\r
```

Cowrie:

```text
SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r
```

理由: 設定値をそのまま表示しているだけなので、ここは一致しうる。見るべきはP02以降との整合性。

**P02 鍵交換方式**（差あり）

```sh
nmap -sV -p PORT --script ssh2-enum-algos HOST
```

本物:

```text
sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-s …(略)
```

Cowrie:

```text
mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group-exchange-sha1,diffie-hellman-group14-sha1,ext-info-s
```

理由: Cowrieは `mlkem768x25519-sha256` を出す。OpenSSHがこれに対応したのは9.9で、9.2p1を名乗るサーバーからは出ないはず。通信部分が実際にはTwisted Conch 26.10.0だから。

**P03 ホスト鍵の署名方式**（差あり）

```sh
（P02と同じ出力）
```

本物:

```text
rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519
```

Cowrie:

```text
ssh-rsa,ecdsa-sha2-nistp256,ssh-ed25519
```

理由: CowrieはRSAを `ssh-rsa`（SHA-1）だけで出す。OpenSSHは8.8以降、これを既定で無効にし、`rsa-sha2-512/256` を出す。

**P04 暗号方式**（差あり）

```sh
（P02と同じ出力）
```

本物:

```text
chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com
```

Cowrie:

```text
aes128-ctr,aes192-ctr,aes256-ctr,aes256-cbc,aes192-cbc,aes128-cbc,3des-cbc,cast128-cbc
```

理由: Cowrieには `chacha20-poly1305` がなく、代わりに `3des-cbc` や `cast128-cbc` がある。[ssh] ciphers の既定値。

**P05 MAC方式**（差あり）

```sh
（P02と同じ出力）
```

本物:

```text
umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1
```

Cowrie:

```text
hmac-sha2-512,hmac-sha2-384,hmac-sha2-256,hmac-sha1,hmac-md5
```

理由: OpenSSH既定の `umac-*` や `*-etm` がなく、`hmac-md5` がある。[ssh] macs の既定値。

**P06 圧縮方式**（差あり）

```sh
（P02と同じ出力）
```

本物:

```text
none,zlib@openssh.com
```

Cowrie:

```text
zlib@openssh.com,zlib,none
```

理由: OpenSSHは `none` を先頭に出す。Cowrieは `zlib` を優先し、旧来の `zlib` も出す。

**P07 KEXINITの詰め物**（同じ）

```sh
（diffcheck.py が測定）
```

本物:

```text
all NUL
```

Cowrie:

```text
all NUL
```

理由: 過去は乱数で見分けられたが、修正済みで現在は同じ。

**P08 プロトコル版2.2を送る**（差あり）

```sh
printf 'SSH-2.2-OpenSSH \r\n' | nc -w 3 HOST PORT
```

本物:

```text
[KEXINIT]
```

Cowrie:

```text
Protocol major versions differ.\n<EOF>
```

理由: OpenSSHは主番号が2なら続行する。Cowrieは切断する。2018年の論文の「bad version 2.2」とは文言が変わったが、切断する点は今も同じ。

**P09 SSH以外の文字列を送る**（差あり）

```sh
(sleep 1; printf 'GET / HTTP/1.0\r\n\r\n'; sleep 1) | nc -w 3 HOST PORT | od -c | tail -3
```

本物:

```text
Invalid SSH identification string.\r\n<ConnectionResetError>
```

Cowrie:

```text
Invalid SSH identification string.\n<EOF>
```

理由: 文言は同じだが、OpenSSHの行末は `\r\n`、Cowrieは `\n`。ssh/transport.py に `\n` で書かれている。

**P10 プロトコル版1.5を送る**（差あり）

```sh
(sleep 1; printf 'SSH-1.5-x\r\n'; sleep 1) | nc -w 3 HOST PORT | od -c | tail -3
```

本物:

```text
Protocol major versions differ.\r\n<EOF>
```

Cowrie:

```text
Protocol major versions differ.\n<EOF>
```

理由: P09と同じく行末が違う。

**P11 規格外の長さのパケット**（差あり）

```sh
（diffcheck.py が送信）
```

本物:

```text
[KEXINIT]<EOF>
```

Cowrie:

```text
[KEXINIT]\x00\x00\x004\x0b\x01\x00\x00\x00\x02\x00\x00\x00\x1bbad packet mod (169%8 == 1)\x00\x00\x00\x00\xbe\x05\x83;{\r\xccW\xef\xf6\xbe<EOF>
```

理由: Cowrieは「bad packet mod」という詳しい理由を返す。これはTwisted Conch特有の文言。

**P12 巨大なパケット長**（同じ）

```sh
（diffcheck.py が送信）
```

本物:

```text
[KEXINIT]<EOF>
```

Cowrie:

```text
[KEXINIT]<EOF>
```

理由: 最新版では差が出なかった項目。

### T Telnet

**T01 最初の交渉**（差あり）

```sh
nc -w 3 HOST PORT </dev/null | od -An -tx1
```

本物:

```text
WILL AUTH, WILL ENCRYPT, DO TTYPE, DO TSPEED, DO XDISPLOC, DO NEW-ENVIRON, DO OLD-ENVIRON
```

Cowrie:

```text
DO NAWS
```

理由: inetutilsのtelnetdは端末種別などを次々に尋ねる。Cowrieは画面サイズ（NAWS）だけ。

**T02 BINARYを提案する**（差あり）

```sh
printf '\377\373\000\377\373\022' | nc -w 3 HOST PORT | od -An -tx1
```

本物:

```text
DO BINARY, DONT LOGOUT
```

Cowrie:

```text
DONT BINARY, DONT LOGOUT
```

理由: 本物は受け入れ、Cowrieは断る。2018年の論文が最も有効とした検査を応用したもの。

**T03 ログイン前の表示**（差あり）

```sh
telnet HOST PORT
```

本物:

```text
\r\nLinux 6.18.44-fc-v5796 (localhost) (pts/0)\r\n\r\nvm login: 
```

Cowrie:

```text
login: 
```

理由: 本物はホスト名付きの `名前 login:`。Cowrieは `login:` だけ。

**T04 ログイン後の端末名**（差あり）

```sh
tty
```

本物:

```text
/dev/pts/0
```

Cowrie:

```text

```

理由: Telnetなら仮想端末が割り当てられ、名前が必ずある。Cowrieは空。

**T05 端末の種類**（差あり）

```sh
echo "[$TERM]"
```

本物:

```text
[network]
```

Cowrie:

```text
[]
```

理由: 本物はTelnetの交渉で決まった値が入る。Cowrieは空。

**T06 端末サイズ**（差あり）

```sh
stty size
```

本物:

```text
0 0
```

Cowrie:

```text

```

理由: 本物は行数と桁数を返す。Cowrieの `stty` は中身が空の固定ファイル（data/txtcmds/bin/stty が0バイト）。

## 判定の考え方

- 1項目だけで決めず、A・B・C・Pの複数の組で差が出るかを見ます。
- 最も確かなのはAです。比較相手がなくても、Cowrie自身の答えが互いに食い違います。
- コマンドがないだけの差（E07、E08）は弱い手がかりです。最小構成の本物のLinuxでも起こります。
- BusyBoxなどの別のシェルを使う機器では、Cの項目は本物でも失敗します。
- 今後のCowrieの更新で、差は消えていきます。Zの項目が実例です。

## 根拠の場所（Cowrie v3.1.14）

- 出力なしで成功扱いにする処理: https://github.com/cowrie/cowrie/blob/v3.1.14/src/cowrie/shell/protocol.py#L290
- SSHの文言と行末: https://github.com/cowrie/cowrie/blob/v3.1.14/src/cowrie/ssh/transport.py#L144
- BusyBoxの版: https://github.com/cowrie/cowrie/blob/v3.1.14/src/cowrie/commands/busybox.py#L17
- バナー、`ssh -V`、暗号、MACの既定値: https://github.com/cowrie/cowrie/blob/v3.1.14/src/cowrie/data/etc/cowrie.cfg.dist#L656
- 何もしないコマンドの登録: https://github.com/cowrie/cowrie/blob/v3.1.14/src/cowrie/commands/base.py
- 通信層の差の研究（2018年）: https://www.cl.cam.ac.uk/%7Eamv42/papers/vetterl-clayton-bitter-harvest-woot-18.pdf
- opensslなど、攻撃者が使った例: https://isc.sans.edu/diary/30604
- 算術展開などの比較実験（Cowrie 3.1.4）: https://isc.sans.edu/diary/33546

## 注意

- パスワードが簡単な本物のroot環境を含みます。`127.0.0.1` の指定を外さないでください。
- 許可のない他者のサーバーには使わないでください。
__LAB_EOF__
}

if [ "$MODE" = down ]; then
  [ -f "$LAB_DIR/docker-compose.yml" ] || die "$LAB_DIR がありません"
  cd "$LAB_DIR"; docker compose --profile check down -v; exit 0
fi

say "ファイルを作成: $LAB_DIR"
write_files
cd "$LAB_DIR"

start() {
  say "イメージの取得と作成（初回は数分かかります）"
  [ "${COWRIE_PULL:-always}" = never ] || docker compose pull cowrie
  docker compose --profile check build
  say "起動"
  docker compose up -d || die "起動できません。2222〜2225 番を他で使っていないか確認してください"
  local v="" n
  for n in 1 2 3 4 5 6 7 8 9 10; do
    v=$(docker compose exec -T cowrie /cowrie/cowrie-env/bin/python3 -c 'from cowrie._version import version; print(version)' 2>/dev/null) && break
    sleep 2
  done
  [ -n "$v" ] || { docker compose logs --tail 30 cowrie; die "Cowrie が起動していません"; }
  echo "Cowrie の版: $v"
  local latest
  latest=$(docker compose run --rm -T --no-deps check -c 'import json,urllib.request as u; print(json.load(u.urlopen("https://pypi.org/pypi/cowrie/json",timeout=10))["info"]["version"])' 2>/dev/null) || latest=""
  if [ -z "$latest" ]; then echo "PyPI の最新版は確認できませんでした"
  elif [ "$latest" = "$v" ]; then echo "PyPI の最新版と一致: $latest"
  else echo "注意: PyPI の最新版は $latest です（Docker イメージの公開待ちの可能性）"; fi
}
scan()  { say "スキャン（ログインなし、3分ほど）"; docker compose run --rm -T check /app/scan.py; }
check() { say "コマンド比較（ログインあり、3分ほど）"; docker compose run --rm -T check /app/diffcheck.py "$@"; }

start
case "$MODE" in
  all)   scan; check "$@" ;;
  scan)  scan ;;
  check) check "$@" ;;
esac
say "完了"
[ "$MODE" = up ] || echo "結果: $LAB_DIR/results/"
echo "停止: bash setup.sh down"
