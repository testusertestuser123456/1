nvram = 「エヌブイラム」。Non-Volatile RAM（不揮発性メモリ＝電源を切っても消えない記憶領域）の略です。
nvram set = 「エヌブイラム セット」
nvram commit = 「エヌブイラム コミット」。commitは「確定する・書き込む」の意味です。


nvramは、ルータの設定を保存している領域を読み書きするコマンドです。主にこれだけできます。
基本の4つ
nvram show              # 保存されている全項目を一覧表示
nvram get <項目名>       # 1つの値を読む  例: nvram get lan_ipaddr
nvram set <項目>=<値>    # 値を書き換える（まだメモリ上だけ）
nvram commit            # フラッシュに確定保存
nvram unset <項目名>     # 項目を削除する
ポイントは、setやunsetはメモリ上を変えるだけで、commitしないと再起動で消えること。前回話した「保存先に書く」が、まさにこのcommitです。
