# sigil-vigil-ops

障害が起きたときに、AI エージェントが原因を特定し、復旧手順（ランブック）を実行して、状況の復旧までを自律的に行う運用部品。vigil＝徹夜の見張り。「夜通し起きていて、障害があれば直す」姿を名前の由来とする。

## 役割

- 検知と収集は sigil-argus-observe が担い、本部品はその検知を受けて「どう直すか」を担う
- 原因の特定 → ランブックの選択と自動実行 → 実行結果の検証と全記録
- 平時は最適化の提案（不要な資源の停止・縮小の提案など）を行う
- 復旧の実手段（再起動・複製・再配置など）は sigil-orchestra／sigil-container へ依頼する形にし、自分では抱えない
- sigil-seer-preempt とは時間軸で分ける: seer-preempt は障害が起きる前にコードの穴を直し、本部品は障害が起きたとき（起きかけたとき）に運用で直す。再発防止が要る障害は Issue 化して各部品の修正へつなぐ

## 安全性の前提

自律の範囲は段階的に広げる。初期は「提案のみ → 人間の承認後に実行」とし、実績のあるランブックだけ自動実行を許可する。何を・いつ・なぜ実行したかは全件記録し、想定外の状態では安全側へ戻す。自動実行の権限範囲は ADR で明示する。

## 第2段の模擬 CLI

`SIGIL_COMMIT` の処理系、Linux の C コンパイラ、Python 3（標準ライブラリのみ）が必要です。提案 CLI と実行判定に同じ Sigil バイナリを使います。

```sh
sigil build --root sigil --raw-argv sigil/vigil/cli.sigil main -o /tmp/vigil-cli
python3 vigil_ops.py --sigil /tmp/vigil-cli inspect --input proposal.json
python3 vigil_ops.py --sigil /tmp/vigil-cli approve --input proposal.json \
  --database mock.sqlite --plan-id 'event:restart@1' --operator operator-1 \
  --confirm '<inspect が返した confirmation>'
python3 vigil_ops.py --sigil /tmp/vigil-cli execute --input proposal.json \
  --database mock.sqlite --plan-id 'event:restart@1' \
  --destination destination.json --observations recovery.json --stop-file mock.stop
```

`proposal.json` は第1段の `event`、`candidates`、`runbooks` に以下のフィールドを加えたものです。時刻は UNIX 秒で、提案時刻と事前観測は実行時にも鮮度条件を満たす必要があります。詳細なフィクスチャは `tests/test_execution.py` にあります。

- `scope` は例として `{"environment":"mock","expected_state":"down","units":1,"window_sec":2,"verification_ttl_sec":10}`。現段階の専用主体は `restart` を対象サービスに 1 回だけ依頼できます。
- `grant` は例として `{"service":"api","max_units":1}`。承認後の対象・観測・ランブック・権限の変更は再照合で拒否します。
- `destination.json` は模擬依頼先の現在状態と応答を表します。例は `{"target":"api","state":"down","receipt":"completed"}`。状態が計画の期待値と異なる場合、依頼先は拒否します。
- `recovery.json` は独立した模擬観測系の出力です。`target` と `samples` を持ち、各サンプルに `at`（UNIX 秒）、`ref`（観測参照）、`indicator_recovered`、`user_healthy`、`impact_ok` を含めます。完了後の連続した秒のサンプルが安定観測窓を満たし、最後のサンプルが判定時刻から 1 秒以内であれば復旧と判定します。

`verifying` が返ったら、安定観測窓に相当する新しいサンプルを用意して同じ `execute` を再度呼びます。依頼 ID は監査 DB に保持され、再呼び出し時は既存の応答のみ照合します。依頼の状態が不明、部分成功、観測の欠落や悪化、検証期限超過の場合は手動移管を記録します。この模擬操作のランブックは停止のみを定義しています。

模擬運用では、運用者が管理するローカルのディレクトリに DB と入力を置き、全呼び出しで同じ DB と停止ファイルのパスを使います。運用者 ID と模擬権限はこのローカル境界の入力です。停止ファイルが存在する間は新規依頼を止めます。SQLite の `audit` テーブルに、承認、試行、永続化した意図、応答、観測、移管理由を追記します。観測参照の値には生ログや秘密を入れないでください。

```sh
VIGIL_SIGIL=/tmp/vigil-cli python3 -m unittest discover -s tests -v
```
