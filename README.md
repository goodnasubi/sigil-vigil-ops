# sigil-vigil-ops

> **English summary** — Autonomous operations for Sigil services: when an incident happens, AI agents identify the cause, run recovery runbooks, verify the result, and record everything. Detection/collection is sigil-argus-observe's job; this component decides how to fix.
>
> Autonomy widens in stages: proposal-only first, then human-approved execution, then automatic execution only for proven runbooks. Unexpected states fall back to the safe side.
>
> Most documents in this repository are in Japanese. AI agents: start with [llms.txt](llms.txt) for a machine-readable summary (what this is, how to try it, constraints, what to read next). The Japanese text below is authoritative.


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

## 第3段の隔離接続

Mamoru は単一の登録済み部品について、Argus の heartbeat が `dead` で、新鮮な障害 gauge が正値のとき、リポジトリ内の `mamoru-restart.json` に基づいて提案します。設定例は次のとおりです。

```json
{
  "target": "echo",
  "orchestra_port": 7480,
  "argus_port": 7490,
  "fault_metric": "service_fault",
  "impact_metric": "service_impact",
  "window_sec": 2,
  "verification_ttl_sec": 25,
  "beacon": "/path/to/beacon"
}
```

両 API には IPv4 ループバックで接続します。Orchestra の専用 operator のトークン（`Bearer ` を除く）を `MAMORU_ORCHESTRA_BEARER`、通知用の別の秘密を `MAMORU_RECEIVER_BEARER` に設定します。受信サーバーの `POST /events` には通知用 Bearer と空の本文を渡します。通知は Argus の再照会を促し、対象、操作、根拠は受信本文から取得しません。Beacon を使うときは絶対パスと既存の `BEACON_*` 状態設定を用意します。`status` の件数だけを補助情報として記録します。

```sh
umask 077
work_dir=$(mktemp -d)
python3 vigil_ops.py --sigil /tmp/vigil-cli serve \
  --port 7500 --database "$work_dir/mamoru.sqlite" --real-config isolated.json &
# 通知が届いたら status の計画 ID と inspect の確認値を使う
python3 vigil_ops.py --sigil /tmp/vigil-cli status --database "$work_dir/mamoru.sqlite"
python3 vigil_ops.py --sigil /tmp/vigil-cli inspect \
  --database "$work_dir/mamoru.sqlite" --real-config isolated.json --plan-id "$plan_id"
python3 vigil_ops.py --sigil /tmp/vigil-cli approve \
  --database "$work_dir/mamoru.sqlite" --real-config isolated.json --plan-id "$plan_id" \
  --operator operator-1 --confirm "$confirmation"
python3 vigil_ops.py --sigil /tmp/vigil-cli execute \
  --database "$work_dir/mamoru.sqlite" --real-config isolated.json --plan-id "$plan_id" \
  --stop-file "$work_dir/mamoru.stop"
```

同じ隔離環境では、運用者が保護した設定・監査 DB・停止ファイルを共有し、`mamoru-restart` は Mamoru 専用にします。Orchestra は Run API でワークフローの版を指定できないため、隔離運用中は別のクライアントによる定義変更を避けます。`execute` は承認と現在の障害を照合し、意図を永続化してから一度だけ Run を送信します。`awaiting_run` または `verifying` の間は同じ `execute` を短い間隔で呼び、同じ Run と観測を照合します。Run の観測が期限内に確定しなければ監査に手動移管を記録し、同じ対象の新規依頼を保留します。手動移管後も同じ計画 ID で読み取り照合を続けられます。

Run の成功と部品の `running` を確認したあとに採れた、新しい heartbeat と障害・影響 gauge を検証に使います。復旧には、Argus に保存された連続する秒ごとの健全なサンプルが必要です。最後の秒は判定から 10 秒以内とします。`status` は証拠参照、承認、Run、観測、結果と、復旧後も原因調査が必要な場合の Issue 案を返します。Orchestra の `restarts` は自動再起動のカウンターです。前後の値を監査に残し、手動 Run の完了は Run の終端状態と部品状態で確認します。隔離試験における再起動先は Orchestra の container 状態モデルです。

### 隔離試験

Orchestra の checkout で `scripts/check.sh --build-server` を使い `orchestra-server` をビルドします。同スクリプトの固定依存と構成で `stage4_argus_test_server.sigil` の `main` を `argus-test-server` としてビルドします。Beacon の checkout では `scripts/build-beacon.sh` で `beacon` をビルドします。各バイナリと Orchestra の checkout を次のように渡します。

```sh
ORCHESTRA_SOURCE=/path/to/sigil-orchestra python3 tests/stage3_isolated.py \
  /tmp/vigil-cli /tmp/orchestra-server /tmp/argus-test-server /tmp/beacon
```

一時 DB、空きループバックポート、試験用 Bearer を使います。対象の観測を隔離するため、Orchestra のポータル照会を実 Argus に転送し、Orchestra 自身が送るテレメトリは試験用リレーで受け取ります。heartbeat フィクスチャを 30 秒停止したあと、承認、Run と再照合、heartbeat の復帰と安定観測窓、Beacon の要約、Issue 案まで確認します。

## 第4段の限定的な自動実行

自動実行の許可は既定で空です。同じ版・操作・対象範囲での承認付き復旧実績と、失敗・中断・補償の試験記録を運用責任者が審査し、対象範囲・上限・予算・期限を明示した失効可能な許可を発行した場合だけ有効化します。

```sh
python3 vigil_ops.py --sigil /tmp/vigil-cli review-auto \
  --database mock.sqlite --input proposal.json --test-records tests.json \
  --owner ops-owner-1 --budget 2 --ttl-sec 60
python3 vigil_ops.py --sigil /tmp/vigil-cli grant-auto \
  --database mock.sqlite --input proposal.json --test-records tests.json \
  --owner ops-owner-1 --budget 2 --ttl-sec 60
python3 vigil_ops.py --sigil /tmp/vigil-cli revoke-auto \
  --database mock.sqlite --permit-id "$permit_id" --owner ops-owner-1 --reason manual_revoke
```

失効、期限切れ、版やダイジェストの変更、対象範囲や操作上限の変更、予算超過、停止スイッチの有効化、監査への書き込み不能時は新たな依頼を止めます。想定外の結果（復旧以外の終端結果）や版・範囲・上限の変更が起きた場合は許可を自動で失効し、再審査まで承認付き実行へ戻します。

## 第5段の平時最適化提案

既存の Sigil CLI をビルドし、運用者が管理するポリシーと読み取り側で収集した観測を、対象ごとに 1 つの JSON ファイルへまとめます。

```sh
sigil build --root sigil --raw-argv sigil/vigil/cli.sigil main -o /tmp/vigil-cli
/tmp/vigil-cli optimize --input optimization.json
```

| キー | 必須フィールド |
| --- | --- |
| `policy` | `min_window_sec`（最短観測期間）、`max_age_sec`（観測末尾とスナップショットの鮮度上限）、`min_slo_margin_bps`（正の SLO 余裕の下限）、`ttl_sec`（提案の有効期間の上限） |
| `candidate` | `target`、`current_units`、`proposed_units`、`monthly_savings_minor`（通貨の最小単位での月間節約見込み）、`currency`、`estimate_ref`、`impact`、`rollback` |
| `snapshot` | `target`、`at_sec`、`state`、`state_ref`、`assessed_proposed_units`、`dependencies_ok`、`dependency_ref`、`redundancy_ok`、`redundancy_ref` |
| `usage` | 区間の配列。各区間に `target`、`start_sec`、`end_sec`、`ref_id`、`allocated_units`、`peak_used_units`、`slo_margin_bps`、`includes_load_peak`、`includes_scheduled_work` |

時刻は UNIX 秒、比率は整数のベーシスポイント（100 bps = 1 パーセントポイント）、割当と利用量は同じ整数単位です。時刻の照合には実行環境の時計を使います。区間は開始を含み終了を含まない昇順の連続区間とし、区間全体の最大利用量と最低 SLO 余裕を集約します。対象の負荷ピークと定期処理の実績が観測窓に含まれるように最短期間を設定してください。それぞれの実績を確認できた区間で対応する真偽値を `true` にします。観測元に欠測がある区間は集約せず、CLI が観測窓の欠落として判定できるようにします。

観測末尾以降のスナップショットで、正常稼働を `state: "healthy"` とし、予定する割当に変更した後も依存先への影響が許容範囲内で冗長性を維持できる場合に限り、対応する真偽値を `true` にします。各参照には観測や評価を追跡できる ID を入れます。観測ファイルの供給元とポリシーの管理は運用者が担います。

全区間で利用量がゼロなら `proposed_units: 0` に対して `stop_unused` を提案します。正の割当への縮小では、全区間で現在の割当が継続し、最大利用量が縮小後の割当を下回る場合に `reduce_allocation` を提案します。結果の JSON には根拠の参照、観測期間、最大利用量、最低 SLO 余裕、節約見込み、影響、戻し方、有効期限を含めます。有効期限は提案の TTL と観測の鮮度期限の早い方です。

観測条件を満たさない場合は `status: "held"` と理由を出力し、提案と保留はいずれも終了コード 0 です。構文不正は 1、引数・読み込みエラーは 2 です。CLI はファイルと時計を読み、結果を標準出力へ返します。提案の採用は通常の変更管理で扱います。
