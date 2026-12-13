# C6変更影響分析と縦断検証の結果

検証日: 2026-11-23 / 開発スナップショット: `security-ir-v03-dev.20261123.c6`

**C6の申告変更・直接Evidence論証のプロファイルを実装し、CT-031〜035と注文キャンセルAPIの合成IR縦断検証を完了した。全132テスト成功。** C5・C1〜C4の未対応範囲と、v0.2全面凍結不可の判断は継続する。

[実装契約](../docs/api-security-design/08_Security_Design_IR_v0.3_C6.md) · [実行手順](README.md) · [機械可読レポート](reports/c6-2026-11-23/evaluation.json)

## 1. 変更内容

新しい `change_impact.py` が、旧・新IRと版付きChangeSetから、型付き規則に従って影響を伝播し、ImpactReportとReassessmentPlanを生成する。認可ポリシーのJSON要素を、`dependsOnExternal` で制御へ結び付けた。既存のローカルresolverはJSON Pointerによるポリシー要素解決にも対応する。

候補はChangeSetとImpactRuleSetのID・版・内容ダイジェストを固定する。C6を使う候補は、必要な入力を省略しても検査を迂回できない。旧Evidenceの適用性をneeds-reviewへ導き、旧観測を変更せずに新観測と評価を追加できるよう、C3の評価選択を対象revision・designRevisionで行う。v0.2入力の評価選択は従来どおり維持した。

再評価完了は、計画の文脈、レビュー、先行タスク、新しい検証活動・Evidence・適用性評価・保証評価を照合して導出する。保証評価は `assuranceBasisDigest` で現在の論証・観測等にも対応づける。候補Gateには必須の `changeImpact` チェックを追加した。

CLIに `impact` を追加し、`release-gate` にbaseline、ChangeSet、ルール、完了記録を渡せるようにした。入力、出力、計画、完了記録はそれぞれJSON Schemaを持つ。

## 2. 再現手順

プロトタイプのディレクトリで、既存の仮想環境を使う。新しい依存ライブラリは追加していない。

```bash
make verify-c6
```

このコマンドは全回帰、スキーマ検査、固定した縦断シナリオを実行する。成功時は終了0で、テストログ・中間結果・入力ソースとフィクスチャのSHA-256を専用ディレクトリに保存する。終了0はこの合成プロファイルの検証成功を意味する。

個別に影響と未完了Gateを確認する場合は次を実行する。両コマンドとも、再評価待ちを表す終了2が期待結果である。

```bash
.venv/bin/python cmd/ir/main.py impact testdata/v03/c6/pending.json \
  --candidate RC-001 --baseline testdata/v03/c6/baseline.json \
  --change-set testdata/v03/c6/changes.json \
  --coverage-policy testdata/v03/c6/coverage_policy.json \
  --artifact-root testdata/v03/c6
.venv/bin/python cmd/ir/main.py release-gate testdata/v03/c6/pending.json \
  --candidate RC-001 --baseline testdata/v03/c6/baseline.json \
  --change-set testdata/v03/c6/changes.json \
  --coverage-policy testdata/v03/c6/coverage_policy.json \
  --catalogs testdata/catalogs.json --artifact-root testdata/v03/c6
```

再評価後の候補判定は、次のコマンドでready・終了0になる。

```bash
.venv/bin/python cmd/ir/main.py release-gate testdata/v03/c6/refreshed.json \
  --candidate RC-001 --baseline testdata/v03/c6/baseline.json \
  --change-set testdata/v03/c6/changes.json \
  --coverage-policy testdata/v03/c6/coverage_policy.json \
  --completions testdata/v03/c6/completions.json \
  --catalogs testdata/catalogs.json --artifact-root testdata/v03/c6
```

別の旧版rootを使う場合は `--baseline-artifact-root`、同梱以外の版付きルールを指定する場合は `--impact-rules` を使う。明示指定したルールファイルを取得できない場合、既定ルールへ黙って切り替えない。

## 3. 実測

| 項目 | 結果 | 検証範囲 |
| --- | --- | --- |
| 開始時の全回帰 | 93/93成功 | 既存C1〜C5の再実行 |
| 変更後の全回帰 | 132/132成功、失敗・エラー・skip 0 | 既存93＋C6追加39メソッド |
| CT-001〜030 | 30/30成功 | 既存の限定契約を維持 |
| CT-031〜035 | 5/5成功 | 認可変更、旧証拠、非影響、取得不能、重大Finding |
| C6追加テスト | 39/39成功 | CT5件、伝播・完了境界、出力スキーマ、CLI、縦断シナリオ |
| C6 CLI | 4つの基本判定と再現性1回を確認 | impact review、Gate review-required/ready/blocked、同じimpact出力の再取得 |
| 縦断シナリオ | 5段階の期待判定に一致 | 以下の表を参照 |

subTestの行数をテストメソッド数へ加算していない。全132件は実システムのセキュリティテスト件数ではない。

## 4. 縦断検証

OpenAPIのcancelOrderは同一内容に保ち、認可ポリシーだけを変更する。これにより、OpenAPI差分がなくても明示した実装依存から再評価が発生することを確認した。

| 段階 | 入力と確認事項 | 候補判定 |
| --- | --- | --- |
| 変更前 | build-A、適用可能なEVD-001、完全なC5経路 | ready |
| 変更直後 | build-B、認可ポリシー変更、旧EVD-001のみ | review-required |
| 新証拠のみ | build-BのEVD-002・新評価があるが、計画に対応するレビュー記録なし | review-required |
| 再評価完了 | 設計・検証レビュー、証拠再評価、新保証評価、Gate再計算 | ready |
| 阻害事項追加 | 追跡・再評価後も重大open Findingが存在 | blocked |

旧EVD-001のresult=passと旧評価・検証活動を同一内容で保持した。計画IDは新証拠の追加で変化せず、再評価後に6タスクすべてがcompleteとなった。新EVD-002の適用性はapplicable、CLAIM-001の保証評価はsupportedと再導出された。

各段階の結果は[縦断結果](reports/c6-2026-11-23/vertical-flow.json)、[影響一覧](reports/c6-2026-11-23/impact.json)、[再評価計画](reports/c6-2026-11-23/plan.json)、[未完了Gate](reports/c6-2026-11-23/pending-gate.json)、[完了Gate](reports/c6-2026-11-23/completed-gate.json)、[重大Finding時](reports/c6-2026-11-23/critical-finding-gate.json)に保存した。

## 5. C6要件ごとの証拠

正本の試験コードは[test_change_impact.py](tests/test_change_impact.py)、試験IDとの機械可読対応は[評価JSON](reports/c6-2026-11-23/evaluation.json)のrequirementsにある。

| 要件 | 検証した振る舞い | 主要な試験 |
| --- | --- | --- |
| C6-01 変更前後の版 | 旧・新IRのbuild、design、subject、環境、時計を照合 | CT-031、scope/clock mismatch |
| C6-02 IRへの対応 | 明示した依存辺、対応欠落、削除・rename、異なるrootのAPI変更 | missing element/mapping、removed、rename、OpenAPI/policy roots |
| C6-03 型付き伝播 | 関係IDと方向を確認。兄弟制御を巻き込まず、循環停止・上限を確認 | CT-031、sibling controls、cycles、rule gaps、IR criterion delta |
| C6-04 確定と可能性 | potentialを後段へ保持し、確定経路があっても不確実性を残す | potential mapping、parallel uncertain path |
| C6-05 未解決の保持 | 取得不能、未知分類、不完全な申告、未申告の外部差分・内容改変を成功にしない | CT-034、unknown/incomplete inventory、omitted delta、unchanged reference、partial unavailable |
| C6-06 経路付き再評価 | 共有証拠のタスクを重複排除し、全起点・Claim・検証条件と依存を保持 | CT-031、shared evidence、output schemas/task references |
| C6-07 観測不変 | 旧Evidence・評価・活動・来歴を保持し、上書きは阻害 | CT-032、history mutations、vertical scenario |
| C6-08 保証・Gate接続 | 新証拠だけでは完了しない。古い完了・時刻・対象・論証差替え・拒否を検出 | CT-035、vertical scenario、completion context、proof/time/content binding、CLI |
| C6-09 再現性 | ノード・辺・ルールの順序変更で同一結果。別CLIプロセスでも同一impact JSON | permutation、CLI repeat |

これらは実装と同じ作業で整備した試作回帰・受け入れ例である。第三者による独立した適合認定とは区別する。

## 6. 検証中に修正した点

利用環境ではjsonschemaのdate-time checkerが登録されておらず、format指定だけではタイムゾーンなし日時を拒否できなかった。C6の変更日時・完了日時を明示的にも検査するよう修正し、境界試験を通した。

新証拠を追加した後の旧評価も保持できるよう、v0.3では現在の対象revision・designRevisionの評価を選択する。旧記録を消して多重度を合わせる実装にはしていない。

また、現在のC3結果がpassでも、承認後に新証拠の成果物参照や採用論証を差し替えた場合は、保証評価の内容対応が崩れてC6を完了できないことを確認した。過去のCI成果物を新版としてラベル変更するだけの記録や、旧検証活動への付け替えも新観測として認めない。

## 7. 残る範囲

本検証は合成IR・ローカルJSON・CLIの縦断であり、APIサーバーの認可実行や実CIの取得を行ったものではない。入力のcomplete、reviewedBy、承認状態は宣言で、実差分の真の完全性・主体の権限・署名は認証していない。ダイジェストは内容の対応を検査する。

C5のYAML・`$ref`・Git版解決、Domain Model IR/BDD adapter、完全な子Claim・Assumption・Defeaterの保証評価、互換性レビューによる旧証拠の再利用、内部検証条件IDの変更に対する互換対応、正式なReleaseDecisionは後続課題である。最初の注文キャンセルAPIの申告認可変更から再評価・候補Gate再判定までの実装と検証は完了した。
