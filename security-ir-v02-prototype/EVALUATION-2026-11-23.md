# C5初期実装と外部追跡の検証

検証日: 2026-11-23 / 実装プロファイル: `c5-local-json@0.3.0-dev.20261123`

本書はC5を追加した段階の履歴である。同日後続の[C6実装・縦断検証](EVALUATION-2026-11-23-C6.md)ではCT-031〜035を実装・確認した。以下の「C6未実装」はC5段階の状態を指す。

**C5の限定プロファイルを実装し、CT-027〜030を確認した。C5全体はpartial、C6は未実装。v0.2全面凍結不可の判断を維持する。**

## 変更内容

既存のv0.2試作に、明示的な `schemaVersion: 0.3.0-dev` の入力を追加した。v0.2のスキーマ・既存フィクスチャは保持する。C5は次の処理を行う。

1. ExternalElementの `definedIn` をちょうど1本に制約し、ExternalArtifactへ型付きで結ぶ。
2. 許可したローカルディレクトリ内のOpenAPI JSONを読み取り、版・内容ダイジェスト・操作locatorを照合する。
3. 独立した版付きCoveragePolicyの各操作・要求・Claimについて、候補IDに限定した追跡を検査する。
4. 関係ID付きの追跡結果を返し、v0.3候補Gateに必須の `externalTrace` チェックを追加する。

正常な追跡はpass、必須経路欠落・操作不存在・参照矛盾はfail、取得不能・未対応形式・Policy未解決はunknownとする。Gateは既存チェックと `fail > review > unknown > pass` で集約する。C5がpassでも証拠の失敗や重大Findingはblockedになる。

## 固定した初期契約

| 項目 | 今回の対応範囲 |
| --- | --- |
| IR | `schema-v03.json`。既存ノード制約にExternalArtifact、ExternalElement、候補coveragePolicyRefを追加 |
| CoveragePolicy | `coverage-policy.schema.json`。id、version、approved状態、scope、1件以上のrequirements |
| Policy scope | candidateId、subject、実装artifactRevision、designRevision、environmentRefを照合 |
| 必須集合 | requirementsにelementId、requirementId、1件以上のclaimIdsを列挙。入力グラフから自動生成しない |
| 外部版 | `revision` と `contentDigest` をいずれも取得バイト列の `sha256:<hex>` に固定 |
| 操作解決 | OpenAPI 3.0.x/3.1.x JSON、path・大文字HTTP method、任意operationId |
| 取得方針 | 明示したartifact-root配下の通常ファイルのみ。絶対パス、ネットワークURI、ルート外への参照を拒否 |
| 未対応 | YAML、すべての `$ref`、Gitコミット等の版解決、2 MiB超のファイル |

`info.version`、OpenAPIの版、内容アドレス、実装buildは別の識別子である。Git revisionをローカルファイルのラベルとして受け入れるだけでは版検証にならないため、初期resolverでは内容アドレスに限定した。

OpenAPIの検査は操作を収集するための主要な構造・型・responsesを対象とする。完全なOpenAPI適合性検証器ではない。未使用部分にあっても `$ref` を含む文書は保留し、参照を読み飛ばして成功扱いしない。operationIdの重複は、locatorにoperationIdがなくてもambiguousにする。

path・methodで対象操作が解決できても、指定したoperationIdが異なればinvalidとする。JSONの重複キー、不正エンコーディング、不正定数、解析不能をinvalidにし、操作不存在と区別する。

`evaluates` が制御を対象にする経路と、要求を直接対象にする経路の両方に対応する。後者の追跡結果は、要求へのaddressesも含む接続された部分グラフであり、全エッジを同じ向きに並べた単純パスではない。廃止ノードや別候補のrequiresClaimでは必須経路を満たさない。

## 再現手順

このディレクトリで、既存のjsonschema入り仮想環境を使う。新規依存は追加していない。

```bash
make verify-c5
.venv/bin/python cmd/ir/main.py trace testdata/v03/order_cancel.json \
  --candidate RC-001 --coverage-policy testdata/v03/coverage_policy.json \
  --artifact-root testdata/v03
.venv/bin/python cmd/ir/main.py release-gate testdata/v03/order_cancel.json \
  --candidate RC-001 --catalogs testdata/catalogs.json \
  --coverage-policy testdata/v03/coverage_policy.json --artifact-root testdata/v03
```

`trace`の終了コードはpassが0、failが1、unknownが2。`release-gate`は従来どおりreadyが0、blockedが1、review-required / unknownが2。`validate`は構造検査であり、外部取得やCoveragePolicyによる網羅性検査は行わない。

`make verify-c5` は再実行結果と入力ソース・フィクスチャのSHA-256を `reports/current/c5/` に保存する。当時の[専用レポート](reports/c5-2026-11-23/evaluation.json)、[全テストログ](reports/c5-2026-11-23/tests.txt)、[追跡結果](reports/c5-2026-11-23/trace.json)、[候補Gate結果](reports/c5-2026-11-23/gate.json)も保存している。

## 実測

| 項目 | 結果 | 意味 |
| --- | --- | --- |
| 変更前の回帰 | 69/69成功 | 今回の作業開始時に再実行 |
| 変更後の全回帰 | 93/93成功、失敗・エラー・skip 0 | 既存69件とC5追加24メソッド |
| CT-001〜026 | 26/26成功 | 既存の限定契約を維持 |
| CT-027〜030 | 4/4成功 | 操作解決、不在、必須リンク欠落、経路取得 |
| C5追加テスト | 24/24成功 | CT4件、異常系・境界・Gate・CLI等。subTestの行数とは別 |
| C5 CLI往復 | 4/4一致 | trace pass/fail、Gate ready/unknownのJSONと終了コード |
| 正常フィクスチャ | trace pass、候補Gate ready | 合成IR上の結果。リリース許可ではない |

取得不能と重大Findingの共存、反証Evidenceと完全追跡の共存、複数必須組の一部欠落、別候補による経路補完、廃止ノード、版・ダイジェスト不一致、Policyのbuild・環境・design scope不一致、要素・関係の並べ替えによるC5出力不変を確認した。入力IRは追跡時に変更しない。

## 要件別の証拠と限界

| 要件 | 主な確認箇所 | 判定と限界 |
| --- | --- | --- |
| C5-01 成果物識別 | CT-027、digest/revision不一致 | 初期内容アドレス方式を確認。Git版の解決は未対応 |
| C5-02 一意対象 | CT-028、operationId重複・省略・矛盾 | ローカルJSON内で確認。参照閉包は未対応 |
| C5-03 状態分類 | invalid、unsupported、unavailable等の分岐 | 主要な入力分割を確認。完全なOpenAPI診断ではない |
| C5-04 成果物所属 | schema、definedIn多重度・型の検査 | 単一所属を確認 |
| C5-05 失敗の非成功化 | 欠落・取得不能・未対応時のGate | 必須externalTraceを省略してreadyにしない |
| C5-06 要求との対応 | CT-029、複数必須組 | Policyに列挙された対応を確認。Policyの業務上の網羅性は未検証 |
| C5-07 保証への追跡 | CT-030、非接続・別候補・廃止の検出 | 直接Evidence論証への追跡。子Claim等の完全な保証ケースは後続 |
| C5-08 必須経路 | Policy版・scope、必須Claim全件 | 独立Policyを照合。承認者権限とPolicyの真正性は未検証 |
| C5-09 取得元・対象検査 | root外・ネットワーク・symlink拒否、内容照合 | 明示ローカルrootを制限。発行元の認証・署名は未実装 |

以上は限定的な試作挙動の証拠であり、独立機関による適合認定や実APIの安全性の立証ではない。既存 `changedDependencies` の影響処理は今回変更していない。C6のChangeSet、旧・新グラフに基づく規則伝播、ImpactReport、ReassessmentPlan、CT-031〜035は今回の実装対象に含めていない。

## 次の実装単位

次はC6の変更イベントと外部依存対応を固定する。C5で固定した参照を起点に、認可変更から制御・検証・証拠・Claim・候補へ影響経路を導出する。旧Evidenceの観測値を維持し、未解決変更を成功にしないCT-031〜034を先に確認する。
