# Security Design IR v0.3 — 外部参照と変更影響の契約案

更新日: 2026-11-30 / 状態: **設計ドラフト。C5限定実装、C6申告変更プロファイルを実装・縦断検証済み**

本書は参照チャット「APIセキュリティ設計の整理提案」の⑯〜⑱を統合し、外部参照、変更影響、再評価の境界を具体化した独自提案である。実装担当者が入出力と異常系を確認するためのReferenceとして扱う。ここでの「必須」はドラフト内の要求であり、承認済み仕様を意味しない。

[文書目次](README.md) · [v0.2の設計と制限](05_Security_Design_IR_v0.2.md) · [縦断検証計画](07_v0.3_縦断検証計画.md)

現在のC6の入力・伝播・完了契約は[08_C6実装契約](08_Security_Design_IR_v0.3_C6.md)、実測は[C6評価](../../security-ir-v02-prototype/EVALUATION-2026-11-23-C6.md)を参照する。本書は拡張後を含む設計案と背景を保持する。

## 1. 対象と実装状況

最初の対象は `POST /orders/{orderId}:cancel` と「他テナントの注文キャンセルを拒否する」という保証主張に限定する。OpenAPI操作の解決から、認可変更の影響伝播、再評価計画、候補Gateまでを接続する。

| 区分 | 責務 | 現状 |
| --- | --- | --- |
| C1〜C4 | 構造、論証、保証評価、候補Gate | v0.2で部分実装。全面凍結不可 |
| C5 | 外部成果物の版付き解決と必須追跡経路の検査 | 内容アドレス方式で、ローカルOpenAPIのJSON・YAMLと同一文書内のPath Item参照に対応 |
| C6 | 変更集合から影響と再評価対象を導出 | 申告変更・直接Evidence論証を実装し、CT-031〜035と縦断検証を確認 |

v0.2には申告された `changedDependencies` をIR内で伝播する処理がある。2026-11-23にC5のCT-027〜030、その後C6のCT-031〜035と縦断シナリオを確認した。実差分からの完全な変更導出とC5全面適合は未完了。実装済み範囲の正本は[C6評価](../../security-ir-v02-prototype/EVALUATION-2026-11-23-C6.md)と[適合性記録](../../security-ir-v02-prototype/CONFORMANCE.md)である。v0.2の[凍結不可](../../security-ir-v02-prototype/EVALUATION-2026-11-07.md)は継続する。

Domain Model IR、BDD、実CI証拠、署名・承認権限、ReleaseDecisionの発行は後続対象とする。C5の経路存在やC6の影響判定だけでは、制御の正しさやAPIの安全性を保証しない。

## 2. 識別と版の境界

外部成果物の内容は元の形式を正本とし、IRは識別・所在・版・意味的関係を保持する。

| 概念 | 必須情報案 | 制約 |
| --- | --- | --- |
| ExternalArtifact | artifactType、logicalId、uri、revision、contentDigest | 特定版の成果物を指す。不変なrevisionと取得バイト列のダイジェストを併用 |
| ExternalElement | logicalId、elementType、locator | 対象版内の位置を指す。API操作ではpath・method、任意のoperationIdを照合 |
| ResolutionResult | 対象ID、状態、理由、期待値・観測値、resolverVersion | 派生出力。取得不能と対象不存在を区別 |
| CoveragePolicy | ID、version、候補scope、必須操作・要求・経路 | 必須集合を入力グラフの既存リンクだけから生成しない |

`definedIn: ExternalElement → ExternalArtifact` は各ExternalElementにちょうど1本とする。artifact IDやrevisionをExternalElement属性にも保持して、別々の正本にしない。ノードIDはモデル内で一意とし、異なる版の要素は別ノードにする。

Logical Identityは版をまたぐ対応候補であり、同一性の証明ではない。名称変更、削除後の再追加、分割・統合は明示した対応記録またはレビューを要する。operationId一致だけでは旧証拠を再利用しない。

OpenAPI revision、実装build、IR revision、Policy version、評価日時は別々に固定する。OpenAPIが同一でも、実装buildの認可変更は起こり得る。

### resolverの対応範囲

現行resolver `openapi-local@0.3.0-dev.20261130` は、`schemaVersion: 0.3.0-dev` のIRで、許可したローカルファイル内のOpenAPI 3.0.x/3.1.xの操作を解決する。`.json`、`.yaml`、`.yml` を扱い、`revision` と `contentDigest` はいずれも元ファイルのバイト列のSHA-256に固定する。OpenAPI全体の適合性検証とGitコミットの版解決は未対応。入力形式は各スキーマに定義する。[IR schema](../../security-ir-v02-prototype/src/security_design_ir/schemas/schema-v03.json) · [CoveragePolicy schema](../../security-ir-v02-prototype/src/security_design_ir/schemas/coverage-policy.schema.json)

YAMLはUTF-8の単一文書を扱い、マッピングキーを一意の文字列に制限する。数値のHTTP応答コードは `'204'` のように引用する。エイリアス、マージキー、明示タグは `invalid-document` とする。[OpenAPI 3.0.3の形式](https://spec.openapis.org/oas/v3.0.3#format) · [OpenAPI 3.1.1の形式](https://spec.openapis.org/oas/v3.1.1#format)

`paths` のPath Itemから、同一文書にある `#/paths/<path>` とOpenAPI 3.1の `#/components/pathItems/<name>` をJSON Pointerでたどる。参照の連鎖をたどり、呼び出し元のpathで操作を登録する。循環、参照先の欠落、ポインタや参照先の型の不正は `invalid` とする。`$ref` と他のフィールドの併記、別文書参照、名前付きアンカー、Schema Objectなどの参照は `unsupported` とする。ファイル間参照への拡張時は、依存ファイルすべての版とダイジェストを解決記録に含める。[OpenAPI 3.1.1のPath Item Object](https://spec.openapis.org/oas/v3.1.1#path-item-object) · [RFC 6901](https://www.rfc-editor.org/rfc/rfc6901)

ダイジェスト一致は取得内容の一致を確認する。取得元や期待ダイジェストを指定した主体の信頼性・承認権限まで証明するものではない。

## 3. C5の参照解決

処理順序は、成果物取得、期待版・ダイジェスト照合、文書解析・対応形式確認、要素解決、識別子の整合確認、必須経路検査とする。後段に進めない場合も理由を残す。

| 状態 | 判定条件 | 理由コード例 |
| --- | --- | --- |
| resolved | 成果物と対象要素を一意に確認 | resolved |
| not-found | 妥当な成果物内に対象path・methodがない | element-not-found |
| unavailable | 取得失敗、または取得方針により読めない | artifact-unavailable |
| ambiguous | operationId重複、または版間対応が一意でない | duplicate-operation-id |
| revision-mismatch | 期待する成果物版・ダイジェストと不一致 | artifact-digest-mismatch |
| invalid | 文書やlocatorが不正、識別子間に矛盾 | invalid-document / locator-mismatch |
| unsupported | resolverの対応外 | unsupported-reference |

`invalid`と`unsupported`は本整理で追加した状態案である。前回の簡易例にあったoperationId不一致は、文書の版不一致と分け、`invalid / locator-mismatch` とする。path・methodで対象を解決できても、指定したoperationIdと食い違えば成功にしない。

operationIdを省略した場合も、対象path・methodが一意なら解決できる。operationIdを指定した場合は、解決対象の文書・依存閉包における一意性を検査する。解析エラーと、妥当な文書内の操作不存在を区別する。

## 4. 型付き関係と追跡方向

次の方向はグラフの格納方向である。追跡や影響伝播では、規則が指定する方向にたどる。

| 関係 | 始点 → 終点 | 状態 |
| --- | --- | --- |
| definedIn | ExternalElement → ExternalArtifact | v0.3追加案 |
| appliesTo | SecurityRequirement → ExternalElement | v0.3追加案 |
| addresses | ControlApplication → SecurityRequirement | v0.2関係を利用 |
| evaluates | VerificationCriterion → ControlApplication / SecurityRequirement | v0.2関係を利用 |
| verifies | VerificationActivity → VerificationCriterion | v0.2関係を利用 |
| generatedBy | Evidence → VerificationActivity | v0.2関係を利用 |
| hasPremise | AssuranceArgument → Evidence / AssuranceClaim / Assumption | v0.2関係を利用 |
| supportedByArgument | AssuranceClaim → AssuranceArgument | v0.2関係を利用 |
| claimsFor | AssuranceClaim → SecurityRequirement | v0.2関係を利用 |
| assessesEvidence | EvidenceValidityAssessment → Evidence | v0.2関係を利用 |
| assessesClaim | AssuranceAssessment → AssuranceClaim | v0.2関係を利用 |
| requiresClaim | ReleaseCandidate → AssuranceClaim | v0.2関係を利用 |

C5は操作から `appliesTo` を逆向きにたどり、要求・制御・検証・Evidence・Argument・Claimまでの関係ID付き経路を返す。対象要求と `claimsFor` で結ばれ、当該候補が `requiresClaim` で要求するClaimまで確認する。他候補の経路で欠落を補わない。

CoveragePolicyで要求した操作・要求の各組について経路を検査する。「何らかのClaimへ到達できた」だけで全件完了とはしない。CoveragePolicy自体を解決できなければ網羅性は不明とする。

## 5. C6の入力と出力

ChangeSetは変更内容の記録であり、影響分析結果とは分離する。最初はレビュー済み変更イベントを入力としてよいが、実コード差分の自動検出や完全性まで主張しない。

| 入出力 | 必須情報案 |
| --- | --- |
| 入力コンテキスト | 旧・新IR、外部成果物版、対象build・環境・scope、CoveragePolicy、ReleasePolicy、ImpactRuleSet、評価日時 |
| ChangeSet | ID、source artifact、from/to revision、検出方法、変更項目、変更列挙の範囲と完全性根拠 |
| 変更項目 | 旧・新locator、add/remove/modify/rename、変更種別、分類根拠、IRへの対応とその確度 |
| ImpactReport | 対象別の影響状態、起点、版、経路、適用ルール、未解決項目、調査範囲 |
| ReassessmentPlan | 対象版、対象、action、理由、影響経路、先行タスク、完了に必要な記録 |

上表は処理境界の形式案である。初期実装ではChangeSetと派生Report/Planを別のJSON成果物とし、外部依存は型付きのdependsOnExternalで表現した。現在の形式・多重度・完了条件は[実装契約](08_Security_Design_IR_v0.3_C6.md)とリンク先のスキーマを正本とする。

変更種別は `api-contract / authorization-policy / authentication / domain-invariant / security-control / configuration / documentation / unknown` を候補とする。種別ラベルだけで影響なしと判定しない。削除は旧グラフ、追加は新グラフ、修正・名称変更は両方のグラフから対応を調べる。新グラフだけの探索で削除要素を消失させない。

変更列挙や対応が部分的なら、その不足をImpactReportに保持する。対応ノードが見つからない変更は空の成功結果にせず、`unresolved` と調査タスクを生成する。

## 6. 伝播規則と状態

ImpactRuleにはID・version、起点型、対象関係、方向、変更種別、適用条件、出力状態を持たせる。⑱のIMP-01〜07は概念規則の識別子として維持し、実装ルールとは版付きで対応づける。

| 規則 | 伝播契約案 |
| --- | --- |
| IMP-01 | 操作変更から `appliesTo` の逆方向で要求へ。`addresses`・`evaluates` の逆方向で制御・検証へ |
| IMP-02 | 認可ポリシー変更を、明示した依存対応から制御へ。対応未定義ならunresolved |
| IMP-03 | ドメイン不変条件変更は専用adapterで対応解決。最初のOpenAPIプロファイルでは未対応 |
| IMP-04 | 検証条件から `verifies`、`generatedBy` の逆方向でEvidenceへ。`assessesEvidence` の逆方向で適用性再評価へ |
| IMP-05 | Evidenceから `hasPremise`、`supportedByArgument` の逆方向でArgument・Claimへ |
| IMP-06 | Claimから `assessesClaim` の逆方向で保証再評価へ。子Claimを使う親論証にも逆方向で伝播 |
| IMP-07 | 必須Claimから `requiresClaim` の逆方向で対象候補へ。候補Gateの再実行を要求 |

`evaluates` が要求を直接対象にする場合も追跡する。IMP-02の外部依存対応には初期実装で `dependsOnExternal` を採用した。`definedIn`を認可ポリシーへの依存として流用しない。

| 影響状態 | 意味 |
| --- | --- |
| impacted | 再評価が必要と確認できた。脆弱性の成立を意味しない |
| potentially-impacted | 関連経路はあるが、規則条件や対応の確度が不足 |
| unaffected-verified | 範囲、対応の完全性、意味上の非影響根拠を確認 |
| unresolved | 取得不能、対応欠落、未対応規則などで範囲を確定できない |

確定経路から可能性経路に入った場合、その先も確定へ格上げしない。同一対象に確定経路が別途あれば `impacted` とし、他の不確実な経路も診断に残す。どの経路にも到達しない対象を、自動的に `unaffected-verified` にしない。

到達ノードだけでなく、対象・状態・適用規則を作業集合として固定点まで処理する。循環では同じ状態を再処理し続けない。共有Evidenceは各利用Claimへ伝播し、タスクを重複排除しても全起点・理由を残す。探索上限到達時は部分結果と未完了状態を返す。

同一入力に対する再現性のため、成果物ダイジェスト、旧・新IR、対応記録、全Policy・ルール・resolverの版、明示した評価日時を固定し、出力順も安定させる。

## 7. 再評価と候補Gateの接続

Evidenceの観測値は保存する。新buildへの適用性は、新しいEvidenceValidityAssessmentで評価する。過去のAssuranceAssessmentやReleaseDecisionを上書きせず、対象revisionに対する評価を追加する。

| 条件 | C3/C4へ渡す結果案 |
| --- | --- |
| 影響あり、再評価未完了 | 適用性needs-review、保証review-required、候補Gate review-required |
| 必須外部参照や変更範囲が未解決 | 必須チェックunknown。readyを許さない |
| 必須追跡欠落や参照不一致を確認 | Policyが必須とする構造・追跡チェックfail、候補Gate blocked |
| 重大open Finding | 他の追跡・影響結果にかかわらず、妥当な入力ではblocked |
| 非影響を検証済み | その変更を理由とした不要な失効を行わない。他の適用条件はC3で検査 |
| 全再評価完了 | C3を再実行し、全必須チェックをC4で再集約する。自動的にreadyへ戻さない |

Gate集約はv0.2の `fail > review > unknown > pass` を引き継ぐ案とする。構造自体が不正で評価不能な入力は、まず入力診断を返す。取得不能を確認済みの安全上の欠陥と同一視せず、既知の阻害事項をunknownで隠さない。

候補評価の `ready` と、人間のReleaseDecisionは区別する。前回⑱のReleaseDecision欄は、本プロファイルでは「候補Gate」として読む。正式なReleaseDecisionの発行・失効・署名・権限契約は未実装であり、本書では確定しない。

### ReassessmentPlanの完了

認可変更では、検証条件レビュー、証拠適用性の再評価、必要な再実行、保証再評価、Gate再実行の順にタスクを接続する。再実行時は新Evidenceを作り、旧Evidenceのresultを変えない。

タスク完了には対象revisionと完了根拠の記録を要する。完了フラグだけで適用性をapplicableに戻さない。計画作成後に対象build・Policy・ルールが変われば、計画の適用性も再確認する。版の異なる完了記録を新計画へ無条件に転用しない。

## 8. 適合性ドラフトと未決事項

参照チャット⑰のC5-01〜09は、成果物識別、一意解決、状態分類、所属関係、失敗の非成功化、要求への追跡、保証への追跡、必須経路検査、取得元・対象の検査を要求する。⑱のC6-01〜09は、変更前後の版、IRへの対応、型付き伝播、確定と可能性の区別、未解決の保持、経路付き再評価、観測不変、再評価接続、再現性を要求する。

これらは[縦断検証計画](07_v0.3_縦断検証計画.md)で受け入れ例と対応づけ、初期プロファイルのCT-027〜035を実装・確認した。9つのCT成功は18要件すべての独立適合性を保証する分母ではない。v0.2で不足する規範本文も本書で補完したとは扱わない。

当初の未決事項のうち、CoveragePolicy、外部依存、状態競合、計画完了記録の初期形式を定めた。現在の契約は[実装契約](08_Security_Design_IR_v0.3_C6.md)を参照する。実差分の列挙完全性、互換性による旧証拠再利用、承認者の権限は引き続き未解決。AIによる分類・対応を根拠なしに確定扱いしない。

このうちCoveragePolicyは初期実装で、候補の `coveragePolicyRef = ID@version` と外部JSONを照合し、scopeにcandidateId・subject・artifactRevision・designRevision・environmentRef、requirementsにelementId・requirementId・claimIdsを列挙する形式を採用した。全v0.3候補でexternalTraceを必須とし、空のPolicyを許可しない。承認状態は入力値であり、承認権限の検証は未実装。

## 9. 設計判断と参照元

| 判断案 | 根拠とトレードオフ |
| --- | --- |
| 観測と適用性を分離 | 履歴を保持できる一方、対象版別の評価記録が増える |
| 全辺探索でなく型付き規則を使う | 無関係な伝播を抑える一方、未定義規則を検出して保留する必要がある |
| 未解決と非影響を区別 | 見落としを成功にしない一方、対応整備前のレビュー負担が増える |
| 最初は操作1件・ローカル成果物 | 入出力を検証しやすい一方、実API・実CIの妥当性は別途確認が必要 |

設計の出発点は[参照チャット](chatgpt-conversation://6ae18d1e-f010-83ec-916a-e67def77869d)の⑯〜⑱。本整理で追加した契約は、参照解決のinvalid/unsupported、削除要素の旧版探索、再現性入力、再評価完了条件、候補Gateへの状態対応である。既存実装の関係名は[engine.py](../../security-ir-v02-prototype/src/security_design_ir/core/engine.py)を確認した。

- 2026-11-07: ⑯〜⑱を契約案へ統合。v0.2の現状とv0.3の未実装範囲を分離。
- 2026-11-23: C5の限定実装、CoveragePolicy形式、実測への参照を追加。C6の契約案は継続検討。
- 2026-11-30: C5にOpenAPI YAMLと同一文書内のPath Item参照を追加。
- 2026-11-23: C6の申告変更プロファイルと縦断検証を実装。現在の実装契約を08へ分離。
