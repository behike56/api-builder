# Security Design IR v0.3 — C6の実装契約

更新日: 2026-11-23 / 状態: **申告変更・直接Evidence論証のプロファイルを実装し、合成IRで縦断検証済み**

本書は実装担当者向けのReferenceである。[v0.3の設計案](06_Security_Design_IR_v0.3.md)のC6を、現在の入出力・伝播・完了条件へ具体化する。実測と要件別の証拠は[C6評価報告](../../security-ir-v02-prototype/EVALUATION-2026-11-23-C6.md)を参照する。正式な仕様凍結・適合認定・リリース承認を示すものではない。

## 1. 処理の境界

`analyze_changes` は旧・新IR、ChangeSet、版付きルール、外部成果物の取得root、対象CoveragePolicyからImpactReportとReassessmentPlanを生成する。実コード差分の完全自動抽出は行わない。申告されていない外部参照の差分と、IR内の設計ノード・主要依存辺の差分は別途検出する。変更なしとの申告でも、現在参照されている外部依存の内容・版は照合する。

`evaluate_release_candidate` はC6の影響をC3の証拠適用性へ反映し、完了記録と新しい保証評価を照合して、既存チェックと必須の `changeImpact` を集約する。変更の分析だけでEvidenceをfailにしたり、リリースを承認したりしない。

旧観測、検証活動、証拠適用性評価、保証評価、およびそれらの来歴を表す関係は追加方式で保持する。削除・上書き・付け替えを検出した場合はC6違反とする。新しい証拠は別IDの検証活動・Evidenceを追加する。

## 2. 入出力の正本

| 成果物 | 形式と正本 |
| --- | --- |
| 旧・新IR | [schema-v03.json](../../security-ir-v02-prototype/src/security_design_ir/schemas/schema-v03.json) |
| ChangeSet | [change-set.schema.json](../../security-ir-v02-prototype/src/security_design_ir/schemas/change-set.schema.json) |
| ImpactRuleSet | [impact-rules.schema.json](../../security-ir-v02-prototype/src/security_design_ir/schemas/impact-rules.schema.json)、[同梱ルール](../../security-ir-v02-prototype/src/security_design_ir/schemas/impact-rules.json) |
| ImpactReport | [impact-report.schema.json](../../security-ir-v02-prototype/src/security_design_ir/schemas/impact-report.schema.json) |
| ReassessmentPlan | [reassessment-plan.schema.json](../../security-ir-v02-prototype/src/security_design_ir/schemas/reassessment-plan.schema.json) |
| 完了記録 | [reassessment-completions.schema.json](../../security-ir-v02-prototype/src/security_design_ir/schemas/reassessment-completions.schema.json) |

ChangeSetの `from` と `to` はdesign ID・revision、実装artifactRevision、subject、environmentRefを固定する。各変更は旧・新ExternalElementのIDを参照する。外部成果物のrevisionとlocatorは、そのノードおよび `definedIn` から解決するため、ChangeSetに重複して正本化しない。

操作はadd/remove/modify/rename、分類確度はconfirmed/potential/unknownとする。addには新版、removeには旧版、modify/renameには両版の要素参照が必要。対応をlogicalIdや名称の一致だけから推定しない。

候補の `changeSetRef`、`changeSetDigest`、`impactRuleSetRef`、`impactRuleSetDigest`、`evaluatedAt` を一組で指定する。いずれかを指定した候補は、必要な入力を省略してもC6を迂回できない。

## 3. 外部依存と参照解決

既存のOpenAPI参照に加え、`artifactType: security-policy`、`elementType: json-pointer` を扱う。JSON Pointerで指定した要素を、内容アドレスで固定したローカルJSONから解決する。別rootに置いた旧版・新版も指定できる。

新関係 `dependsOnExternal` は、ControlApplication / SecurityRequirement / VerificationCriterion / Component / SecurityPolicy / AssumptionからExternalElementへ向く。各辺の属性に `certainty: confirmed / potential`、`reviewedBy`、`rationale` を要する。これらはレビューの入力記録であり、主体の権限を認証した値ではない。

`definedIn` は所属、`appliesTo` はAPI操作への要求の適用、`dependsOnExternal` は外部要素への依存を表す。三者を流用しない。JSON Pointerを解決できても、それをOpenAPI操作としてC5の必須経路に充当することはできない。

## 4. 型付き伝播と不確実性

同梱ルールは、起点型・終点型・関係型・方向・1〜2段の経路・変更種別・条件・後続伝播の有無を持つ。候補は版とダイジェストを固定する。最低限必要な規則を削除・反転して成功させる設定は拒否する。条件がunknownの規則は、後段をpotentially-impactedとして保持する。

代表的な伝播は以下である。

| 起点 | 伝播先 |
| --- | --- |
| API操作 | appliesTo逆方向で要求、addresses/evaluates逆方向で制御・検証 |
| 認可ポリシー要素 | dependsOnExternal逆方向で制御、その制御を対象とする検証 |
| 制御 | 要求への影響を記録し、要求を直接対象とする検証にも2段の規則で伝播 |
| 検証条件 | verifies、generatedByの逆方向で検証活動と証拠 |
| 証拠・子Claim・Assumption | hasPremise、supportedByArgumentの逆方向で論証と親Claim |
| Claim | assessesClaim、requiresClaimの逆方向で保証評価と候補 |

制御から要求への記録は、その要求に紐づく全兄弟制御への再伝播を行わない。直接要求を対象にする検証への経路は専用の2段規則で扱う。

探索は起点・snapshot・対象・確度ごとの固定点まで行う。循環では再訪を抑え、上限到達時は部分結果とunresolvedを返す。すべての単純経路を列挙するのではなく、各起点・snapshot・確度の再現可能な代表経路を保持する。タスクを重複排除しても、全起点の理由と影響経路は保持する。

確定経路があれば集約状態はimpactedとするが、別経路の不確実性は `hasUncertainty` に残す。未解決の分類・参照・対応・ルールは、完了記録だけで解消できない。入力と分析結果を更新する必要がある。

documentationというラベルだけでは非影響としない。unaffected-verifiedには、対象の解決、確定した分類、依存対応の完全性、直接依存を覆うscope、レビュー主体と理由が必要。実際に変更されたIRの設計ノード・依存辺は、説明文の非影響レビューで抑制しない。

## 5. 再評価計画の適用範囲

計画には対象revision、ChangeSet・ルール参照、理由コード、影響経路、対象、action、先行タスク、必要なClaim・検証条件の組を保存する。

1. 影響を受ける設計・検証条件をレビューする。
2. 旧Evidenceごとに、新しい観測の適用性を再評価する。
3. 対象候補の必須Claimを再評価する。
4. 全必須Gateチェックを再計算する。

初期プロファイルでは、証拠の再評価タスクは当該候補の必須Claimに使われた旧証拠を対象とする。新しい観測が追加されるたびに同じ再評価タスクを増殖させない。影響一覧自体には新版の評価対象も含める。

外部成果物の未解決などはinvestigate-changeを生成する。先行タスクは計画内のIDで指定し、循環した計画を完了扱いしない。設計レビューの先行条件は、対象計画内では保守的にまとめて要求する。

## 6. 完了記録と保証の再評価

完了記録はplanId、basisDigest、targetRevisionに対応し、各レビューのtaskId・targetRef・結果・主体・理由・日時を持つ。basisDigestは旧IR、現在の設計と候補、ChangeSet、ルール、CoveragePolicy、analyzer・resolverの版を固定する。新Evidence・新評価の追加は許し、build・Policy・ルール・評価日時等の変更では旧記録の流用を拒否する。

旧Evidenceの代替として認めるには、次をすべて確認する。

- baselineに存在しない、別IDの承認済みEvidenceである。
- 対象build・subject・環境・scopeがC3の検査を満たし、resultがpassである。
- 元の観測と異なるartifactRef、および新しい完了済みVerificationActivityに結ばれている。
- 変更後・評価時刻以前の観測であり、完了記録の時刻以前に存在する。
- 旧証拠の各必須Claim・検証条件の組を、現在の関係で覆っている。
- 現在の対象revisionに対する承認済みapplicable評価がある。

保証評価は、対象buildとdesignRevisionが一致し、C3がsupportedを再導出し、先行レビュー・証拠再評価後の時刻に承認された新AssuranceAssessmentを要する。`assuranceBasisDigest` で現在採用した論証・観測・検証・適用性記録の内容も照合する。承認後に論証や証拠内容だけを差し替えても完了には戻らない。

最後にGateを再計算し、全必須チェックがpassの場合に限り計画のGateタスクを完了とする。完了フラグやreadyの入力記録から判定を生成しない。

## 7. 判定と残る境界

| 条件 | C6チェック |
| --- | --- |
| 履歴の改変、無効・古い完了記録、レビュー拒否 | fail |
| 変更範囲・参照・対応等が未解決 | unknown |
| 影響の可能性、または再評価未完了 | review |
| 根拠付き非影響、または再評価と必須チェックがすべて完了 | pass |

候補GateはC6だけでなくC3/C4/C5も集約する。未知変更と重大Findingが共存してもblockedを隠さない。取得不能と旧証拠の再評価が共存する場合は、C6がunknownでも別チェックのreviewにより候補がreview-requiredになる場合がある。

実装済みの縦断範囲は、申告変更と直接Evidence論証による合成ケースである。実コード差分の真の完全性、実APIの認可実行、真正なCI証拠、署名と権限、Domain Model IR/BDD adapter、完全な子Claim論証、正式なReleaseDecisionは後続課題。内容のダイジェストは記録の結び付きを検査し、発行者・レビュー主体の真正性までは立証しない。
