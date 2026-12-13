# APIセキュリティ設計とSecurity Design IR

APIセキュリティ設計の整理案、注文キャンセルAPIの仮想ケース、Security Design IR v0.2の独立試作を収録します。

- [設計文書の目次](docs/api-security-design/README.md) — 8軸、原則、制御、7群21候補、ケーススタディ、IR v0.1/v0.2、v0.3契約案
- [試作の実行手順](security-ir-v02-prototype/README.md#実行) — CLIの起動、テスト、凍結監査、C5・C6の再実行
- [適合性と凍結判断](security-ir-v02-prototype/CONFORMANCE.md) — C1〜C4の実装範囲と残課題
- [v0.3の契約案](docs/api-security-design/06_Security_Design_IR_v0.3.md)、[C6実装契約](docs/api-security-design/08_Security_Design_IR_v0.3_C6.md)、[縦断検証計画](docs/api-security-design/07_v0.3_縦断検証計画.md) — 外部参照と変更影響・再評価を初期プロファイルで実装
- [CI証拠パイロット](docs/api-security-design/09_Security_Design_IR_CI_Pilot.md) — 署名付き観測の取り込みと候補Gateの実行手順

本リポジトリのIRは独自の試行仕様です。試作テストの成功は実システムの安全性やv0.2全面適合を意味しません。

2026-11-07の[凍結監査](security-ir-v02-prototype/EVALUATION-2026-11-07.md)では全69件、CT-001〜026が成功。合成3ケースの欠陥42/42と証拠再評価12/12を検出しました。規範本文・真正な証拠・承認権限・ReleaseDecisionなどが未完了のため、v0.2全面凍結とRC確定は見送っています。

2026-11-23の[C5初期実装](security-ir-v02-prototype/EVALUATION-2026-11-23.md)では全93件、CT-027〜030を含む追加24件が成功。その後の[C6実装と縦断検証](security-ir-v02-prototype/EVALUATION-2026-11-23-C6.md)では全132件、CT-031〜035を含むC6追加39件が成功しました。申告された認可変更から再評価計画、新証拠・保証評価、候補Gate再判定までを合成IRで確認しています。

2026-11-30にC5へOpenAPI YAMLと同一文書内のPath Item参照を追加し、全137件とC6の縦断検証が成功しました。[適合性記録](security-ir-v02-prototype/CONFORMANCE.md#c5のyamlとpath-item参照2026-11-30)

## 変更履歴

- 2026-11-02: 設計文書、試作、適合性記録への案内を追加。
- 2026-11-07: 参照チャット⑯〜⑱からv0.3の契約案と検証計画を整理。
- 2026-11-23: C5の限定実装・CLI・テスト・検証結果を追加。
- 2026-11-23: C6の変更影響分析・再評価計画・候補Gate接続と縦断検証を追加。
- 2026-11-30: C5のOpenAPI resolverをYAMLと同一文書内のPath Item参照に拡張。
