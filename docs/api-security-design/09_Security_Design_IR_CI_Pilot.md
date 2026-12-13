# Security Design IRのCI証拠パイロット

注文キャンセルAPIの `VC-001` を対象に、GitHub Actions上のHTTP観測から候補Gateまでを接続する。テスト用の注文と主体を使い、ループバックで実行する。所有者の取消ではHTTP 204と状態遷移を確認し、別テナントの注文ではHTTP 403と状態の維持を確認する。

## 証拠の発行と検証

1. `main` のレビュー済みコミットでワークフロー `security-ir-ci-pilot.yml` を手動起動する。実行ジョブはHTTPステータスと注文状態、操作・検証条件、対象コミット、run、attempt、OpenAPIのSHA-256、観測時刻を保存する。
2. 署名ジョブはマニフェストにSLSA build provenanceの署名を付け、manifestとSigstore bundleを同じ成果物に保存する。期待結果と異なる観測も保存したうえでワークフローを失敗させる。通信障害などで観測が完了しなければマニフェストを発行しない。
3. 評価者は、候補コミットとrun・attemptを独立に選び、SigstoreルートをGitHub CLIで取得する。取り込み時とGate実行時に、署名、実ファイルのダイジェスト、発行元workflow、ソース・署名側コミット、`main`、GitHubホストのランナーを検証する。検証済み証明書のリポジトリIDとrunのURIを、評価者が選んだ対象と照合する。
4. Gateは署名済み観測から導出したEvidence、検証活動、`VC-001`への関係、候補コミット、OpenAPIのダイジェストを照合する。テスト合格後も、適用性評価と保証レビューを要求する。

署名の信頼境界は指定したレビュー済みworkflowとコミット。研究用APIの証拠を対象とし、本番の認証、承認者権限の認証、組織としてのリリース承認は後続の設計対象とする。[GitHubのArtifact Attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations) · [GitHub CLIの検証条件](https://cli.github.com/manual/gh_attestation_verify)

## 再現手順

`security-ir-v02-prototype` から実行する。`run_id`、`attempt`、`commit` には、評価対象として選んだrun・attemptとレビュー済みのコミットSHAを設定する。ローカルで取得する証拠と評価結果は `reports/current/ci-pilot/` にrun・attemptごとに保存する。再実行する場合は、同じattemptの観測と署名を得るためにワークフロー全体を再実行する。

```bash
report_dir="reports/current/ci-pilot/$run_id-$attempt"
mkdir -p "$report_dir"
gh run download "$run_id" --repo behike56/api-builder \
  --name "pilot-evidence-$run_id-$attempt" --dir "$report_dir/evidence"
gh attestation trusted-root --hostname github.com > "$report_dir/trusted-root.jsonl"

jq -n --arg commit "$commit" --argjson runId "$run_id" --argjson runAttempt "$attempt" \
  '{repository:"behike56/api-builder", repositoryId:"1442853346",
    workflow:".github/workflows/security-ir-ci-pilot.yml", sourceRef:"refs/heads/main",
    $commit, $runId, $runAttempt}' > "$report_dir/ci-trust.json"

ci_inputs=(
  --ci-manifest "$report_dir/evidence/manifest.json"
  --ci-bundle "$report_dir/evidence/bundle.json"
  --ci-trust-policy "$report_dir/ci-trust.json"
  --ci-trusted-root "$report_dir/trusted-root.jsonl"
)
.venv/bin/python cmd/ir/main.py ci-evidence "${ci_inputs[@]}" --output "$report_dir/imported.json"
jq .document "$report_dir/imported.json" > "$report_dir/candidate.json"
jq .coveragePolicy "$report_dir/imported.json" > "$report_dir/coverage.json"
.venv/bin/python cmd/ir/main.py release-gate "$report_dir/candidate.json" --profile ci-pilot \
  --candidate RC-001 --coverage-policy "$report_dir/coverage.json" --catalogs testdata/catalogs.json \
  --artifact-root testdata/v03 "${ci_inputs[@]}" --output "$report_dir/gate.json"
```

`ci-evidence` は署名を検証できた完了観測を取り込む。実測上の不合格も履歴として保存できるため、この場合は取り込みが終了0、出力の `check` が `fail` になる。候補評価では `blocked` になる。

合格観測の初回評価は `review-required`。適用性を確認した評価者が、対象コミットと取り込んだEvidence IDに結ぶ `EvidenceValidityAssessment` を追加する。次の評価の `ciEvidence.assuranceBasisDigest` を使い、同じコミット・設計版に対する `AssuranceAssessment` に論証の確認結果と `reviewedBy` を記録する。Finding・Risk・変更一覧の完全性も評価者が確認して候補に記録する。すべての必須条件が成立すると候補は `ready` になる。新しい観測は新しいEvidence IDを持ち、旧レビューを引き継がない。

| 観測または判定条件 | Gateへの反映 |
| --- | --- |
| テスト不合格、署名の拒否、対象の不一致 | `blocked` |
| 証拠の取得不能、未完了、検証器の障害 | 必須チェックが `unknown` |
| 証拠は合格、適用性または保証のレビューが未完了 | `review-required` |
| 重大なFindingあり | 他のチェックにかかわらず `blocked` |

## 後続の設計

1. C5でGitコミットと参照閉包の版を固定し、OpenAPI全体の妥当性検査を設計する。C6で実差分の列挙範囲と未確認部分を記録する。
2. C1〜C3の構造・状態遷移、子Claim、証拠の独立性・適用性を規範化し、独立適合性試験を定義する。
3. C4で必須Claim・Finding・Riskの網羅性、承認者の権限、ReleaseDecisionの発行と失効を設計する。[適合性記録](../../security-ir-v02-prototype/CONFORMANCE.md)
