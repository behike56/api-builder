# Security Design IR 試作の作業手順

- このディレクトリで `make test` を実行する。仮想環境がなければ `make setup` で作成する。
- CLI の入口は `cmd/ir/main.py`、GitHub Actions の観測処理の入口は `cmd/ci_pilot/main.py`。評価処理とスキーマは `src/security_design_ir/` に置く。
- 合成フィクスチャは `testdata/`、再実行結果は `reports/current/` に置く。監査と縦断検証の入口は README を参照する。
