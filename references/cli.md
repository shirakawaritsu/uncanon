# 補助CLIの使い方

Python 3.10 以上の標準ライブラリだけで動きます。以下はリポジトリ直下での例です。実験用のフォルダは既定で `~/Documents/uncanon/cases/` に作られます。`<case_dir>` は最初の出力にある `case_dir` の値に置き換えてください。

## 記録を作って測定する

```bash
python scripts/kit.py init --slug startup --raw-request "ハッシュ計算を並列化したい" --specified-how "並列化" --goal "変更の見逃しなしで50ミリ秒以内" --clean-problem "起動時に2000ファイルから変更を検出する。現在は約250ミリ秒かかる。"
python scripts/kit.py checkpoint --case "<case_dir>" --wall startup-ms --metric 249 --target 50 --direction lower
python scripts/kit.py init --update --case "<case_dir>" --anomaly "同じ時刻に同じサイズで上書きすると見逃す"
python scripts/kit.py prompt --case "<case_dir>" --role diverge --blind
```

## 記録を続けるときの注意点

- **翌日の再開**　`init --update --slug startup` でも、日付をまたいで該当するケースが1件なら更新できます。同名が複数なら `--slug` の代わりに `--case` で指定します。該当なしの場合、更新は新規作成せずに止まります。新規作成には `--update` を付けません。
- **測定の判定**　指標ごとに単位と方向を固定します。既定では、わずかでも良くなれば改善です。測定の揺れを除くには、その回の `--min-delta` に最小の改善幅を同じ単位で指定します。指定幅ちょうどの改善も数えます。目標の達成は毎回、測定値と目標値を直接比較します。
- **別の AI への相談**　`prompt` は手元で依頼文を表示します。`--blind` は原文・指定手段・元のケースIDを除き、残る説明欄や批評用の提案からファイル名や関数名らしい語を検出すると、依頼文の出力やワーカーの実行を止めます。`BLIND_INPUT_INVALID` が出たら、該当欄を入出力や観測結果で書き直してください。検出には見逃しも誤検出もあります。匿名化や秘密情報の除去は保証しません。
- **外部実行**　[設定例](../assets/config.example.json) を参考に `~/.config/uncanon/config.local.json` を用意し、`python scripts/kit.py doctor` で確認します。新しいケースの既定の機密区分は L2 です。初期設定では、この区分の内容は外部に送信できません。送信先、送る内容、費用を確認してから、許可したワーカーでのみ `python scripts/kit.py run --case "<case_dir>" --role diverge --blind --with-critic` を使ってください。批評には提案の仕組みと前提を渡します。
- **記録の照合**　`evidence/` に測定ファイルを置き、`freeze --case "<case_dir>"` で SHA-256 を記録します。後で `--check` を加えて変更を確認できます。

各コマンドの引数は `python scripts/kit.py <command> --help` で確認できます。回帰テストは `python -B -m unittest discover -s tests -v` で実行できます。外部 AI や普段使っているケースは使いません。

[README に戻る](../README.md)
