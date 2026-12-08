# uncanon

**AI の「教科書通りの無難な平均解」を破り、実測で前提を疑うための Agent Skill。**  
*An Agent Skill for breaking canonical averaging, stripping hidden XY assumptions, and testing orthogonal mechanisms against real-world baselines.*

AI コーディングツールに「速くしたい」「既存 OSS や製品の限界を超えたい」と相談すると、学習データの平均的な定石（Canonical Averaging）に吸い寄せられて構造的な天井を破れないことがあります。`uncanon` は、依頼の奥にある隠れた前提を剥がし、直交する別原理を導き、最小の反例ペア試験で現実にぶつけて検証するためのスキル＋補助 CLI（Python 標準ライブラリのみ）です。

---

## 主な特徴 / Highlights

- **1ターン目の反アンカリング構造（Light Gear）**：
  - 依頼原文から「達成したい結果（Goal）」と「指定された手段（How）」を分離（XY 問題の解体）。
  - 強い現行策（`Baseline 0`）・枠内の別解（`Candidate 1`）・操作上の制約をずらす枠外の別解（`Candidate 2`）を直交させて比較し、最小の反例ペア試験を設計します。
- **2ターン目以降の停滞検知 ＆ ブラインド外部批評（Deep Gear）**：
  - 同梱の補助 CLI `scripts/kit.py` が進捗（binding-gate 指標）を記録し、同じ壁で 2 ラウンド連続停滞したら自動でクリーンルーム相談へ切り替えます。
  - 実装語やファイル名を伏せた問題文だけを外部ワーカーへ渡し、さらに第 2 ステージで独立した批評者（`critic`）に反論させる 2 段階構成をサポートします。
- **依存ゼロ・Fail-Closed 設計**：
  - `scripts/kit.py` は **Python 3.10+ 標準ライブラリのみ** で動作します。
  - 平文 API キーの設定を拒否（環境変数参照のみ許可）、機密パターン自動マスク、プライバシーレベル（`L1`/`L2`/`L3`）に応じた外部送信ブロック、証拠ファイルの SHA-256 封印（`freeze`）を備えています。

---

## 導入方法 / Installation

Agent Skills 対応ツール（Claude Code / Codex / Antigravity / OpenCode など）で利用できます。

```bash
# skills CLI を使う場合
npx skills add shirakawaritsu/uncanon
```

手動で配置する場合は、このリポジトリを各ツールのスキルディレクトリ（例：`~/.agents/skills/uncanon` や `~/.claude/skills/uncanon`）へ配置してください。

---

## 実戦例 / Case Studies

- **via0（OpticalLink Gen-5 光学転送エンジンの高速化）**
  - デモ：https://via0.lolipop-now.app/
  - リポジトリ：https://github.com/shirakawaritsu/via0
  - サーバー不要・外部通信 0 B で PC 画面の光からスマートフォンへファイルを送る Web アプリの開発中、WebAssembly 受信処理の 60fps 予算（16.67 ms）を破るボトルネック突破のために `uncanon` を自作・投入しました。
- **同梱の実測見本（2,000 ファイル変更検知：248 ms → 38 ms・見逃し 0/200）**
  - [references/sample-case.md](./references/sample-case.md)

---

## 補助 CLI（`scripts/kit.py`）

```bash
python scripts/kit.py doctor      # 環境・利用可能 CLI / MCP の確認
python scripts/kit.py init        # ケース作成・更新（--json-stdin）
python scripts/kit.py checkpoint  # 実測指標の記録と停滞判定
python scripts/kit.py prompt      # 手動コピー用の中立プロンプト生成
python scripts/kit.py run         # クリーンルーム発散 + 独立批評の実行
python scripts/kit.py freeze      # 証拠ファイルの SHA-256 封印・検証
```

外部ワーカーを使う場合は [assets/config.example.json](./assets/config.example.json) を参考に、ユーザー側のローカル設定ファイル（`~/.config/uncanon/config.local.json` または `~/Documents/uncanon/config.local.json`）を作成してください。外部ワーカーなし（Solo モード / 手動 `kit.py prompt`）でもそのまま動作します。

---

## ライセンス / License

[MIT License](./LICENSE) — Copyright (c) 2026 白川 律 (shirakawaritsu)
