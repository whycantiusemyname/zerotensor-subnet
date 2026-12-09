# ZeroTensor — 2026 Bittensor Global Hackathon (Track 1: Build a Subnet) 状态台账

- **项目名称**：**ZeroTensor**（Verifiable Zero-Knowledge ML Inference Subnet — 赛场唯一 `Privacy & Zero-Knowledge` 赛道子网）
- **严格锁定赛道**：**Track 1 — Build a Subnet**（`$11,000` 纯 USDC 奖池：1st `$7,000` / 2nd `$2,000` / 3rd `$1,000` + 10×`$100`，揭榜 30 天内链上直发无锁仓；严禁碰 Track 2/3）
- **截止时间**：`2027-01-12 23:59 UTC+8`（`2027-01-16` 揭榜）
- **当前状态**：✅ **完整工程、正式博弈论规范、独立密码学对抗审计与全量 P0/P1/P2 修复、21/21 单测、7 类攻击红队基准图表、以及 WSL2 Docker `subtensor-localnet` 真链 E2E（含 CRv3 `commit_weights` 上链 + `verify-receipt` 0.0 误差复验）全部绿灯完成！** 等待用户完成 2 项人工前置操作后即可一键部署 Finney Testnet 并提交 HackQuest。
- **最后更新时间**：2026-12-09 23:48 UTC+8

---

## 1. 竞品拆解与差异化定位（实访 HackQuest 全量 12 个 Track 1 项目）

- 已实访 `https://www.hackquest.io/hackathons/2026-Bittensor-Global-Hackathon` 完整抓取规则、6 位评委名单（Bitstarter / General Tensor / Yuma Group / Dendrites SN114 / Score SN44 / Openroboto SN80）及全部 12 个 Track 1 竞品（`Vantage`, `Tensile`, `CycleTithe`, `Specwright`, `Ribosome`, `Sabi`, `TaoTell`, `GridBand`, `VeriSignal`, `herdcast`, `TRACEWARDEN`, `Mona`）。
- **核心真空发现**：预测市场已拥挤 4 个、Web3/DeFi 安全已拥挤 3 个，而官方 7 大方向之一的 **Privacy and Zero-Knowledge** 目前为 **0/12 空白**。
- 详细分析见 `docs/COMPETITIVE_ANALYSIS.md` 与 `docs/INCENTIVE_MECHANISM.md`。

---

## 2. 已完成实测成果与核心指标

1. **真实零可信设置 ZK-ML 密码学引擎（`zerotensor/crypto/` + `zerotensor/ml/`）**
   - 基于 `secp256k1` (`libsecp256k1`/`coincurve`) NUMS 哈希到曲线 Pedersen 承诺 + 2 阶/3 阶 Libra ZK-Sumcheck + $O(1)$ Okamoto 平方 Sigma 协议 + BLAKE2b-512 矿工热键绑定 Fiat-Shamir；完整证明 2 层量化神经网络推理且泄露 **0 bit** 私有输入与隐藏层激活值。
   - **真实基准（24 任务批次，多核优化 Prover vs 基线 Prover vs CPU 确定性 Verifier）**：
     - `credit-risk-v1` (16→16→4)：基线 `8.82 ms` → 优化 **`3.26 ms`（2.70× 加速）** | 验证 `8.09 ms` | 证明 `10.3 KB`
     - `clinical-triage-v1` (32→32→4)：基线 `11.42 ms` → 优化 **`3.52 ms`（3.24× 加速）** | 验证 `12.75 ms` | 证明 `14.8 KB`
     - `agent-guard-v1` (32→64→8)：基线 `17.43 ms` → 优化 **`5.07 ms`（3.44× 加速）** | 验证 `18.92 ms` | 证明 `20.1 KB`
2. **7 类红队攻击仿真与量化图表（`assets/zerotensor_benchmarks.png` + `assets/redteam_metrics.json`）**
   - Proof Copier / Forged Logit / Precomp-Replay / Selective Non-Reveal / Late Front-Run：**全员 `0.0%` 奖励捕获**（前 4 类触发 2-epoch 持久化罚没冷却）。
   - Sybil 算力拆分（1×→8×）：ZeroTensor 严格凸激励（$\gamma=2.0$）将攻击者总份额从 `87.3%` 压垮至 **`0.0%`**（对比朴素均分被窃取 `88.9%`）。
   - 懒惰/过期 Weight-Copying 验证者（Yuma + CRv3）：单位质押分红损失 **`-49.77%`**。
   - 停滞期自动 UID 0 销毁：稳态最优矿工 **`0.0%` 误烧**，退化期平滑升烧，空转期 **`100.0%` 烧往 UID 0**。
3. **WSL2 Docker `subtensor-localnet:devnet` 真实 Bittensor v11.3.8 链上端到端验证（`receipts/localnet_e2e_proof.json`）**
   - 真实链上创建子网 **NetUID 2**（`26-0003`）、设置链上身份 `"ZeroTensor"`（`34-0002`）、开启 `commit_reveal_weights_enabled=True`（`47-0002`）与 `yuma3_enabled=True`（`52-0002`）、激活排放 `start_call`（`60-0002`）、注册 5 个神经元（UID 0..4）、4 矿工链上 `set_channel_commitment`（`327-0002`..`330-0002`）、验证者清空 2 个作弊矿工并成功上链 CRv3 `commit_weights:332-0002`（UID 1 = `0.8449836` / UID 2 = `0.1550164` / UID 3,4 = `0.0`）。
   - 独立第三方 CLI 复验 `zerotensor verify-receipt receipts/localnet_e2e_epoch_1.json`：**`exact_bit_match: true`, `max_abs_weight_diff: 0.0`**。
4. **独立对抗性安全与密码学审计修复记录（全部 P0/P1/P2 已清零并回归 21/21 绿灯）**
   - **P0-1**：修复 `output_logits` 模 $N$ 等价（`v + N` 劫持 `argmax` 分类伪造）漏洞，验证端强制居中域范围约束 `-(N//2) <= v <= N//2`。
   - **P0-2**：修复链上 commitment 读取支持历史块快照锚定（`snapshot_block`）+ 拒绝 `commit_block < open_block` 提前提交。
   - **P0-3**：将 Drand `/public/latest` 改为基于定稿块时间戳的确定性 Quicknet 轮次计算 `/public/{round}` + 校验 `sha256(sig) == randomness` + 混入 Subtensor 区块哈希。
   - **P0-4**：修复 Standing Champion 销毁比较基准（改为与衰减后 `decayed_champ` 比较 + 平衡轮换模型池），消除稳态 100% 最优矿工被误烧 15% 的问题。
   - **P0-5**：在 `EpochAuditReceipt` 中序列化完整 `incentive_config`、`model_ids`、`uid0_burn_uid` 与 `receipt_sha256`，CLI 独立复验误差归零（`0.0`）。
   - **P1/P2**：Gateway 未知客户端默认余额改 `0.0` + 线程锁 + 输入限幅 + 上下文固定；`score_epoch` 增设解析前 DoS 上限与 `u16` 最大余数确定性量化；256-bit Batch Root；严格小写规范 Hex 防延展性；`testnet_deploy.py` 核对 `owner_coldkey` 防并发注册竞态。
   - **密钥安全自查**：全仓零助记词、零私钥、零冷热钱包文件提交，`.gitignore` 已全覆盖。

---

## 3. 需要用户本人手动完成的 2 项极简前置操作（唯一阻塞项）

> ⚠️ 出于安全与合规红线，以下 2 项涉及真人 Discord 领水与 HackQuest 账号/钱包登录，须由您本人操作；**切勿将任何助记词或私钥粘贴进聊天或 Git 仓库！**

### 操作 1（最高优先级 — 尽早排队防 1 月初枯竭）：申请 Bittensor Testnet `tTAO`
1. 在本机 WSL2 或终端先创建一个**仅供测试网使用的空冷热钱包**（使用 `btcli wallet create` 或 `btcli wallet new_coldkey --wallet.name zt_testnet` + `new_hotkey`），妥善离线保管助记词，仅复制公开的 **`coldkeypub` SS58 地址**（`5...` 开头）。
2. 加入官方 **Bittensor Discord**（从 `https://docs.learnbittensor.org` 或 `https://bittensor.com` 进入），前往 **Testnet Faucet / Requests for Testnet TAO** 频道（也可留意 HackQuest 赛事 Telegram 群 `https://t.me/+duYu3Ym-dNIwMzFl` 中主办方定向发放的 Testnet TAO 表单），按置顶指引提交您的测试网公开 SS58 地址领取足够注册子网的 `tTAO`（建议预留 `> lock_cost + 5 tTAO` 用于注册子网 + 1 验证者 + 3~4 个测试矿工）。
3. 领到 `tTAO` 后，运行本仓自带的安全检测与一键部署脚本即可拿到真实 **Testnet NetUID**：
   ```bash
   # 先 dry-run 查余额与当前 lock_cost（绝不打印任何密钥）
   python scripts/testnet_deploy.py --wallet-name zt_testnet --dry-run
   # 余额充足后一键部署并生成 receipts/testnet_netuid_<N>_proof.json
   python scripts/testnet_deploy.py --wallet-name zt_testnet --github-url <您的公开GitHub仓库URL>
   ```

### 操作 2：HackQuest 赛事报名与最终交付准备（截止 `2027-01-12 23:59 UTC+8`）
1. 登录 `https://www.hackquest.io/hackathons/2026-Bittensor-Global-Hackathon`，点击 **`Start Register`** 完成报名并**严格选择 Track 1: `Build a Subnet`**（同时可加官方 Telegram 群获取实时 Testnet 水龙头与评审公告）。
2. 将本仓库推送至公开 GitHub 仓库（推送前可再核验 `git status` 确保无私钥/钱包文件）。
3. 最终提交时需填报的 5 项官方交付物（本仓均已备齐模板/产物）：
   - **Project Overview & Track Selection**：`ZeroTensor` — Track 1 (`Build a Subnet`)
   - **GitHub Repository & Working Prototype**：您的公开 GitHub 链接（已含 `README.md`、完整代码、21/21 测试、本地链回执与红队图表）
   - **Testnet Deployment (Track 1 必填)**：完成操作 1 后生成的真实 **Finney Testnet `NetUID`**（以及多轮验证后的链上回执 `receipts/testnet_netuid_<N>_epoch_*.json`）
   - **Short Pitch**：直接使用本仓 `PITCH.md`
   - **Demo Video**：录一段 2–3 分钟产品演示（展示 `zerotensor demo`、`zerotensor verify-receipt`、4 联红队图表、以及 Finney Testnet NetUID 链上权重查询），拿到 Testnet `NetUID` 后可由我帮您写逐秒口播脚本与录屏命令！

---

## 4. 下一步计划
- 一旦用户领到 `tTAO` 并告知测试网钱包名称，立即执行 Finney Testnet 实网注册、开启 CRv3/Yuma3、跑通多 Epoch 真实链上诚实矿工 + 对抗矿工实测、导出公开可复验的 `receipts/testnet_netuid_<N>_epoch_1.json` 并补充 2 分钟 Demo 脚本与最终提交材料。
