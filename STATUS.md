# ZeroTensor — 2026 Bittensor Global Hackathon (Track 1: Build a Subnet) 状态台账

- **项目名称**：**ZeroTensor**（Verifiable Zero-Knowledge ML Inference Subnet — 赛场唯一 `Privacy & Zero-Knowledge` 赛道子网）
- **严格锁定赛道**：**Track 1 — Build a Subnet**（`$11,000` 纯 USDC 奖池：1st `$7,000` / 2nd `$2,000` / 3rd `$1,000` + 10×`$100`，揭榜 30 天内链上直发无锁仓；严禁碰 Track 2/3）
- **截止时间**：`2027-01-12 23:59 UTC+8`（`2027-01-16` 揭榜）
- **当前状态**：🏆 **Plan B 冲冠外科手术 100% 实盘落地！（真实 UCI 数据集 + GKR 链式验证提速 + 双验证者 HTTP Axon + 真实 Yuma 分红 + Subtensor EVM Chain 945 合约全绿）**
  - **Finney Testnet `NetUID 699` 真实 Yuma 揭示与双验证者 HTTP Axon 实盘**：
    - 链上自动揭示 CRv3 权重 `[[1, 65535], [2, 5379]]` + **真实 Yuma Alpha 排放**（`UID 1 = 136.4049 α`, `UID 2 = 11.1959 α`, `UID 3 抄袭者 = 0.0 α`，归档至 `receipts/testnet_netuid_699_yuma_revealed.json`）；
    - Epoch 3 真实跨进程 HTTP Axon（3 个独立 OS `zerotensor miner` 进程）+ **双验证者 (`UID 0` & `UID 2`) 比特级一致双上链 CRv3**：`commit_weights:8627324-0006` & `commit_weights:8627326-0006`（`receipts/testnet_netuid_699_axon_epoch_3.json` 复验误差 `0.0`）+ Gateway 真实远程 HTTP 路由；
  - **Subtensor EVM Testnet (Chain ID `945`) 实网智能合约**：
    - `contracts/ZeroTensorHub.sol` 已部署于 **`0x558B1C9a46Ce687a5049f48596679279250F5220`**（`0x544d0571732d...`），实调原生 `IMetagraph (0x0802)` & `IAlpha (0x0808)` 预编译，锚定 Epoch 1/2 回执并完成 80/15/5 链上结算（`receipts/subtensor_evm_chain945_proof.json`）；
  - **真实 UCI 公开数据集 QAT + GKR-Chained 验证反转提速**：
    - UCI German Credit (`74.00%`, AUC `0.7720`) / UCI Wisconsin Breast Cancer (`99.12%`, AUC `0.9957`) / UCI Phishing Websites (`95.25%`, AUC `0.9917`, 4,736 MACs)；
    - 严格同核对比：**1-Core Verifier 比 1-Core Prover 快 1.07×–1.50×**（`22.55ms → 15.08ms`），4-Core Prover 吞吐 `3.03×–3.14×`；29/29 pytest + 全部 4 份链上回执 `0.0` 误差复验全绿；
  - **战略文档与边界诚实度**：修正 `docs/COMPETITIVE_ANALYSIS.md` + 新增 `docs/LIMITATIONS.md` + 正面回应 SN2 (Omron) 2026年10月转向教训。
- **最后更新时间**：2026-12-10 10:45 UTC+8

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

## 3. 交付与上链里程碑（全部核心前置已完成！）

- [x] **HackQuest 报名**：已以 `Guoding Li` / GitHub `whycantiusemyname` 完成 **2026 Bittensor Global Hackathon** 报名（`Successfully Registered`）。
- [x] **Finney Testnet `tTAO` 领水与实网子网部署**：
  - 公开冷钱包 `5DqoVjafFh4dukLvnfu9VygD3biq3oX687q3QQrq9EkjJE8B` / 热键 `5Gx7E8Su2Uhf8fCWV2axoAkEMY4KpLrtBW4sZsWasHWyjXE5`（绝无任何私钥/助记词入库）。
  - 已在真实 **Bittensor Finney Testnet** 注册并激活 **`NetUID 699`**（区块 `#8626125` · 链上身份 `"ZeroTensor"` 交易 `8626126-0007` · 状态 `STARTED` · `commit_reveal_weights_enabled=True` · `yuma3_enabled=True`），实网证据见 `receipts/testnet_netuid_699_proof.json` 与 `receipts/testnet_netuid_699_epoch_1.json`（`zerotensor verify-receipt` 误差 `0.0`）。
- [x] **公开 GitHub 仓库与 CI 全绿**：`https://github.com/whycantiusemyname/zerotensor-subnet`（GitHub Actions `ZeroTensor CI` 21/21 测试 + 双回执 0.0 误差复验全绿）。
- [x] **1080p 英文配音 Demo 视频**：已发布至 `https://github.com/whycantiusemyname/zerotensor-subnet/releases/tag/v0.1.0`（直链 `zerotensor_demo.mp4`）。
- [x] **实时 CRv3 `commit_weights` 上链**：已成功广播并打包至 Finney Testnet `NetUID 699` 真实链上交易 **`commit_weights:8626230-0006`**（Drand Quicknet 轮次 `#34684608` · 区块 `#8626227` · `zerotensor verify-receipt` 误差 `0.0`）！
- [x] **三大冲冠升级 100% 实盘落地**：
  1. 真实 QAT 量化训练模型（`96.20% / 90.67% / 88.38%`）；
  2. GitHub Pages 交互式验证控制台已上线（`https://whycantiusemyname.github.io/zerotensor-subnet/`）；
  3. Finney Testnet `NetUID 699` **4 节点多矿工实盘对抗**成功上链（3 笔 `set_channel_commitment` `8626577-0006`..`8626579-0006` + `UID 3` 抄袭清零 + CRv3 **`commit_weights:8626581-0008`** + `0.0` 误差独立复验）。
- [ ] **HackQuest Track 1 终审提交**（填好项目页与表单后由用户最终确认点击 Submit）。

---

## 4. 下一步计划
- 渲染并发布 `v0.2.0` 终版 1080p 演示视频，填充 HackQuest 项目页与 Track 1 提交表单交由用户终审提交。
