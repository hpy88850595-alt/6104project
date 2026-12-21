# 后量子密码项目：用格攻击破解小参数的 NTRU 与 Kyber

本项目实现了两种基于格（lattice）的后量子公钥加密算法，并用**格约减（LLL / BKZ）**在小参数（baby parameters）下恢复私钥、解密密文：

| 方案 | 地位 | 底层困难问题 | 攻击 |
|---|---|---|---|
| **NTRUEncrypt** | 1998 年提出，NIST PQC 第三轮决赛算法 | NTRU 问题（多项式环上的短向量） | Coppersmith–Shamir 格攻击 |
| **Kyber（简化版）** | NIST 正式标准 ML-KEM（FIPS 203，2024） | Module-LWE | Primal attack（Kannan 嵌入） |

两种方案用的是**同一种攻击思路**：把私钥写成某个格里的一个"异常短"的向量，再用格约减把它找出来。

项目还做了**攻击本身的优化**：从固定块大小的 BKZ 升级到**渐进式 BKZ（progressive BKZ）+ 剪枝策略**，
把能攻破的参数从 NTRU N=107 推到 **N=127**，Kyber n=52 推到 **n=64**。

## 文件

| 文件 | 作用 |
|---|---|
| `ntru.py` | NTRU 实现：密钥生成、加密、解密、文本 ↔ 三进制编码 |
| `attack.py` | NTRU 格攻击：构造格 → 格约减 → 恢复私钥 → 解密 |
| `kyber.py` | 简化版 Kyber（Kyber.CPAPKE）：q = 3329，CBD 噪声，文本分块加密 |
| `kyber_attack.py` | Kyber primal 攻击：Module-LWE 展开 → Kannan 嵌入 → 恢复 s → 解密 |
| **`lattice.py`** | **共用的格约减引擎**：渐进式 BKZ、剪枝策略、浮点精度选择、块大小预测 |
| `demo.py` | **展示用**：依次现场破解 NTRU 和 Kyber |
| `ntru_experiment.py` / `kyber_experiment.py` | 参数扩展实验，输出 `*_results.csv` |
| `*_results_v1.csv` | 旧版攻击（固定块大小 BKZ-10/20/30）的结果，用于对比 |
| `plot_results.py` | 画新旧攻击的对比图 `attack_scaling.png` |

## 运行

```bash
pip install -r requirements.txt
# BKZ 块大小超过 30 需要 fplll 的剪枝策略文件，见下方"环境"一节

python3 demo.py            # 展示用：两个攻击各约 0.5 秒
python3 demo.py big        # 大参数版（NTRU N=107、Kyber n=52，各约 25–35 秒；建议提前录屏）
python3 demo.py max        # 最大参数版（NTRU N=127、Kyber n=64，NTRU 约 2.5 分钟、Kyber 最多约 5 分钟；建议提前录屏）

python3 ntru.py            # NTRU 正确性测试（200 次随机加解密）
python3 kyber.py           # Kyber 正确性测试（200 次随机加解密）
python3 attack.py 127      # 单独攻击 NTRU，参数 N
python3 kyber_attack.py 64 2   # 单独攻击 Kyber，参数 n k

python3 ntru_experiment.py 2 600    # 参数实验：2 组密钥，每组最多 600 秒
python3 kyber_experiment.py 2 600
python3 plot_results.py
```

---

## 1. NTRU

- 环：R = Z[x]/(x^N − 1)，参数 N（素数）、p = 3、q（2 的幂）、d
- 私钥：f ∈ T(d+1, d)（三元多项式，需在模 p、模 q 下可逆），g ∈ T(d, d)
- 公钥：h = f⁻¹ · g (mod q)
- 加密：e = p · r · h + m (mod q)，r 为随机三元多项式
- 解密：a = f · e (mod q，居中) → m = f_p⁻¹ · a (mod p，居中)

q 按 `q > 2(8d+1)` 选取，保证解密不会失败。

**攻击**：由 h = f⁻¹g 得 f · h ≡ g (mod q)，所以 (f, g) 位于 2N 维格

```
L = [ I_N   H    ]     H = h 的循环矩阵（第 i 行 = x^i · h）
    [ 0    q·I_N ]
```

(f, g) 的长度约为 √(4d)，而格中"典型"最短向量长度（高斯启发式）约为 √(N·q / (πe))，大得多。
格约减找到 (f, g) 或它的旋转 x^k·(f, g)。**旋转同样能解密**：若 f′ = x^k·f，则
f′·e = x^k·(f·e)，整条解密链路只是把所有系数循环移位 k 位，最后得到 x^k·m，
再用同样的旋转还原即可——所以攻击者拿到任何一个旋转都等于拿到了私钥。

## 2. 简化版 Kyber（Module-LWE）

- 环：R_q = Z_q[x]/(x^n + 1)，**q = 3329（与真实 Kyber 相同）**，模块秩 k，噪声 CBD(η=2)
- 密钥：A ← 均匀随机的 k×k 多项式矩阵，s, e ← CBD；公钥 (A, t = A·s + e)，私钥 s
- 加密：r, e₁, e₂ ← CBD；u = Aᵀr + e₁，v = tᵀr + e₂ + ⌈q/2⌉·m
- 解密：w = v − sᵀu ≈ ⌈q/2⌉·m + 小噪声，按系数离 0 近还是离 q/2 近判断每个比特

与真实 Kyber 的区别：真实 Kyber-512 用 n = 256、k = 2（模块维度 512），并且会压缩 u、v，
最终的 ML-KEM 还在外面套了 Fujisaki–Okamoto 变换以达到 CCA 安全。本项目保留了完全相同的代数结构，只把 n 调小。

**攻击（primal attack）**：

1. **展开模块**：多项式乘法 a·s mod (x^n+1) 等于"负循环矩阵 × 向量"，
   所以 t = A·s + e 变成普通 LWE：t = A′·s + e (mod q)，A′ 大小为 nk × nk。
2. **Kannan 嵌入**：构造维度 2m+1（m = nk）的格

```
[ q·I_m    0     0 ]
[ −A′ᵀ    I_m    0 ]
[  tᵀ      0     1 ]
```

   其中的整数组合 (最后一行) + Σ sⱼ·(中间第 j 行) + (若干 q 行) = (e, s, 1)，
   因为 e、s 的系数都在 [−2, 2]，所以这是一个非常短的向量。
3. 格约减找到它后，从中间部分读出 s，验证 t − A′s mod q 是否很小，再用 s 解密。

---

## 3. 攻击优化：从固定 BKZ 到渐进式 BKZ

最初的版本（v1）是：先跑 LLL，失败就**从头**跑 BKZ-10，再从头跑 BKZ-20、BKZ-30。
这个版本在 NTRU N=107、Kyber n=52 就到头了，而且**块大小被硬卡在 30**——
因为 fpylll 跑块大小超过 30 时需要 fplll 的剪枝策略文件（`default.json`），默认环境里没有。

v2 做了三处改进（都在 `lattice.py`）：

**(a) 装上剪枝策略**
把 fplll 的 `strategies/default.json` 放到 `/project/local/share/fplll/strategies/`，
之后 `BKZ.Param(..., strategies=BKZ.DEFAULT_STRATEGY)` 就能使用块大小 40、50 甚至更高。

**(b) 渐进式 BKZ**
不再每次从头开始，而是**保留同一组基**，让块大小按 4 → 8 → 12 → … → 60 逐级上升，每一级结束后检查是否已经解出。
每一轮都从一组已经约减得不错的基出发，所以达到块大小 b 的总代价远低于直接跑一次 BKZ-b，
而且往往在比理论预测更小的块大小就能解出来。

**(c) 浮点精度按维度选定，中途不切换**
这一条是调试中发现的一个**真实的坑**：
- `double` 在维度约 200 以上会抛出 `infinite loop in babai`；
- `long double` 能撑到约维度 260，但在更大的块大小上也会失败；
- 最初的代码在 `long double` 失败后，**在同一组已被部分修改的基上**重试 mpfr，
  结果直接把解释器打成 **段错误（SIGSEGV）**。

原因是 fplll 中止约减后基处于半约减的中间状态，此时换一种浮点类型继续操作会破坏内部状态。
修正后的做法：**一开始就按格维度选定浮点类型**（维度 > 260 用 mpfr，否则用 long double），
中途绝不切换；一旦 fplll 中止，就干净地停下来并报告，而不是在坏掉的基上继续。

## 4. 实验结果

每组参数用 2 对独立密钥；每次成功后都用恢复的私钥解密一条新密文来验证。

**NTRU**（v1 上限 N=107，v2 到 N=127）

| N | 格维度 | q | 成功方法 (v2) | 平均时间 | v1 |
|---|---|---|---|---|---|
| 31 | 62 | 256 | LLL | 0.02 s | LLL 0.02 s |
| 53 | 106 | 512 | LLL | 0.19 s | LLL 0.24 s |
| 71 | 142 | 512 | LLL | 0.76 s | LLL 0.75 s |
| 79 | 158 | 512 | prog-BKZ-12 | 4.8 s | BKZ-10 4.2 s |
| 89 | 178 | 512 | prog-BKZ-20 | 12.9 s | BKZ-20 11.2 s |
| 97 | 194 | 1024 | prog-BKZ-16/20 | 15.8 s | BKZ-20 14.3 s |
| 107 | 214 | 1024 | prog-BKZ-28 | 39.1 s | BKZ-30 35.0 s |
| **113** | 226 | 1024 | **prog-BKZ-32** | **57.5 s** | 超出 v1 能力 |
| **127** | 254 | 1024 | **prog-BKZ-44** | **154 s** | 超出 v1 能力 |

**简化版 Kyber（k = 2，q = 3329，η = 2）**（v1 上限 n=52，v2 到 n=64）

| n | 模块维度 nk | 格维度 | 成功方法 (v2) | 平均时间 | v1 |
|---|---|---|---|---|---|
| 16 | 32 | 65 | LLL | 0.05 s | LLL 0.06 s |
| 32 | 64 | 129 | LLL | 0.52 s | LLL 0.52 s |
| 40 | 80 | 161 | prog-BKZ-12/16 | 4.1 s | BKZ-10 3.4 s |
| 48 | 96 | 193 | prog-BKZ-16/20 | 10.6 s | BKZ-20 12.2 s |
| 52 | 104 | 209 | prog-BKZ-28/32 | 29.4 s | BKZ-30 28.4 s |
| **56** | 112 | 225 | **prog-BKZ-32** | **41.9 s** | **FAIL** |
| **60** | 120 | 241 | **prog-BKZ-36/44** | **89.2 s** | 超出 v1 能力 |
| **64** | 128 | 257 | **prog-BKZ-44** | **134 s** | 超出 v1 能力 |
| 72 | 144 | 289 | **2 组都未攻破**：跑完 prog-BKZ-48 后超出 1800 s 预算而停止（实际 47–49 分钟） | — | — |

![attack scaling](attack_scaling.png)

**可以看出**：在两种方案的小参数区，v1 和 v2 时间几乎一样（渐进式 BKZ 没有明显变快）；
真正的区别在**能攻到多远**——v1 因为块大小上限 30 而停住，v2 则一直延伸到更高的维度。
也就是说，这次优化买到的不是速度，而是**攻击的射程**。

## 5. 用理论预测验证实验，并外推到真实参数

`lattice.py` 里的 `required_block_size()` 实现了标准的 **"2016 估计"**（primal / unique-SVP）：
当目标向量在最后 b 个 Gram–Schmidt 向量上的投影（长度 √(b/dim)·‖target‖）
短于第 (dim−b) 个 GS 长度 δ^(2b−dim−1)·det^(1/dim) 时，BKZ-b 就能找到它。
其中 δ(b) 用 Chen 的估计式（只在 b ≥ 50 时可靠，所以小块大小区间只报实测值）。

把它用到**真实参数**上：

| 真实方案 | 格维度 | 预测所需块大小 β |
|---|---|---|
| Kyber-512 (ML-KEM-512) | 1025 | **382** |
| Kyber-768 | 1537 | 625 |
| Kyber-1024 | 2049 | 878 |
| NTRU hps2048509 | 1018 | 383 |
| NTRU hps2048677 | 1354 | 543 |

Kyber-512 预测出的 β ≈ 382，与公开文献中对 ML-KEM-512 primal 攻击的估计（β 约 380–406）吻合，
说明这套估计式的实现是对的。

对照本项目的实测：我们在 2 核 CPU 上能完成的最大块大小约为 **44**，耗时已达数分钟；
而真实参数需要 β ≈ 382。BKZ 的代价随块大小**指数增长**（大致为 2^(0.292β) 量级的格筛分复杂度），
382 与 44 之间的差距意味着约 2^100 量级的额外计算量——这远超任何现有算力。

## 6. 结论

1. **两种方案的曲线几乎重合**：格维度 140 以下时 LLL 一秒内就能破解；之后所需块大小稳步上升，
   NTRU 到维度 254、Kyber 到维度 257 时已需数分钟，再往上（Kyber 维度 289）本机跑完 BKZ-48（约 48 分钟）仍未攻下（2 组均失败；理论预测约需 BKZ-58）。
2. **攻击成本随维度指数增长**：时间在对数坐标下近似一条直线。
3. **优化攻击能推进边界，但推不远**：装上剪枝策略加渐进式 BKZ，把射程从维度约 210 推到约 257，
   多推进了约 20%。代价是时间从几十秒涨到几分钟。要再往上，需要的是质的突破而不是工程优化。
4. **实际参数留出了巨大的安全余量**：Kyber-512 需要 β ≈ 382，本项目最多做到 44。
   这正是 NIST 选定这些参数的原因——量子计算机对格问题也没有已知的指数级加速。
5. **安全性完全来自参数规模**：算法本身没有被"破解"，只是小参数下底层格问题太容易。

## 实验环境与说明

- Python 3.13，fpylll 0.6.4，2 核 CPU，无 GPU
- **剪枝策略文件**：块大小超过 30 需要 fplll 的 `default.json`。获取方式：

```bash
git clone --depth 1 --filter=blob:none --sparse https://github.com/fplll/fplll.git
cd fplll && git sparse-checkout set strategies
sudo mkdir -p /project/local/share/fplll/strategies
sudo cp strategies/default.json /project/local/share/fplll/strategies/
```

  （路径以 `python3 -c "from fpylll import BKZ; print(BKZ.DEFAULT_STRATEGY_PATH)"` 的输出为准。）
- 多个 fpylll 进程并行跑会不稳定，实验请串行执行
- 两个实现都是教学版：不是常数时间实现，也没有 CCA 安全封装，**不能用于实际加密**

## 参考

- J. Hoffstein, J. Pipher, J. H. Silverman, *NTRU: A Ring-Based Public Key Cryptosystem*, ANTS 1998
- D. Coppersmith, A. Shamir, *Lattice Attacks on NTRU*, EUROCRYPT 1997
- J. Bos et al., *CRYSTALS-Kyber: a CCA-secure module-lattice-based KEM*, EuroS&P 2018
- NIST, *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*, 2024
- M. Albrecht, R. Player, S. Scott, *On the concrete hardness of Learning with Errors*, J. Math. Cryptology 2015
- E. Alkim, L. Ducas, T. Pöppelmann, P. Schwabe, *Post-quantum key exchange — a new hope*, USENIX Security 2016（"2016 估计"的出处）
- Y. Chen, *Réduction de réseau et sécurité concrète du chiffrement complètement homomorphe*, 博士论文 2013（δ(b) 估计式）
