# 后量子密码项目：用格攻击破解小参数的 NTRU 与 Kyber

本项目实现了两种基于格（lattice）的后量子公钥加密算法，并用**格约减（LLL / BKZ）**在小参数（baby parameters）下恢复私钥、解密密文：

| 方案 | 地位 | 底层困难问题 | 攻击 |
|---|---|---|---|
| **NTRUEncrypt** | 1998 年提出，NIST PQC 第三轮决赛算法 | NTRU 问题（多项式环上的短向量） | Coppersmith–Shamir 格攻击 |
| **Kyber（简化版）** | NIST 正式标准 ML-KEM（FIPS 203，2024） | Module-LWE | Primal attack（Kannan 嵌入） |

两种方案用的是**同一种攻击思路**：把私钥写成某个格里的一个"异常短"的向量，再用格约减把它找出来。

## 文件

| 文件 | 作用 |
|---|---|
| `ntru.py` | NTRU 实现：密钥生成、加密、解密、文本 ↔ 三进制编码 |
| `attack.py` | NTRU 格攻击：构造格 → LLL / BKZ → 恢复私钥 → 解密 |
| `kyber.py` | 简化版 Kyber（Kyber.CPAPKE）：q = 3329，CBD 噪声，文本分块加密 |
| `kyber_attack.py` | Kyber primal 攻击：把 Module-LWE 展开成普通 LWE → 嵌入格 → 恢复 s → 解密 |
| `demo.py` | **展示用**：依次现场破解 NTRU 和 Kyber |
| `ntru_experiment.py` / `kyber_experiment.py` | 参数扩展实验，输出 `ntru_results.csv` / `kyber_results.csv` |
| `plot_results.py` | 画两种方案的对比图 `attack_scaling.png` |

## 运行

```bash
pip install -r requirements.txt

python3 demo.py            # 展示用：两个攻击各约 0.5 秒
python3 demo.py big        # 大参数版（各需 BKZ-30，约 30–35 秒；建议提前录屏）

python3 ntru.py            # NTRU 正确性测试（200 次随机加解密）
python3 kyber.py           # Kyber 正确性测试（200 次随机加解密）
python3 attack.py 89       # 单独攻击 NTRU，参数 N
python3 kyber_attack.py 48 2   # 单独攻击 Kyber，参数 n k

python3 ntru_experiment.py 3   # 约 3–4 分钟
python3 kyber_experiment.py 3  # 约 4–5 分钟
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
格约减找到 (f, g) 或它的旋转 x^k·(f, g)（同样能解密）。

## 2. 简化版 Kyber（Module-LWE）

- 环：R_q = Z_q[x]/(x^n + 1)，**q = 3329（与真实 Kyber 相同）**，模块秩 k，噪声 CBD(η=2)
- 密钥：A ← 均匀随机的 k×k 多项式矩阵，s, e ← CBD；公钥 (A, t = A·s + e)，私钥 s
- 加密：r, e₁, e₂ ← CBD；u = Aᵀr + e₁，v = tᵀr + e₂ + ⌈q/2⌉·m
- 解密：w = v − sᵀu ≈ ⌈q/2⌉·m + 小噪声，按系数离 0 近还是离 q/2 近判断每个比特

与真实 Kyber 的区别：真实 Kyber-512 用 n = 256、k = 2（模块维度 512），并且会压缩 u、v，
最终的 ML-KEM 还在外面套了 Fujisaki–Okamoto 变换来达到 CCA 安全。本项目保留了完全相同的代数结构，只是把 n 调小，让攻击可以跑得动。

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
3. LLL / BKZ 找到它后，从中间部分读出 s，验证 t − A′s mod q 是否很小，再用 s 解密。

---

## 3. 实验结果

每组参数用 3 对独立密钥；每次成功后都会用恢复的私钥解密一条新密文来验证。
攻击流程：先 LLL，失败就依次 BKZ-10 / 20 / 30。

**NTRU**

| N | 格维度 | q | 成功方法 | 平均时间 |
|---|---|---|---|---|
| 31 | 62 | 256 | LLL | 0.02 s |
| 41 | 82 | 256 | LLL | 0.06 s |
| 53 | 106 | 512 | LLL | 0.24 s |
| 61 | 122 | 512 | LLL | 0.37 s |
| 71 | 142 | 512 | LLL | 0.75 s |
| 79 | 158 | 512 | BKZ-10 | 4.2 s |
| 89 | 178 | 512 | BKZ-20 | 11.2 s |
| 97 | 194 | 1024 | BKZ-20 | 14.3 s |
| 107 | 214 | 1024 | BKZ-30 | 35.0 s |

**简化版 Kyber（k = 2，q = 3329，η = 2）**

| n | 模块维度 nk | 格维度 | 成功方法 | 平均时间 |
|---|---|---|---|---|
| 8 | 16 | 33 | LLL | 0.01 s |
| 16 | 32 | 65 | LLL | 0.06 s |
| 24 | 48 | 97 | LLL | 0.21 s |
| 32 | 64 | 129 | LLL | 0.52 s |
| 36 | 72 | 145 | LLL / BKZ-10 | 1.9 s |
| 40 | 80 | 161 | BKZ-10 | 3.4 s |
| 44 | 88 | 177 | BKZ-10 / BKZ-20 | 6.2 s |
| 48 | 96 | 193 | BKZ-20 | 12.2 s |
| 52 | 104 | 209 | BKZ-30 | 28.4 s |
| 56 | 112 | 225 | **3 组都没有被 BKZ-30 攻破** | — |

![attack scaling](attack_scaling.png)

## 4. 结论

1. **两种方案表现几乎一致**：格维度在 140 以下时，最基础的 LLL 一秒内就能破解；
   维度到 160–210 需要块大小越来越大的 BKZ；Kyber 维度到 225 时，BKZ-30 已经攻不破了。
2. **攻击成本随维度指数增长**：时间在对数坐标下近似一条直线，而 BKZ 的代价本身也随块大小指数增长。
3. **这就是实际参数为什么这么大**：Kyber-512 的模块维度是 512（本项目最大为 104），
   NTRU 的 NIST 参数是 N = 509 / 677 / 821（本项目最大为 107）。在这些规模下，
   成功攻击所需的 BKZ 块大小远超现在的计算能力，量子计算机对格问题也没有已知的指数级加速，
   所以它们被认为能抵抗量子计算机。
4. **安全性完全来自参数规模**：算法本身没有被"破解"，只是小参数下底层格问题太容易。

## 实验环境与说明

- Python 3.13，fpylll 0.6.4，2 核 CPU
- 两个实现都是教学版：不是常数时间实现，也没有 CCA 安全封装，不能用于实际加密
- BKZ 使用 `long double` 精度，避免高维时出现 "infinite loop in babai" 浮点错误

## 参考

- J. Hoffstein, J. Pipher, J. H. Silverman, *NTRU: A Ring-Based Public Key Cryptosystem*, ANTS 1998
- D. Coppersmith, A. Shamir, *Lattice Attacks on NTRU*, EUROCRYPT 1997
- J. Bos et al., *CRYSTALS-Kyber: a CCA-secure module-lattice-based KEM*, EuroS&P 2018
- NIST, *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*, 2024
- M. Albrecht et al., *On the concrete hardness of Learning with Errors*, J. Math. Cryptology 2015
- J. Hoffstein, J. Pipher, J. H. Silverman, *An Introduction to Mathematical Cryptography*, 第 6 章
