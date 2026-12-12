# 后量子密码项目：NTRU 实现与格攻击（Lattice Attack on Baby NTRU）

本项目实现了后量子公钥加密算法 **NTRUEncrypt**（NIST PQC 第三轮决赛算法 NTRU 的教科书版本），
并演示如何用 **格约减（LLL / BKZ）** 在小参数（baby parameters）下直接恢复私钥、解密密文。

## 文件

| 文件 | 作用 |
|---|---|
| `ntru.py` | NTRU 实现：密钥生成、加密、解密、文本 ↔ 三进制编码 |
| `attack.py` | Coppersmith–Shamir 格攻击：构造格 → LLL / BKZ → 恢复私钥 → 解密 |
| `experiment.py` | 参数扩展实验：不同 N 下攻击所需方法与时间，输出 `results.csv` 和 `attack_scaling.png` |
| `results.csv` | 实验数据（每个 N 跑 3 组独立密钥） |
| `attack_scaling.png` | 攻击时间随 N 增长的图 |

## 运行

```bash
pip install -r requirements.txt

python3 ntru.py          # 正确性测试：加解密 "Hello NTRU!" + 200 次随机往返
python3 attack.py 61     # 攻击演示（N=61，LLL 不到 1 秒破解）
python3 attack.py 107    # 更大的参数（需要 BKZ-30，约 35 秒）
python3 experiment.py 3  # 完整实验（约 3–4 分钟）
```

## NTRU 简介

- 环：R = Z[x]/(x^N − 1)，参数 N（素数）、p = 3、q（2 的幂）、d
- 私钥：f ∈ T(d+1, d)（三元多项式，需在模 p、模 q 下可逆），g ∈ T(d, d)
- 公钥：h = f⁻¹ · g (mod q)
- 加密：e = p · r · h + m (mod q)，r 为随机三元多项式
- 解密：a = f · e (mod q，居中) → m = f_p⁻¹ · a (mod p，居中)

q 按 `q > 2(8d+1)` 选取，保证解密不会失败（`ntru.py` 的 200 次随机测试验证）。

## 攻击原理

由 h = f⁻¹g 得 **f · h ≡ g (mod q)**，所以向量 (f, g) 位于下面这个 2N 维格中：

```
L = [ I_N   H    ]     H = h 的循环矩阵（第 i 行 = x^i · h）
    [ 0    q·I_N ]
```

- (f, g) 的长度约为 √(4d)，非常短；
- 格中"典型"最短向量长度（高斯启发式）约为 √(N·q / (πe))，远大于 (f, g)；
- 所以格约减算法能把 (f, g)（或它的旋转 x^k·(f, g)，同样可用于解密）找出来。

攻击者只需要公钥 h 和公开参数，不需要私钥。攻击流程：先 LLL，失败就依次 BKZ-10 / 20 / 30。
找到候选向量后检查 f′ 和 f′·h mod q 是否都是三元多项式、f′ 模 p 是否可逆，再用它解密验证。

## 实验结果

每个 N 用 3 组独立密钥（全部成功恢复私钥并解密）：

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

![attack scaling](attack_scaling.png)

**结论**

1. N ≤ 71 时，最基础的 LLL 一秒内就能破解。
2. N 增大后，需要块大小（block size）更大的 BKZ，而 BKZ 的代价随块大小指数增长。
3. 时间在对数坐标下近似一条直线，说明攻击成本随 N **指数增长**。这正是实际 NTRU 使用
   N = 509 / 677 / 821（NIST 提交的 ntruhps2048509 等参数）的原因：那时需要的 BKZ 块大小
   远超当前计算能力，并且量子计算机对格问题也没有已知的指数级加速。

## 实验环境与说明

- Python 3.13，fpylll 0.6.4，2 核 CPU
- 本实现是教学用的 HPS'98 教科书版本，**不是**常数时间实现，也没有 NIST 版本的 CCA 安全封装，不能用于实际加密
- `BKZ.reduction` 使用 `long double` 精度，避免高维时 LLL 的 "infinite loop in babai" 浮点错误

## 参考

- J. Hoffstein, J. Pipher, J. H. Silverman, *NTRU: A Ring-Based Public Key Cryptosystem*, ANTS 1998
- D. Coppersmith, A. Shamir, *Lattice Attacks on NTRU*, EUROCRYPT 1997
- J. Hoffstein, J. Pipher, J. H. Silverman, *An Introduction to Mathematical Cryptography*, 第 6 章
- NIST PQC 项目：https://csrc.nist.gov/projects/post-quantum-cryptography
