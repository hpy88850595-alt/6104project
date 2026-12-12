# 项目 Workflow

本文依据 `README.md` 与全部源码（`ntru.py`、`attack.py`、`kyber.py`、`kyber_attack.py`、`demo.py`、`*_experiment.py`、`plot_results.py`）整理。

## 0. 总览

```mermaid
flowchart LR
    A[实现加密方案<br/>ntru.py / kyber.py] --> B[实现格攻击<br/>attack.py / kyber_attack.py]
    B --> C[现场演示<br/>demo.py]
    B --> D[参数扩展实验<br/>ntru_experiment.py<br/>kyber_experiment.py]
    D --> E[(ntru_results.csv<br/>kyber_results.csv)]
    E --> F[plot_results.py]
    F --> G[attack_scaling.png]
    E --> H[README 实验结果与结论]
    G --> H
```

核心思路：把私钥表示成某个格中"异常短"的向量，再用格约减（LLL → BKZ-10 → BKZ-20 → BKZ-30）把它找出来。

## 1. NTRU 流程（`ntru.py` + `attack.py`）

```mermaid
flowchart TD
    subgraph 正常使用 ntru.py
    K1["keygen：随机三元 f, g<br/>h = f⁻¹·g mod q"] --> K2["encrypt：e = p·r·h + m mod q<br/>(text_to_ternary 把文本转三进制)"]
    K2 --> K3["decrypt：a = f·e mod q 居中<br/>m = f_p⁻¹·a mod p"]
    end
    subgraph 攻击 attack.py
    A1["Eve 只知道 h, q, N, p, 密文"] --> A2["build_lattice：2N 维格<br/>[I H ; 0 qI]，H 为 h 的循环矩阵"]
    A2 --> A3["LLL.reduction"]
    A3 --> A4{"candidate_keys<br/>找到短的 f'？<br/>(f' 系数∈{-1,0,1}，f'·h mod q 也短，f' mod p 可逆)"}
    A4 -- 否 --> A5["BKZ 块大小 10 → 20 → 30<br/>(long double，失败则 mpfr)"]
    A5 --> A4
    A4 -- 是 --> A6["得到 f' = x^k·f 与 f'_p"]
    A6 --> A7["decrypt_with(e, f', f'_p)<br/>还原明文"]
    end
    K1 -. 公钥 h .-> A1
    K2 -. 密文 e .-> A1
```

要点：
- 由 h = f⁻¹g 得 f·h ≡ g (mod q)，所以 (f, g) 在格中；其长度约 √(4d)，远小于高斯启发式 √(Nq/πe)。
- 恢复的是 f 的旋转 x^k·f，同样可解密。
- 找不到则返回 `None`（该参数下攻击失败）。

## 2. Kyber（简化版）流程（`kyber.py` + `kyber_attack.py`）

```mermaid
flowchart TD
    subgraph 正常使用 kyber.py
    Y1["keygen：A 均匀随机 k×k 多项式矩阵<br/>s, e ← CBD(η=2)<br/>公钥 (A, t=A·s+e)，私钥 s"] --> Y2["encrypt_text：文本→比特→分块<br/>r,e1,e2 ← CBD<br/>u = Aᵀr+e1，v = tᵀr+e2+⌈q/2⌉·m"]
    Y2 --> Y3["decrypt：w = v − sᵀu<br/>每个系数靠近 0 或 q/2 判 0/1"]
    end
    subgraph 攻击 kyber_attack.py
    Z1["Eve 只知道 A, t, q, 密文"] --> Z2["unroll：负循环矩阵展开<br/>Module-LWE → 普通 LWE<br/>A′ 大小 nk×nk"]
    Z2 --> Z3["build_embedding：Kannan 嵌入<br/>2nk+1 维格 [qI 0 0; −A′ᵀ I 0; tᵀ 0 1]"]
    Z3 --> Z4["LLL → BKZ-10 → BKZ-20 → BKZ-30"]
    Z4 --> Z5{"find_secret：<br/>末位 = ±1，|s|≤η，<br/>且 t−A′s mod q 也 ≤η？"}
    Z5 -- 否 --> Z4
    Z5 -- 是 --> Z6["恢复 s → decrypt_text 还原明文"]
    end
    Y1 -. 公钥 .-> Z1
    Y2 -. 密文 .-> Z1
```

## 3. 演示流程（`demo.py`）

```mermaid
flowchart LR
    S["python3 demo.py [big]"] --> N["attack.demo<br/>NTRU: N=61 (big: 107)"]
    N --> Ky["kyber_attack.demo<br/>n=32,k=2 (big: n=52)"]
    Ky --> R["打印：参数 → Alice 加密 → Eve 约减 → 恢复密钥 → 解密成功"]
```

每个 `demo` 的步骤：生成密钥 → 加密 "Attack at dawn" → 只用公开信息做格约减 → 打印恢复的密钥 → 解密并比对 → 输出 SUCCESS / 失败。普通模式各约 0.5 秒；`big` 需 BKZ-30，各约 30–35 秒（建议提前录屏）。

## 4. 实验与出图流程

```mermaid
flowchart TD
    E1["ntru_experiment.py [trials]<br/>N ∈ 31…107"] --> E3
    E2["kyber_experiment.py [trials]<br/>n 递增，k=2"] --> E4
    E3["每组参数 × 若干独立密钥：<br/>keygen → attack(verbose=False)<br/>→ 用恢复的私钥解密新密文做断言"] --> C1[(ntru_results.csv)]
    E4["同样流程"] --> C2[(kyber_results.csv)]
    C1 --> P["plot_results.py<br/>横轴格维度，纵轴耗时（对数）<br/>颜色=成功的方法，×=BKZ-30 也失败"]
    C2 --> P
    P --> IMG[attack_scaling.png]
```

结论（README §4）：维度 ≤140 时 LLL 秒破；160–210 需更大块的 BKZ；维度 ~225 时 BKZ-30 失败；成本随维度指数增长，这正是真实参数（Kyber-512 模块维度 512，NTRU N=509/677/821）远大于此的原因。

## 5. 复现步骤（按顺序）

```bash
pip install -r requirements.txt     # fpylll, cysignals, matplotlib

python3 ntru.py                     # 1) NTRU 正确性测试（200 次随机加解密）
python3 kyber.py                    # 2) Kyber 正确性测试（200 次）

python3 attack.py 89                # 3) 单独攻击 NTRU（参数 N）
python3 kyber_attack.py 48 2        #    单独攻击 Kyber（参数 n k）

python3 demo.py                     # 4) 展示：两个攻击各约 0.5 s
python3 demo.py big                 #    大参数版（各约 30–35 s）

python3 ntru_experiment.py 3        # 5) 扩展实验（约 3–4 分钟）→ ntru_results.csv
python3 kyber_experiment.py 3       #    （约 4–5 分钟）→ kyber_results.csv
python3 plot_results.py             # 6) 出图 → attack_scaling.png
```

## 6. 文件依赖

| 文件 | 依赖 | 产出 |
|---|---|---|
| `ntru.py` | 无 | NTRU 方案 |
| `kyber.py` | 无 | 简化 Kyber 方案 |
| `attack.py` | `ntru.py`, fpylll | NTRU 攻击 |
| `kyber_attack.py` | `kyber.py`, fpylll | Kyber 攻击 |
| `demo.py` | 两个 attack 模块 | 终端演示 |
| `*_experiment.py` | 对应方案与攻击 | `*_results.csv` |
| `plot_results.py` | 两个 CSV, matplotlib | `attack_scaling.png` |
