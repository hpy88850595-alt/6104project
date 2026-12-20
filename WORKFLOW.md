# 项目 Workflow（v2：渐进式 BKZ 版）

本文依据 `main` 分支（提交 `8417c95`）的 `README.md` 和源码整理。仓库里没有 notebook（`.ipynb`），所有流程都由 `.py` 脚本完成。

## 0. 总览

```mermaid
flowchart LR
    A["方案实现<br/>ntru.py / kyber.py"] --> B["攻击实现<br/>attack.py / kyber_attack.py"]
    L["lattice.py<br/>渐进式 BKZ 引擎<br/>+ 块大小预测"] --> B
    B --> C["现场演示<br/>demo.py"]
    B --> D["参数扩展实验<br/>ntru_experiment.py<br/>kyber_experiment.py"]
    D --> E[("ntru_results.csv<br/>kyber_results.csv<br/>(v2)")]
    V[("*_results_v1.csv<br/>(旧版固定 BKZ)")] --> F
    E --> F["plot_results.py"]
    F --> G["attack_scaling.png<br/>v1 与 v2 对比"]
    E --> H["README：结果、理论外推、结论"]
    G --> H
```

核心思路：把私钥表示成格中"异常短"的向量，再用格约减把它找出来。v2 的改进在于共用的约减引擎 `lattice.py`：用渐进式 BKZ 加剪枝策略，取代 v1 的"LLL 失败就从头跑 BKZ-10/20/30"。

## 1. 共用约减引擎（`lattice.py`）

```mermaid
flowchart TD
    S["progressive_bkz(B, check, schedule, time_budget)"] --> F["choose_float_type(dim)<br/>dim>260 → mpfr(160)<br/>否则 long double<br/>整次攻击内不切换"]
    F --> L1["LLL.reduction(B)"]
    L1 --> C1{"check(B)<br/>已找到密钥？"}
    C1 -- 是 --> OK["返回 (解, 'LLL', 用时)"]
    C1 -- 否 --> R["下一个块大小 bs<br/>(2,4,8,…,60 渐进，保留同一组基)"]
    R --> BK["BKZ 一轮：BKZ.Param(bs, DEFAULT_STRATEGY, max_loops=6, AUTO_ABORT)"]
    BK --> AB{"fplll 中止？"}
    AB -- 是 --> STOP["停止并报告<br/>(基已半约减，不能换精度重试)"]
    AB -- 否 --> C2{"check(B)"}
    C2 -- 是 --> OK2["返回 (解, 'prog-BKZ-bs', 用时)"]
    C2 -- 否 --> T{"超出 time_budget？"}
    T -- 是 --> STOP
    T -- 否 --> R
```

另外两个函数供理论外推使用：
- `required_block_size(dim, log_det, log_target)`：“2016 估计”，预测 BKZ 需要多大的块大小。
- `delta_of(b)`：Chen 的 δ(b) 估计。

`check` 是回调：NTRU 传入 `candidate_keys`，Kyber 传入 `find_secret`。

## 2. NTRU 流程（`ntru.py` + `attack.py`）

```mermaid
flowchart TD
    subgraph 正常使用 ntru.py
    K1["keygen：随机三元 f, g<br/>h = f⁻¹·g mod q"] --> K2["encrypt：e = p·r·h + m mod q"]
    K2 --> K3["decrypt：a = f·e mod q 居中<br/>m = f_p⁻¹·a mod p"]
    end
    subgraph 攻击 attack.py
    A1["Eve 只知道 h, q, N, p, 密文"] --> A2["build_lattice：2N 维格<br/>[I H ; 0 qI]"]
    A2 --> A3["progressive_bkz(B, check)"]
    A3 --> A4["check = candidate_keys：<br/>f' 系数∈{-1,0,1}，f'·h mod q 也短，f' mod p 可逆"]
    A4 --> A6["得到 f' = x^k·f 与 f'_p"]
    A6 --> A7["decrypt_with(e, f', f'_p) 还原明文"]
    end
    K1 -. 公钥 h .-> A1
    K2 -. 密文 e .-> A1
```

- 恢复的是 `x^k·f`：解密链路只是整体循环移位 k 位，所以旋转等价于私钥。
- `predicted_block_size(N, q, d)` 给出 2016 估计值，实验脚本把它写进 CSV 的 `predicted_b` 列。

## 3. Kyber（简化版）流程（`kyber.py` + `kyber_attack.py`）

```mermaid
flowchart TD
    subgraph 正常使用 kyber.py
    Y1["keygen：A 随机，s, e ← CBD(η=2)<br/>公钥 (A, t=A·s+e)"] --> Y2["encrypt_text：文本→比特→分块<br/>u = Aᵀr+e1，v = tᵀr+e2+⌈q/2⌉·m"]
    Y2 --> Y3["decrypt：w = v − sᵀu<br/>按系数靠近 0 或 q/2 判比特"]
    end
    subgraph 攻击 kyber_attack.py
    Z1["Eve 只知道 A, t, q, 密文"] --> Z2["unroll：负循环矩阵展开<br/>Module-LWE → LWE，A′ 为 nk×nk"]
    Z2 --> Z3["build_embedding：Kannan 嵌入<br/>2nk+1 维格"]
    Z3 --> Z4["progressive_bkz(B, check)"]
    Z4 --> Z5["check = find_secret：<br/>末位=±1，|s|≤η，t−A′s mod q 也 ≤η"]
    Z5 --> Z6["恢复 s → decrypt_text 还原明文"]
    end
    Y1 -. 公钥 .-> Z1
    Y2 -. 密文 .-> Z1
```

## 4. 演示流程（`demo.py`）

```mermaid
flowchart LR
    S["python3 demo.py [big|max]"] --> N["attack.demo<br/>NTRU N=61（big: 107, max: 127）"]
    N --> Ky["kyber_attack.demo<br/>n=32,k=2（big: n=52, max: n=64）"]
    Ky --> R["打印：参数 → Alice 加密 → Eve 约减 → 恢复密钥 → 解密成功"]
```

## 5. 实验与出图流程

```mermaid
flowchart TD
    E1["ntru_experiment.py [trials] [budget秒]<br/>N = 31…127（11 档）"] --> X
    E2["kyber_experiment.py [trials] [budget秒]<br/>n = 8…64（12 档），k=2"] --> X
    X["每档 × 若干独立密钥：<br/>keygen → attack(time_budget) → 断言：<br/>恢复的私钥能解密新密文<br/>并记录 predicted_b、method、seconds"] --> C1[("ntru_results.csv")]
    X --> C2[("kyber_results.csv")]
    C1 --> P["plot_results.py：横轴格维度，纵轴耗时（对数）<br/>灰=v1，蓝=v2，×=未攻破"]
    C2 --> P
    V1[("*_results_v1.csv")] --> P
    P --> IMG["attack_scaling.png"]
```

## 6. 复现步骤

```bash
pip install -r requirements.txt     # fpylll, cysignals, matplotlib
# BKZ 块大小 >30 需要 fplll 的 strategies/default.json（见 README「实验环境与说明」）

python3 ntru.py                     # 1) NTRU 正确性测试（200 次）
python3 kyber.py                    #    Kyber 正确性测试（200 次）

python3 attack.py 127               # 2) 单独攻击 NTRU（参数 N）
python3 kyber_attack.py 64 2        #    单独攻击 Kyber（参数 n k）

python3 demo.py                     # 3) 演示：各约 0.5 s
python3 demo.py big                 #    大参数版：各约 25–35 s
python3 demo.py max                 #    最大参数版：NTRU 约 2.5 分钟，Kyber 最多约 5 分钟

python3 ntru_experiment.py 2 600    # 4) 参数实验：2 组密钥，每组最多 600 s
python3 kyber_experiment.py 2 600   #    （实验请串行跑，并行 fpylll 不稳定）
python3 plot_results.py             # 5) 出图
```

## 7. 文件依赖

| 文件 | 依赖 | 产出 |
|---|---|---|
| `ntru.py` / `kyber.py` | 无 | 两个加密方案 |
| `lattice.py` | fpylll | 渐进式 BKZ、精度选择、块大小预测 |
| `attack.py` | `ntru.py`, `lattice.py` | NTRU 攻击 |
| `kyber_attack.py` | `kyber.py`, `lattice.py` | Kyber 攻击 |
| `demo.py` | 两个 attack 模块 | 终端演示 |
| `*_experiment.py` | 方案 + 攻击 | `ntru_results.csv` / `kyber_results.csv` |
| `plot_results.py` | v1、v2 的 CSV, matplotlib | `attack_scaling.png` |
