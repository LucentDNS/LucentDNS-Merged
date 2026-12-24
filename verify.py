# -*- coding: utf-8 -*-
"""独立性验收：不信任 merge.py 的输出，从零重新判定 filter.txt 是否等价于"两个上游都启用"。"""
import os, random, re, string, sys

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(HERE, ".cache")
MERGED = os.path.join(HERE, "filter.txt")
PRO = os.path.join(CACHE, "pro.mini.txt")
TIF = os.path.join(CACHE, "tif.mini.txt")

RULE = re.compile(r"^\|\|([a-z0-9._-]+)\^$")


def load_rules(path):
    raw, rules = open(path, "rb").read(), []
    text = raw.decode("utf-8")
    for line in text.split("\n"):
        line = line.strip("\r")
        if line and not line.startswith("!") and not line.startswith("["):
            rules.append(line)
    return raw, rules


def domains_of(rules):
    out, bad = set(), []
    for r in rules:
        m = RULE.match(r)
        if m:
            out.add(m.group(1).lower())
        else:
            bad.append(r)
    return out, bad


raw_m, rules_m = load_rules(MERGED)
raw_p, rules_p = load_rules(PRO)
raw_t, rules_t = load_rules(TIF)

dm, bad_m = domains_of(rules_m)
dp, bad_p = domains_of(rules_p)
dt, bad_t = domains_of(rules_t)

union = dp | dt
print("== 集合层面 ==")
print("filter.txt 规则行      : %d" % len(rules_m))
print("filter.txt 唯一域名    : %d" % len(dm))
print("上游并集唯一域名       : %d" % len(union))
print("pro 独有 / tif 独有    : %d / %d" % (len(dp - dt), len(dt - dp)))
print("两边都有               : %d" % len(dp & dt))
print("filter 缺上游的         : %d" % len(union - dm))
print("filter 多出来的         : %d" % len(dm - union))
print("filter 内重复行         : %d" % (len(rules_m) - len(set(rules_m))))
print("语法不合规行            : %d" % len(bad_m))
print("含 @@ 放行规则          : %d" % sum(1 for r in rules_m if r.startswith("@@")))

# 字节层面
print("\n== 字节层面 ==")
print("CRLF 行数              : %d" % raw_m.count(b"\r\n"))
print("非 ASCII 行            : %d" % sum(1 for r in rules_m if not r.isascii()))
print("是否按字典序           : %s" % (rules_m == sorted(rules_m)))
print("结尾为单换行           : %s" % raw_m.endswith(b"\n"))


def make_matcher(domain_set):
    # AdGuard DNS 语义：||d^ 命中 d 本身及其所有子域
    def blocked(domain):
        parts = domain.split(".")
        for i in range(len(parts) - 1):
            if ".".join(parts[i:]) in domain_set:
                return True
        return False
    return blocked


bm = make_matcher(dm)
bp = make_matcher(dp)
bt = make_matcher(dt)

rng = random.Random(20261224)
tlds = sorted({d.rsplit(".", 1)[-1] for d in union})
samples = []

samples += rng.sample(sorted(dm), 15000)                      # 清单内域名
samples += rng.sample(sorted(dm), 5000)                       # 再抽一批用于加子域
subs = ["www.", "m.", "cdn.", "api.", "static."]
samples += [rng.choice(subs) + d for d in rng.sample(sorted(dm), 5000)]
for _ in range(20000):                                        # 随机正常域名
    label = "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(rng.randint(4, 12)))
    samples.append(label + "." + rng.choice(tlds))

mismatch = [s for s in samples if bm(s) != (bp(s) or bt(s))]
overblock = [s for s in samples if bm(s) and not (bp(s) or bt(s))]
underblock = [s for s in samples if (bp(s) or bt(s)) and not bm(s)]

print("\n== 行为层面（独立实现 AdGuard 匹配语义）==")
print("样本总数               : %d" % len(samples))
print("判定不一致             : %d" % len(mismatch))
print("多拦（合并不该拦）     : %d" % len(overblock))
print("漏拦（合并该拦没拦）   : %d" % len(underblock))
problems = (len(union - dm) + len(dm - union) + len(mismatch)
            + (0 if rules_m == sorted(rules_m) else 1)
            + (0 if raw_m.count(b"\r\n") == 0 else 1))
print("\n结论: %s" % ("等价，合并版与同时启用两个上游无行为差异" if not problems
                     else "存在 %d 项差异，需排查" % problems))
sys.exit(1 if problems else 0)

