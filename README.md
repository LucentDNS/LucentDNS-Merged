<div align="center">

# LucentDNS-Merged

HaGeZi **Pro mini** 与 **TIF mini** 的忠实合并版：一份清单同时覆盖广告/追踪拦截与威胁情报，供 AdGuard 系列产品的 DNS 过滤器订阅。

![License](https://img.shields.io/badge/license-GPL--3.0-blue)
![Last update](https://img.shields.io/github/last-commit/LucentDNS/LucentDNS-Merged/dist?label=last%20update)

</div>

## 订阅

| 用途 | 地址 |
|:-|:-|
| 原始链接 | `https://raw.githubusercontent.com/LucentDNS/LucentDNS-Merged/dist/filter.txt` |
| 加速链接 | `https://v4.gh-proxy.org/https://raw.githubusercontent.com/LucentDNS/LucentDNS-Merged/dist/filter.txt` |

> 原始链接在国内部分网络会被阻断（实测 `Connection reset`）。加速链接由第三方中转，内容与源文件一致，若不可用请换用其它镜像或自行代理。

- **AdGuard for Android**：设置 → DNS filtering → DNS requests blocking → `+ New DNS filter` → 粘贴链接
- **AdGuard Home**：过滤器 → DNS 黑名单 → 添加黑名单 → 粘贴链接

## 概况

| 条目 | 体积 | 格式 | 上游更新 | 本仓库重建 |
|:-:|:-:|:-:|:-:|:-:|
| 约 24 万条 | 约 5.2 MB | Adblock（`||domain^`） | 约 8 小时 | 每 3 小时 |

## 与分别订阅两个上游的差异

本仓库只做三件事：下载、并集去重、按字典序输出。

- **不增**：没有自造规则，每一条都来自上游
- **不减**：不剪死域、不合并父域、不剔除子域
- **不改**：每条规则与上游原文逐字节一致

由此有三条保证：

| 保证 | 依据 |
|:-|:-|
| 拦截效果等价 | 两份上游同为纯域名规则，DNS 过滤是集合匹配，与规则顺序无关 |
| 不存在优先级冲突 | 两份上游均不含 `@@` 放行规则，不会出现"一边拦一边放" |
| 不会发布残缺规则 | `merge.py` 强制校验输出 ⊇ 两份全部规则且 ⊆ 两者之并，不满足则报错退出 |

唯一差别是两表交叉重复的条目只保留一份——同时启用两个过滤器时，重复规则本来也只生效一次。

## 自行验证

```bash
python merge.py --refresh   # 拉取最新上游并生成 filter.txt
python verify.py            # 独立复算，输出三层比对结果
```

`verify.py` 不读取 `merge.py` 的任何中间结果，自行实现 AdGuard 的 `||domain^` 匹配语义（命中域名本身及其全部子域），对 4.5 万个域名（清单内域名、子域、随机正常域名）逐个对比"本清单"与"两个上游同时启用"的判定结果，并报告集合差、重复、语法、字节层面的检查项。任何人可在自己机器上复现。

## 更新机制

GitHub Actions 每 3 小时重新下载上游并合并，**规则有变化才提交**，无变化直接跳过。订阅端按头部 `! Expires: 6 hours` 回源。

成品发布在 `dist` 分支，该分支每次整体覆盖、只保留一个提交；`main` 只放脚本与文档。因此仓库体积恒定（约 1.6 MB），不会随时间膨胀。

## 本地复现

```bash
python merge.py --refresh
# 产物 filter.txt；构建报告 .cache/merge_report.md
```

`.cache/` 为上游缓存与报告目录，`filter.txt` 为脚本产物，均已在 `.gitignore` 中排除。

## 合规与许可

| 上游清单 | 链接 | 许可 |
|:-|:-|:-|
| HaGeZi's Multi PRO mini | https://github.com/hagezi/dns-blocklists/blob/main/adblock/pro.mini.txt | GPL-3.0 |
| HaGeZi's Threat Intelligence Feeds mini | https://github.com/hagezi/dns-blocklists/blob/main/adblock/tif.mini.txt | GPL-3.0 |

本项目以 **GNU General Public License v3.0** 发布，全文见 [LICENSE](LICENSE)。依 GPL-3.0 第 5(a) 条说明改动：

- **改动**：两份上游清单合并为单个文件，删除两表之间完全相同的重复条目，按字典序重排，并补充文件头元数据
- **未改动**：所有规则条目逐字节保持上游原文
- **对应源码**：[merge.py](merge.py) 与 [.github/workflows/update.yml](.github/workflows/update.yml)，可完整复现每次产物
- **日期**：合并时间与版本见 `filter.txt` 头部的 `! Last modified:` 与 `! Version:`

**非关联声明**：本项目不是 HaGeZi 官方项目，未获其认可、背书或赞助。清单名称与著作权归各自所有者。若上游作者认为本项目存在不妥，可通过 Issue 联系，我们将调整或下线。

## 免责声明

清单按"现状"提供，不附带任何明示或暗示的担保（GPL-3.0 第 15、16 条）。本仓库不修改任何规则，误拦截请向上游反馈；使用本清单产生的后果由使用者自行承担。

## 致谢

[HaGeZi/dns-blocklists](https://github.com/hagezi/dns-blocklists) —— 本项目全部规则的上游来源，以及其清单所引用的所有规则维护者。
