# 海南电信 IPTV

[订阅公共 M3U](https://gitee.com/stackia/hainan-telecom-iptv-updater/raw/main/%E6%B5%B7%E5%8D%97%E7%94%B5%E4%BF%A1%20IPTV.m3u8) · [下载节目单](https://gitee.com/stackia/hainan-telecom-iptv-updater/raw/epg/epg.xml.gz) · [播放演示](https://github.com/user-attachments/assets/a8c9c60f-ebc3-49a8-b374-f579f8e34d92)

海南电信 IPTV 组播频道列表，配合 [rtp2httpd](https://github.com/stackia/rtp2httpd) 使用。

- **公共 M3U**：适用于所有海南电信 IPTV 用户，含频道、台标和合并后的节目单（EPG）。
- **NAS 管理台**：填入自己机顶盒的凭据后，定时生成带回看参数的专属 M3U，并合并多个来源的节目单。

## 使用公共 M3U

把上面的订阅链接填进播放器或 rtp2httpd 即可。注意：

- 订阅链接会跳转到带签名的地址，播放器需要支持 HTTP 跳转。分享时请用上面的原始链接，跳转后的地址会过期。
- 台标和节目单托管在 Gitee。Gitee 会拦截带站外 Referer 的图片请求，部分网页播放器可能显示不出台标。

## NAS 管理台

公共列表不含回看参数。如果需要回看，可以在 NAS 上部署管理台，它会：

- 定时用机顶盒凭据登录 IPTV 平台，生成带回看参数的专属 M3U；
- 对比公共列表与平台频道的差异；
- 从专网、海南台官网和多个公网 XMLTV 源采集节目单，逐频道择优合并（规则见[节目单选源](docs/epg.md)）；
- 可选：把合并后的节目单发布到 GitHub 仓库的 `epg` 分支。

![管理台运行概览](docs/dashboard.png)

### 部署

需要 Docker Compose，以及一个能访问 IPTV 专网的 rtp2httpd。管理台容器本身不需要加入组播组，只要能访问 rtp2httpd、GitHub 和公网节目源。

有源码时直接构建启动：

```sh
docker compose up -d --build
docker compose exec iptv cat /data/admin-password   # 读取初始管理密码
```

没有源码或 NAS 上不方便构建时，可以用离线镜像包，见 [NAS 离线安装](docs/nas.md)。

服务默认监听 8787 端口，请只对受信任的内网开放。可在 `.env` 中用 `IPTV_BIND`、`IPTV_PORT` 修改监听地址和端口。通过 HTTPS 反向代理访问时设置 `IPTV_HTTPS=1`，并从域名根路径访问。

### 首次配置

1. 打开 `http://<NAS 地址>:8787`，用初始管理密码登录。
2. 进入「设置」：
   - 填写 rtp2httpd 的地址，如 `http://<rtp2httpd 地址>:5140`。管理台所在网络能直连 IPTV 专网时可以留空。
   - 填入机顶盒的十六进制 Authenticator 和六位 IPTV 密码（默认 `123456`）。获取方法可参考[这篇抓包教程](https://www.hyun.tech/archives/iptv)。
   - 想让播放器从 NAS 读取节目单，点「使用当前服务的 epg.xml.gz」，并确认播放器能访问该地址。
3. 保存后在「运行概览」点「立即运行」。默认采集过去 7 天到未来 2 天的节目单，首次运行需要几分钟，之后会复用缓存。
4. 把专属 M3U 接入 rtp2httpd：
   - 同一台机器：让 rtp2httpd [直接读取磁盘上的 M3U 文件](docs/nas.md#从磁盘读取专属-m3u)，管理台停机时也不影响播放。
   - 不同机器：在「专属 M3U」点「复制订阅」，填入 rtp2httpd 的 `external-m3u`。参见 [rtp2httpd 文档](https://github.com/stackia/rtp2httpd/blob/main/docs/guide/m3u-integration.md)。

定时任务使用北京时间的五段 Cron 表达式，默认 `45 6 * * *`（每天 06:45）。未填写凭据时不会定时运行。

### 发布节目单到 GitHub（可选）

1. 创建一个[细粒度个人访问令牌（PAT）](https://github.com/settings/personal-access-tokens/new)，只授权目标仓库，**Contents** 权限设为 **Read and write**。请为它单独创建令牌，不要复用其他凭据。
2. 在管理台设置里确认仓库名，填入 PAT，勾选「自动提交 EPG 到 GitHub」，保存后运行一次。

发布只会写入 `epg` 分支根目录的 `epg.xml.gz`。分支不存在时会自动创建一个只含该文件的独立分支。内容没变时跳过，遇到冲突时停止，发布失败不影响 NAS 上已生成的文件。

发布后的直链为 `https://raw.githubusercontent.com/<用户>/<仓库>/epg/epg.xml.gz`。配置了 PAT 后，从 GitHub 同步公共列表时也会用它来提高 API 配额。

### 环境变量

| 变量 | 说明 |
| --- | --- |
| `AUTHENTICATOR`、`IPTV_PASSWORD` | 机顶盒凭据，设置后优先于页面保存的值 |
| `GITHUB_EPG_PAT` | 发布节目单用的 GitHub PAT |
| `IPTV_ADMIN_PASSWORD` | 固定管理密码，至少 12 个字符 |
| `IPTV_HTTPS` | 设为 `1` 时只通过 HTTPS 发送登录 Cookie |
| `IPTV_INHERIT_PLAYLIST_ACL` | 设为 `1` 时生成专属 M3U 不重设权限，保留目录继承的 ACL，见[飞牛 fnOS](docs/nas.md#飞牛-fnos) |
| `IPTV_DATA`、`IPTV_OUTPUT` | 数据目录和输出目录，容器内默认为 `/data` 和 `/data/web` |

### 数据与安全

- 所有数据保存在命名卷 `iptv-data`（挂载到 `/data`）。在同一目录下重新构建（`docker compose up -d --build`）或导入新镜像后重建容器即可更新，数据会保留。不要用 `docker compose down -v`，它会删除数据卷。
- 数据卷里有明文保存的 IPTV 凭据、PAT 和订阅密钥。请限制访问，妥善保护备份。
- 修改管理密码见 [NAS 离线安装](docs/nas.md#修改管理台密码)。
- 专属 M3U 的订阅链接本身就是密钥，泄露后可在设置里更换，旧链接随即失效。`/epg.xml.gz` 和 `/healthz` 无需登录。
- 若某次运行的回看匹配率明显下降（低于 70%），服务会保留上一版专属 M3U 并在页面提示。
- 在「运行概览 → 运行记录」点击任务状态查看专网异常。最近 30 轮各保留前 50 条明细和全部错误的分类计数。升级前的记录只有原有摘要。容器日志可用 `docker compose logs --tail 100 iptv` 查看。

## 开发

```sh
uv sync --locked
uv run main.py --serve                       # 本地管理台，http://127.0.0.1:8787
uv run main.py                               # 单次运行
uv run python -m unittest discover -s tests  # 测试
uv run ruff check .                          # 代码检查
```

本地运行时读取仓库里的 `海南电信 IPTV.m3u8`，数据保存在 `data/`，输出到 `web/`。同一数据目录同一时间只能运行一个实例。

`main` 分支的 `海南电信 IPTV.m3u8` 是公共列表的源文件，NAS 默认每轮从 GitHub 同步它，修改后不需要重新构建镜像。提交前请确认没有混入私有地址或鉴权参数。台标维护见[台标规范](docs/logos.md)。

## 文档

- [NAS 离线安装](docs/nas.md)：离线镜像包、修改密码、飞牛 fnOS、从磁盘读取专属 M3U
- [节目单选源](docs/epg.md)：数据来源、频道匹配和评分规则
- [台标规范](docs/logos.md)：文件命名、尺寸和更新步骤

## 许可证

本项目基于 [GNU General Public License v2.0](LICENSE) 或更高版本（`GPL-2.0-or-later`）开源协议发布。`logo/` 中的频道台标除外，其版权和商标权归各权利人所有。
