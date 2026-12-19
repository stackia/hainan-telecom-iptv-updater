# 海南电信 IPTV

[订阅公共 M3U](https://gitee.com/stackia/hainan-telecom-iptv-updater/raw/main/%E6%B5%B7%E5%8D%97%E7%94%B5%E4%BF%A1%20IPTV.m3u8) · [下载节目单](https://gitee.com/stackia/hainan-telecom-iptv-updater/raw/epg/epg.xml.gz) · [源文件](海南电信%20IPTV.m3u8) · [EPG 选源与实测](docs/epg.md)

公共播放列表供海南电信 IPTV 组播网络使用。搭配 [rtp2httpd](https://github.com/stackia/rtp2httpd) 和自己的机顶盒凭据，可以生成带快速换台和回看参数的专属播放列表。NAS 管理台负责定时采集、频道对比、节目单合并和可选的 GitHub 发布。

公共 M3U 使用 Gitee 镜像中的节目单和台标。播放器需要支持 HTTP 跳转。Gitee 会拦截带有站外 Referer 的图片请求，部分网页播放器可能无法显示台标。分享时请使用上面的订阅链接，跳转后的带签名地址会过期。

![管理台的运行概览](docs/dashboard.png)

## 文件归属

| 文件 | 谁维护 | 更新方式 |
| --- | --- | --- |
| `main` 分支的 `海南电信 IPTV.m3u8` | 开发机 | 手工编辑、提交和推送。NAS 默认每轮从 GitHub 读取 |
| `logo/*.png` | 开发机 | [台标维护](docs/logos.md)，公共列表通过 Gitee 的 `raw/main/logo/` 引用 |
| `/data/web/hainan-telecom-iptv.m3u` | NAS | 带本户 RTSP 回看参数。仅供本人使用，勿提交 |
| `/data/web/epg.xml.gz` | NAS | 合并后的 XMLTV，可在内网直接下载。开启发布后同步到 `epg` 分支 |

## NAS 安装

需要 Docker Compose 和能访问 IPTV 专网的 rtp2httpd 反向代理。NAS 只需能访问代理、GitHub 和公网节目源，无需在容器里加入组播组。

### 用离线包部署

在开发机的仓库根目录运行 `./tools/build-images.sh`。默认构建两种平台，单独构建可指定 `amd64` 或 `arm64`。构建在本地完成，不依赖 CI 或镜像仓库发布。

在 NAS 上运行 `uname -m`。Intel 和 AMD 的 `x86_64` 选 `dist/amd64/`，`aarch64` 选 `dist/arm64/`。把对应目录内的镜像压缩包和 `compose.yaml` 一起复制到 NAS 的固定目录，在该目录执行以下命令。

```sh
docker load -i hainan-iptv-linux-*.tar.gz
docker compose up -d --no-build
docker compose exec iptv cat /data/admin-password
```

也可以在有源码的机器上直接运行 `docker compose up -d --build`，再用相同命令读取管理密码。默认监听 8787，容器以 UID 1000 运行。可用 `.env` 指定 `IPTV_BIND` 和 `IPTV_PORT`。只向受信内网开放，使用 HTTPS 反代时设置 `IPTV_HTTPS=1` 并从域名根路径访问。

飞牛用户可参考[同机 rtp2httpd 网络配置](docs/nas.md#飞牛-fnos-与同机-rtp2httpd)。

### 第一次运行

1. 打开 `http://NAS地址:8787`，使用上一步读取的随机管理密码登录。
2. 进入「设置」。确认代理地址，默认是 `http://192.168.50.2:5140/app/rtp2httpd`。可直连 IPTV HTTP 服务时允许留空。填入机顶盒的十六进制 Authenticator 和六位 IPTV 密码，默认密码为 `123456`。[抓包过程参考](https://www.hyun.tech/archives/iptv)。
3. 要让播放器从 NAS 读取合并后的 EPG，点「使用当前服务的 epg.xml.gz」，检查填入的地址能从播放器访问。留空时，开启发布会使用 GitHub 的 EPG 地址，未开启时沿用公共 M3U 的地址。
4. 保存设置，在「运行概览」点「立即运行」。默认采集过去 7 天、当天和未来 2 天。首次约需数分钟，后续复用历史缓存。页面显示频道数、进度、来源占比和最近 30 次记录，点击状态查看详情。
5. 同机部署时，建议让 rtp2httpd [从磁盘读取私有 M3U](docs/nas.md#从磁盘读取私有-m3u)。即使管理台容器停止，rtp2httpd 仍能从持久化目录加载上次生成的列表。跨机器使用时，在「专属 M3U」点「复制订阅」，将完整链接填入 rtp2httpd 的 `external-m3u`。[rtp2httpd 接入说明](https://github.com/stackia/rtp2httpd/blob/main/docs/guide/m3u-integration.md)

管理台使用北京时间的五段 Cron，默认 `45 6,18 * * *`，即每日 06:45 和 18:45。未设置凭据不会启动定时采集。手动执行和定时任务共享一个运行锁，运行中的配置更改下一轮生效。关闭定时任务后仍可手动执行。

### 可选的 GitHub EPG 发布

在 GitHub 创建[细粒度个人访问令牌](https://github.com/settings/personal-access-tokens/new)，只选择目标仓库，将 **Contents** 设为 **Read and write**。使用专用 PAT，勿把开发机的 SSH 私钥、通用 GitHub Token 或 `.git` 目录带入容器。

在管理台设置中确认仓库名，填入专用 PAT，勾选「自动提交 EPG 到 GitHub」，保存后运行一次。如果 `epg` 分支不存在，首次发布会创建一个只含 `epg.xml.gz` 的独立分支，不继承 `main` 的文件。此后只对根目录的 `epg.xml.gz` 调用 [GitHub 文件写入接口](https://docs.github.com/en/rest/repos/contents#create-or-update-file-contents)。PAT 的写权限覆盖所选仓库，单文件范围由应用代码限定。文件内容未变时跳过，远端冲突时停止，发布失败不删除 NAS 已生成的文件。

GitHub 的 EPG 直链为 `https://raw.githubusercontent.com/stackia/hainan-telecom-iptv-updater/epg/epg.xml.gz`。其他仓库请替换用户名和仓库名。本仓库的公共 M3U 通过 Gitee 的 `raw/epg/epg.xml.gz` 读取同一文件。镜像需要同步 `main` 和 `epg` 两个分支。

### 持久化与更新

- Compose 使用命名卷 `iptv-data` 挂载到 `/data`。保持相同的项目名和目录，更新时重新导入镜像并运行 `docker compose up -d --no-build --force-recreate`。不要用 `down -v` 更新。
- `config.json` 中的 UI 凭据以明文保存在数据卷内，文件权限为 0600。初始管理密码和订阅密钥也在该卷内。[修改管理台密码](docs/nas.md#修改管理台密码)后，管理密码文件仅保留带随机盐的 scrypt 哈希。请限制访问、妥善保护备份和反代访问日志。不要把整个数据卷作为静态网站。
- 可通过容器环境传入 `AUTHENTICATOR`、`IPTV_PASSWORD` 和 `GITHUB_EPG_PAT`，优先于 UI 保存的值。页面只显示凭据状态。管理密码可用 `IPTV_ADMIN_PASSWORD` 覆盖，至少 12 个字符。
- 订阅链接本身是密钥。泄露时在设置里更换，旧链接会失效。内网 `/epg.xml.gz` 和 `/healthz` 无需登录。
- 查看日志用 `docker compose logs --tail 100 iptv`。若新旧列表至少保留 10 个原有回看地址，且本轮回看匹配率跌到 70% 以下，服务会保留旧列表并提示检查。单独更新 `main` 的 M3U 不需要重新构建，保持「每轮从 GitHub 同步」开启即可。已配置的 PAT 也用于读取 GitHub Contents API，管理台的运行详情显示同步时的剩余配额及可用的令牌到期时间。到期前 30 天内显示换证提醒。API 限流或连接失败时，匿名尝试同一仓库的 Raw 地址，令牌只发送到 api.github.com。无法读到有效源文件时使用已验证的缓存或内置副本并跳过发布。

## 开发机

```sh
uv sync --locked
uv run main.py --serve                 # 本地管理台 127.0.0.1:8787
uv run main.py                         # 单次运行，也兼容原本的 run.sh
uv run tools/download_logos.py         # 校验台标链接，仅从本地 HEAD 恢复缺图
uv run python -m unittest discover -s tests
uv run ruff check .
```

本地默认读工作区 M3U，配置在 `data/`，输出在 `web/`。可用 `IPTV_DATA` 和 `IPTV_OUTPUT` 覆盖。不要在服务运行时对同一数据目录另开单次任务。用 UI 触发即可。旧版脚本留下的 `web/raw-response.html`、`web/channels.json` 和 `iptv.json` 可能含有敏感信息，新服务不会对外提供这些文件。

维护公共文件时先确认没有私有地址或鉴权参数，再从开发机提交。

```sh
git add -- '海南电信 IPTV.m3u8'
git diff --cached -- '海南电信 IPTV.m3u8'
git commit -m 'Update Hainan Telecom channel list' -- '海南电信 IPTV.m3u8'
git push origin main
```

[播放演示](https://github.com/user-attachments/assets/a8c9c60f-ebc3-49a8-b374-f579f8e34d92)
