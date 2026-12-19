# NAS 离线安装

1. 执行 `uname -m` 确认架构。Intel 或 AMD 的 x86_64 选 amd64，aarch64 选 arm64。把对应目录的压缩包和 compose.yaml 一起放进 NAS 上专用的固定目录。
2. 进入该目录，依次执行下方命令。默认服务端口为 8787，只在受信内网使用。

```sh
docker load -i hainan-iptv-linux-*.tar.gz
docker compose up -d --no-build
docker compose exec iptv cat /data/admin-password
```

3. 访问 `http://NAS地址:8787`，用上条命令输出的密码登录。进入「设置」，填入自己的 Authenticator 和 IPTV 六位密码，确认 rtp2httpd 代理能从 NAS 访问。
4. 点击「使用当前服务的 epg.xml.gz」，确认播放器能访问该地址。保留 GitHub 同步开启。保存后点「立即运行」。
5. 同机运行 rtp2httpd 时，可以直接读取[持久化的私有 M3U](#从磁盘读取私有-m3u)。不同机器之间可在概览复制专属订阅到 rtp2httpd 的 `external-m3u`。该链接含有访问密钥，不要分享。节目单地址为 `http://NAS地址:8787/epg.xml.gz`。
6. 如需上传，创建仅针对目标仓库、具有 Contents 读写权限的 GitHub 细粒度 PAT。在「凭据与发布」保存该 PAT 并开启自动提交。此 PAT 同时用于从 GitHub 读取公共 M3U。点击运行记录可查看读取时的配额，如有到期时间也会显示。发布只写入 epg 分支的 epg.xml.gz。分支不存在时会自动创建，只含该文件。默认每天北京时间 06:45、18:45 运行。

压缩包不含个人凭据。请保护 NAS 的数据卷、日志和备份。替换镜像后在同一目录用 `docker compose up -d --no-build --force-recreate` 更新，保留原数据卷。

### 修改管理台密码

在 NAS 的 Compose 项目目录交互式输入两次新密码。使用至少 10 个字符。重启前请确认没有采集任务正在运行。

```sh
docker compose exec iptv /app/.venv/bin/python main.py --set-admin-password
docker compose restart iptv
```

重启后旧登录会话失效，专属 M3U 的订阅密钥保持不变。`admin-password` 文件将只保存带随机盐的 scrypt 哈希，忘记密码可重复以上操作。若已配置 `IPTV_ADMIN_PASSWORD`，请在部署环境中修改它并重新创建容器。

## 飞牛 fnOS 与同机 rtp2httpd

在 Docker 的「本地镜像」中从 NAS 文件导入镜像。选择「Compose → 新增项目」，指定存放 `docker-compose.yml` 的目录，确认使用现有配置。若要直接在文件管理器中维护数据，把 `iptv-data:/data` 改为 `./data:/data`，先创建仅 UID 1000 可读写的 data 子目录。用 `cat data/admin-password` 读取管理密码。已有部署更新时要保留原有挂载方式。

部分 fnOS 设备在桥接模式下从容器访问本机局域网地址，或从本机访问映射端口时会超时。先检查两个方向。如果 rtp2httpd 与管理台都在同一台 Linux NAS 上，可以移除服务的 `ports`，改用以下设置。将两处示例 IP 换成本机固定的内网地址。主机网络会与宿主共享网络空间，建议保留只读根文件系统、非 root 用户和 `cap_drop`。

```yaml
    network_mode: host
    command: ["--serve", "--host", "192.168.50.2", "--port", "8787"]
    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://192.168.50.2:8787/healthz', timeout=3)"]
```

主机网络下可用 `http://127.0.0.1:5140/app/rtp2httpd` 访问同机代理，播放器使用管理台在局域网的地址。更新后在 NAS 和另一台内网设备分别查看 `http://192.168.50.2:8787/healthz`，都应返回 `{"ok":true}`。

### 从磁盘读取私有 M3U

服务每次匹配回看成功后都会先写临时文件，再原子替换 `/data/web/hainan-telecom-iptv.m3u`。容器停止后，可继续使用上次成功生成的文件。节目单若仍指向该容器的 HTTP 地址，停机期间无法从它刷新 EPG。

1. 将 `/data` 挂载到持久化目录。假设宿主机目录为 `/vol1/1000/hainan-iptv/data`，只给飞牛的 rtp2httpd 应用授予该目录下 `web` 文件夹的只读权限，并允许文件继承。不要授权整个 `data`，其中还保存管理密码和 IPTV 凭据。
2. 飞牛默认会在强制设置文件权限时清除继承的应用授权。确认输出目录只有受信任的读者后，在 Compose 的 `services.iptv.environment` 中添加 `IPTV_INHERIT_PLAYLIST_ACL: "1"`，重新创建容器并执行一次任务。该选项仅对新生成的私有 M3U 生效，默认关闭。它不直接授予权限，普通 POSIX 文件系统上仍以 `0600` 创建文件。
3. 在 rtp2httpd 的 `[global]` 中指定它实际可读的绝对路径，保存并重载配置。如果 rtp2httpd 也在容器里，把整个 `web` 目录只读挂载给它，填写该容器内的路径。单文件挂载可能看不到原子替换后的新版本。

```ini
external-m3u = file:///vol1/1000/hainan-iptv/data/web/hainan-telecom-iptv.m3u
external-m3u-update-interval = 7200
```

通过 rtp2httpd 的 `playlist.m3u` 检查频道和回看条目。再次生成私有 M3U 并重载后，日志中应能看到从同一路径读取成功。不要将含有回看参数的原文件上传到公共仓库。
