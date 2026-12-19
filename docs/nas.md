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
5. 完成后在概览复制专属订阅到 rtp2httpd 的 external-m3u。该链接含有访问密钥，不要分享。节目单地址为 `http://NAS地址:8787/epg.xml.gz`。
6. 如需上传，创建仅针对目标仓库、具有 Contents 读写权限的 GitHub 细粒度 PAT。在「凭据与发布」保存该 PAT 并开启自动提交。此 PAT 同时用于从 GitHub 读取公共 M3U。点击运行记录可查看读取时的配额，如有到期时间也会显示。发布只写入 epg 分支的 epg.xml.gz。分支不存在时会自动创建，只含该文件。默认每天北京时间 06:45、18:45 运行。

压缩包不含个人凭据。请保护 NAS 的数据卷、日志和备份。替换镜像后在同一目录用 `docker compose up -d --no-build --force-recreate` 更新，保留原数据卷。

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
