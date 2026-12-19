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
6. 如需上传，创建仅针对目标仓库、具有 Contents 读写权限的 GitHub 细粒度 PAT。在「凭据与发布」保存该 PAT 并开启自动提交。首次运行会从 main 创建 epg 分支，只提交根目录的 epg.xml.gz。默认每天北京时间 06:45、18:45 运行。

压缩包不含个人凭据。请保护 NAS 的数据卷、日志和备份。替换镜像后在同一目录用 `docker compose up -d --no-build --force-recreate` 更新，保留原数据卷。
