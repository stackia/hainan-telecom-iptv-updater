# NAS 离线安装

适用于不方便在 NAS 上构建镜像的情况。完整功能说明见项目 [README](https://github.com/stackia/hainan-telecom-iptv-updater)。

## 构建离线包

在有源码和 Docker 的电脑上，于仓库根目录运行：

```sh
./tools/build-images.sh          # 同时构建 amd64 和 arm64
./tools/build-images.sh arm64    # 只构建一种
```

产物在 `dist/<架构>/`，每个目录包含镜像压缩包、`compose.yaml` 和本说明。

## 安装

1. 在 NAS 上执行 `uname -m`：`x86_64` 选 amd64，`aarch64` 选 arm64。
2. 把对应目录里的文件复制到 NAS 上一个固定的目录，进入该目录执行：

   ```sh
   docker load -i hainan-iptv-linux-*.tar.gz
   docker compose up -d --no-build
   docker compose exec iptv cat /data/admin-password   # 读取初始管理密码
   ```

3. 打开 `http://<NAS 地址>:8787` 登录。进入「设置」，填写 rtp2httpd 代理地址、机顶盒 Authenticator 和六位 IPTV 密码。
4. 如需让播放器从 NAS 读取节目单，点「使用当前服务的 epg.xml.gz」。保存后点「立即运行」。
5. 把专属 M3U 接入 rtp2httpd：同机部署可以[直接读取磁盘文件](#从磁盘读取专属-m3u)，跨机器则在「专属 M3U」复制订阅链接，填入 rtp2httpd 的 `external-m3u`。订阅链接含访问密钥，请勿分享。

服务只应在受信任的内网使用。离线包不含任何个人凭据。

## 更新

导入新镜像后，在同一目录执行：

```sh
docker compose up -d --no-build --force-recreate
```

数据保存在命名卷中，会自动保留。不要用 `docker compose down -v`。

## 修改管理台密码

在 Compose 项目目录执行以下命令，按提示输入两次新密码（至少 10 个字符）。确认没有正在运行的采集任务后再重启。

```sh
docker compose exec iptv /app/.venv/bin/python main.py --set-admin-password
docker compose restart iptv
```

重启后已登录的会话失效，专属 M3U 的订阅链接不变。忘记密码时重复以上步骤即可。如果使用了环境变量 `IPTV_ADMIN_PASSWORD`，请直接修改它并重建容器。

## 从磁盘读取专属 M3U

管理台每次成功生成专属 M3U 后，会原子替换 `/data/web/hainan-telecom-iptv.m3u`。rtp2httpd 与管理台在同一台机器上时，可以直接读取这个文件，即使管理台容器停止，rtp2httpd 也能继续使用上次生成的列表。

1. 把 `/data` 挂载到宿主机目录，例如在 `compose.yaml` 中把 `iptv-data:/data` 改为 `./data:/data`，并预先创建 `data` 目录，属主为 UID 1000。
2. 只给 rtp2httpd 授予其中 `web` 子目录的只读权限。不要授权整个 `data`，里面还有管理密码和 IPTV 凭据。
3. 在 rtp2httpd 配置的 `[global]` 中填写文件的绝对路径，然后重载配置：

   ```ini
   external-m3u = file:///path/to/data/web/hainan-telecom-iptv.m3u
   external-m3u-update-interval = 7200
   ```

如果 rtp2httpd 也运行在容器里，请把整个 `web` 目录只读挂载进去，并填写容器内的路径。只挂载单个文件可能读不到替换后的新版本。

## 飞牛 fnOS

**导入与部署**：在 Docker 的「本地镜像」中导入镜像压缩包，再用「Compose → 新增项目」选择存放 `compose.yaml` 的目录。

**授权 rtp2httpd 读取 M3U**：按上一节挂载目录后，在飞牛里给 rtp2httpd 应用授予 `data/web` 目录的只读权限，并允许继承。管理台默认会把生成的文件权限设为 `0600`，这会清除继承来的应用授权。确认该目录只有受信任的读者后，在 `compose.yaml` 的 `environment` 中加上 `IPTV_INHERIT_PLAYLIST_ACL: "1"`，重建容器并运行一次。

**桥接网络访问超时**：部分 fnOS 设备上，桥接模式的容器访问本机局域网地址会超时。如果管理台和 rtp2httpd 在同一台机器上，可以去掉 `ports`，改用主机网络（把 `<NAS IP>` 换成本机的固定内网地址）：

```yaml
    network_mode: host
    command: ["--serve", "--host", "<NAS IP>", "--port", "8787"]
    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://<NAS IP>:8787/healthz', timeout=3)"]
```

主机网络下，代理地址可以填 `http://127.0.0.1:<rtp2httpd 端口>/...`。修改后从 NAS 本机和另一台内网设备分别访问 `http://<NAS IP>:8787/healthz`，都应返回 `{"ok":true}`。
