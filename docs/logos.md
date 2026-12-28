# 台标规范

公共 M3U 中的台标保存在 `logo/` 目录，通过 Gitee 的 `raw/main/logo/` 地址引用。素材的初始来源记录在 [logo-sources.tsv](logo-sources.tsv)。

## 命名

- 文件名为 `#EXTINF` 行最后一个逗号后的频道展示名加 `.png`，保留原文的空格、加号和各语言文字，例如 `CCTV-5+.png`、`CGTN Français.png`。
- 同名的不同清晰度线路共用一张图。
- URL 中使用 UTF-8 百分号编码（空格为 `%20`，加号为 `%2B`）。
- 展示名含斜杠时需要人工决定文件名，工具不允许子目录。

## 图片要求

- 400×200 的 PNG，每通道 8 位，使用 RGBA 或灰度加 Alpha 通道，透明背景，不加额外描边或底色。
- 主体按形状缩放，宽度不超过 372 px，高度不超过 180 px，四周留出透明边距。
- 保留台标原本的字形和比例。窄而高的台标优先改为左图右字，宽字标（如 CCTV、CGTN）保持上下排列，避免缩得太小。
- 白色台标要确认在有色背景上清晰可辨。

rtp2httpd 播放器的频道列表会把台标按 contain 缩放到蓝色渐变底的小卡片里（桌面约 62×30 px，移动端约 42×26 px）。修改后请在这两个尺寸和纯白背景下检查效果。

### IPTV 系列频道

蓝框的「IPTV xx」系列台标基于同一张[底图](iptv-template.png)制作：

- 文字取展示名中「IPTV 」之后的中文，使用苹方中粗体（PingFangSC-Semibold）、白色，排在顶部 IPTV 蓝色标题栏下方，居中于 (200, 132)。
- 按 220 pt 排版，二、三、四字的附加字距分别为 38、12、0 pt，裁掉空白后等比缩放到 290×60 px 以内。

## 更新步骤

1. 核实频道身份，准备符合上述要求的图片，同步修改 M3U、`logo/` 和 `logo-sources.tsv`。
2. 验证引用和图片：

   ```sh
   uv run tools/download_logos.py
   uv run python -m unittest tests.test_logos tests.test_playlist
   ```

   `download_logos.py` 会检查每条台标链接是否与频道名对应，并从 git HEAD 恢复缺失的图片，不会覆盖已修改的文件。
3. 单独提交 M3U 和 `logo/` 的改动。Gitee 镜像同步后，可以不带 Referer 下载列表和图片，确认与提交内容一致（注意 CDN 缓存）。
