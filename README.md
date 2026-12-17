# Reader WebDAV 导入补充

## 致谢与上游

本仓库不是原项目本身，只是给原项目补充一个功能：**从 WebDAV 直接浏览并导入书籍到书架**。

- 原项目：[hectorqin/reader](https://github.com/hectorqin/reader)（阅读 3.0 的服务器 / Web 版，作者 hectorqin）
- 其上游：阅读 3.0（[gedoor/legado](https://github.com/gedoor/legado)）

阅读、书架、书源等核心功能全部来自原项目，本仓库只在其外层加了一个 Python 标准库实现的 WebDAV 网关。感谢原作者们的开源工作；Reader 组件的授权与条款以原项目为准，本仓库不分发原项目的 jar 或专有资源（构建时由 Docker 拉取上游镜像复制）。

> 基础镜像说明：原 `hectorqin/reader:latest` 已从 Docker Hub 下架，当前构建改用社区镜像 `liangnianzhi/reader.hectorqin:latest-20250525` 作为 jar 来源。

## 这是什么

一个容器里跑两个进程：

- 原版 Reader（Java）监听 `127.0.0.1:8081`，工作目录 `/`，与原有 `/storage`、`/logs` 挂载兼容；
- WebDAV 网关监听 `8080`，反向代理 Reader 的全部请求（含 Range 与 WebSocket 升级），并提供 `/webdav-import/` 导入页。

原版 jar 的端口由 `reader.server.port` 决定（通用 Spring 的 `server.port` 不生效），镜像默认 `READER_SERVER_PORT=8081`，如需改端口须与网关后端一起改。

导入入口在书架页左侧「书架设置」区、「刷新缓存」按钮后面新增的「WebDAV 导入」按钮——它克隆原页面按钮的样式插入，与原界面风格一致；阅读页等没有该按钮区的页面不显示入口。

## 功能

- 多个 WebDAV 来源：凭据加密存储、URL 校验、私网策略可配、连接测试、默认目录、只读标记、各自的扫描间隔，导入后可选择把源文件 MOVE 到 `Imported` 文件夹。
- 浏览与导入：目录浏览（带「加载中…」提示）、递归扫描、按名称搜索、按名称/大小/修改时间双向排序、多选、断点续传、重试、并发上限、进度日志；支持 `txt`、`epub`、`mobi`、`zip`，RAR 明确报错。
- 文本处理：UTF-8 / UTF-16 / GBK·GB18030 / Big5 转码、去广告、章节计数、中文文件名作者与卷号解析；查重时重读 `bookshelf.json`，删掉的书可重新导入。
- 书架写入：生成原版 `loc_book` 条目，`tocUrl` 使用与原版逐字节一致的章节标题正则（全角空格 + 单反斜杠；启动时自动迁移旧版本写入的双重转义正则，存量书不用重导即可打开），章节数预计算，`wordCount: null` 交给 Reader 处理，原子写入、替换保留阅读进度、保留五份带时间戳备份。
- 只读来源可浏览可导入；备份写入对只读来源明确报错。手动与定时备份由 `BACKUP_PATH`、`BACKUP_INTERVAL_SECONDS`、`BACKUP_SOURCE_IDS` 控制。
- 中文管理界面：来源编辑、扫描、排序、导入、任务状态、WebDAV 备份。

## 容器与数据

Dockerfile 从上游镜像复制 Java 8 jar，叠加 Python 3。入口以 root 启动、修复挂载的 `/storage` 与 `/logs` 属主，然后两个子进程都以 uid 10001（`reader`）运行，兼容已有的 root 属主卷，又避免以 root 写数据。Reader 数据在 `/storage`；导入器状态、下载与临时备份在 `/storage/webdav-import/`。

仓库不含原项目 jar，也不含任何真实凭据。复制 `.env.example` 为 `.env`，填随机 `CREDENTIAL_KEY` 并配置来源。compose 示例映射 `8080:8080`，使用命名卷 `storage:/storage`、`logs:/logs`，`restart: unless-stopped`；已有部署也可改回宿主机目录绑定挂载。

## 验证

本地全量测试使用临时存储与进程内 mock WebDAV 服务器：

```text
python -m unittest discover -s tests -v
Ran 23 tests ... OK
python -m py_compile src/service.py src/__main__.py src/__init__.py tests/test_service.py
bash -n entrypoint.sh
```

覆盖范围：导入与浏览、WebDAV href 规范化、长 GBK 与 Big5 转码样本、BOM 与无 BOM UTF-16、章节计数、原版书架元数据、文件名身份格式、查重替换与进度保留、只读导入与备份、凭据加密、双向排序、HTML 注入、定长与分块代理转发及 hop 头过滤、根路径 `/api/` 代理、编码穿越在触网前拒绝、大小上限、备份路径穿越防护、SSRF 校验、Reader 端口锁定。

## 构建、部署与回滚

```bash
docker build -t reader-webdav:latest .
cp .env.example .env   # 填随机 CREDENTIAL_KEY，检查来源配置
docker compose --env-file .env up -d
```

部署后通过映射端口验证书架页、「刷新缓存」后的「WebDAV 导入」按钮与导入页。回滚：停掉 compose 项目，换回旧镜像 tag，用同一 storage 与 logs 挂载重新启动。

## 已知限制

- RAR 解压需要外部工具，因此明确报错。
- EPUB、MOBI 直接复制进 Reader 本地书籍目录；封面下载仍交给 Reader。
- 支持 WebDAV Basic 与 Digest 认证，其他认证方式不在本层范围。
- 导入写 `bookshelf.json` 的同时 Reader 可能在内存里写阅读进度，存在并发写入窗口。
- 入口启动时修复属主，已有大卷首次启动可能较慢。
- 仓库不含任何部署信息与真实凭据。
