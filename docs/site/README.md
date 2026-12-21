# calibox-core 文档站（React + Docusaurus v3）

基于 **React 18 + TypeScript + Docusaurus v3** 的开源文档站点，统一收录 `calibox-core` 的快速开始、配置规范、ADTP / DirTLS / HY2 / SS 协议说明与核心模块架构文档。

## 本地开发与构建

```sh
cd docs/site
npm install
npm run start     # 本地开发预览（热更新）
npm run typecheck # TypeScript 类型检查
npm run build     # 生产静态构建（输出至 docs/site/build/）
npm run serve     # 预览生产构建产物
```

构建时请遵守宿主机的资源限制；`node_modules/`、`build/` 与 `.docusaurus/` 均已写入仓库根目录 `.gitignore`。
