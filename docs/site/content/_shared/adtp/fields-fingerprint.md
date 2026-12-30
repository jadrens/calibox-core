**`fingerprint`**: `string`

客户端开场（ClientHello 及其数据报）的写法，默认为 `basic`．服务端不需要设置，也不需要更新．

- `basic`：由 calibox-core 模仿 Chrome 写出．
- `cronet`：由 Chromium 的网络库 libcronet 写出，随库的版本更新．它与同版本的桌面版 Chrome 仍有差别，例如没有 trust anchors 扩展．

`cronet` 只支持 Linux（glibc 2.34 或更新）和 Windows，不能与 `send-earlydata: true` 同时使用．核心程序所在的目录中需要两个文件：

- `calibox-cronet-helper`：随安装包提供，负责加载 libcronet．每次开场时运行，拿到开场后立即结束，不访问外网，也接触不到 `psk`．
- `libcronet.so`（Windows 为 `libcronet.dll`）：不随 calibox-core 提供，可从 [Kanade-Cronet](https://github.com/ShirabeNetwork/Kanade-Cronet/releases) 等处取得．它会以核心的权限运行，请只使用可信的来源．

缺少文件或无法加载时会报错，不会改用 `basic`．

它只影响开场．此后的包长、确认和保活规律仍由 ADTP 决定．
