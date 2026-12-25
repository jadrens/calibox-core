import { steps } from "./_steps";
import type { Diagram } from "./lib";

const startup: Diagram = {
  name: "core-startup",
  label: { zh: "核心的启动顺序", en: "How the core starts" },
  width: 760,
  draw(c) {
    return steps(c, 1, [
      {
        title: { zh: "读取配置", en: "Read" },
        tone: "blue",
        steps: [
          { title: { zh: "读取命令行参数", en: "Read the command line" }, sub: { zh: "准备日志，进入工作目录", en: "set up logs, enter the working directory" } },
          {
            title: { zh: "读取并检查配置文件", en: "Read and check the configuration" },
            sub: { zh: "命令行参数优先于文件", en: "the command line overrides the file" },
            exit: { title: { zh: "配置有误", en: "Invalid configuration" }, sub: { zh: "报错并退出", en: "report the error and exit" } },
          },
          {
            title: { zh: "应用已保存的运行时修改", en: "Apply saved runtime changes" },
            sub: { zh: "DNS、TUN 和 allow-lan", en: "DNS, TUN and allow-lan" },
            optional: true,
          },
        ],
      },
      {
        title: { zh: "准备", en: "Prepare" },
        sub: { zh: "尚未监听端口", en: "no open ports" },
        tone: "violet",
        steps: [
          { title: { zh: "检查系统权限", en: "Check the privileges" }, sub: { zh: "权限不足的功能降级或关闭，并写入日志", en: "reduce or turn off what is not allowed" } },
          {
            title: { zh: "建立引擎", en: "Build the engine" },
            sub: { zh: "策略组 → 规则 → DNS → 出站 → 用户 → 嗅探与统计", en: "groups → rules → DNS → outbounds → users" },
            exit: { title: { zh: "无法建立", en: "Cannot be built" }, sub: { zh: "报错并退出", en: "report the error and exit" } },
          },
          { title: { zh: "载入 TCP 拥塞控制", en: "Load TCP congestion control" }, sub: { zh: "配置用到时", en: "if the configuration uses it" }, optional: true },
          {
            title: { zh: "检查入站设置和 TUN 地址", en: "Check the inbounds and TUN addresses" },
            sub: { zh: "TUN 地址不能在 Fake-IP 范围内", en: "they must not overlap the Fake-IP range" },
            exit: { title: "--check", sub: { zh: "到此结束，跳过第 3、6 步", en: "ends here, skips 3 and 6" }, tone: "neutral" },
          },
          { title: { zh: "启动 eBPF 进程查找", en: "Start the eBPF process lookup" }, sub: { zh: "规则或统计需要进程时", en: "if rules or statistics need processes" }, optional: true },
        ],
      },
      {
        title: { zh: "启动", en: "Start" },
        sub: { zh: "尚未处理流量", en: "traffic waits" },
        tone: "amber",
        steps: [
          { title: { zh: "监听端口", en: "Open the ports" }, sub: { zh: "API → DNS → 各个入站", en: "API → DNS → each inbound" }, exit: { title: { zh: "第 9–11 步失败", en: "Steps 9–11 fail" }, sub: { zh: "全部撤销并退出", en: "undo everything and exit" } } },
          { title: { zh: "建立 TUN", en: "Set up the TUN" }, sub: { zh: "创建网卡，设置路由和 nftables", en: "create the device, routes and nftables" }, optional: true },
          { title: { zh: "设置系统代理", en: "Set the system proxy" }, optional: true },
        ],
      },
      {
        title: { zh: "运行", en: "Run" },
        tone: "green",
        steps: [
          { title: { zh: "开始处理流量", en: "Start to handle traffic" }, sub: { zh: "所有端口和 TUN 一起开始，同时启动统计和测速", en: "on all ports and the TUN at once" } },
          { title: { zh: "通知 systemd 已就绪", en: "Tell systemd that the core is ready" } },
        ],
      },
    ]) + 1;
  },
};

export default startup;
