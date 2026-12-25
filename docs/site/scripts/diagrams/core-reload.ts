import { steps } from "./_steps";
import type { Diagram } from "./lib";

const reload: Diagram = {
  name: "core-reload",
  label: { zh: "重载配置的顺序", en: "How the configuration is reloaded" },
  width: 760,
  draw(c) {
    return steps(c, 1, [
      {
        title: { zh: "旧配置运行中", en: "Old one runs" },
        tone: "blue",
        steps: [
          {
            title: { zh: "读取新配置，准备新引擎", en: "Read the new configuration and prepare" },
            sub: { zh: "与启动时的「读取配置」和「准备」相同", en: "the same as “Read” and “Prepare” above" },
            exit: { title: { zh: "新配置有误", en: "Invalid configuration" }, sub: { zh: "旧配置继续运行，不受影响", en: "the old one keeps running" }, tone: "neutral" },
          },
        ],
      },
      {
        title: { zh: "切换", en: "Switch" },
        tone: "amber",
        steps: [
          { title: { zh: "关闭旧的端口和 TUN", en: "Close the old ports and TUN" }, sub: { zh: "经由 TUN 和 SS 入站的连接在此断开", en: "closes connections of the TUN and SS inbounds" } },
          {
            title: { zh: "启动新的端口和 TUN", en: "Open the new ports and TUN" },
            sub: { zh: "与启动时的「启动」相同", en: "the same as “Start” above" },
            exit: { title: { zh: "启动失败", en: "Start fails" }, sub: { zh: "恢复旧配置，仍失败则退出", en: "restore the old one, or exit" } },
          },
        ],
      },
      {
        title: { zh: "新配置运行中", en: "New one runs" },
        tone: "green",
        steps: [{ title: { zh: "断开其余的旧连接", en: "Close the other old connections" }, sub: { zh: "应用重新连接后使用新配置", en: "apps connect again with the new configuration" } }],
      },
    ]) + 1;
  },
};

export default reload;
