import { ladder } from "./_detect";
import type { Diagram } from "./lib";

const snifferDetectUdp: Diagram = {
  name: "sniffer-detect-udp",
  label: { zh: "UDP：识别协议的过程", en: "UDP: how the protocol is recognized" },
  width: 790,
  draw: (c) =>
    ladder(
      c,
      {
        text: { zh: "读取第一个数据包", en: "Read the first packet" },
        sub: { zh: "数据包已完整，无需等待", en: "it is complete, so there is no wait" },
      },
      [
        {
          name: "quic",
          test: { zh: "版本 1 或 2 的 Initial 包？", en: "An Initial packet of version 1 or 2?" },
          detail: { zh: "至少 1200 字节，版本号从第 1 字节起", en: "1200 bytes or more, version at byte 1" },
          result: { zh: "域名来自 SNI", en: "domain from the SNI" },
        },
        {
          name: "stun",
          test: { zh: "第 4 字节起为 21 12 A4 42？", en: "21 12 A4 42 at byte 4?" },
          detail: { zh: "并且长度与数据包相符", en: "and the length fits the packet" },
          result: { zh: "没有域名", en: "no domain" },
        },
        {
          name: "dtls",
          test: { zh: "以 16 FE FD 或 16 FE FF 开头？", en: "Starts with 16 FE FD or 16 FE FF?" },
          detail: { zh: "第 13 字节为 01：ClientHello", en: "and byte 13 is 01: a ClientHello" },
          result: { zh: "没有域名", en: "no domain" },
        },
        {
          name: "dns",
          test: { zh: "是有效的 DNS 查询？", en: "A valid DNS query?" },
          detail: { zh: "只含一个问题", en: "with one question" },
          result: { zh: "没有域名", en: "no domain" },
        },
      ],
      false,
    ),
};

export default snifferDetectUdp;
