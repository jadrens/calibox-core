import { detection } from "./_detect";
import type { Diagram } from "./lib";

const snifferDetectUdp: Diagram = {
  name: "sniffer-detect-udp",
  label: { zh: "UDP：识别协议的过程", en: "UDP: how the protocol is recognized" },
  width: 790,
  draw: (c) =>
    detection(
      c,
      {
        text: { zh: "读取第一个数据包", en: "Read the first packet" },
        sub: { zh: "数据包已完整，无需等待", en: "it is complete, so there is no wait" },
      },
      [
        {
          name: "bittorrent",
          test: { zh: "DHT 查询、tracker 请求或 uTP 连接？", en: "A DHT query, a tracker request or a uTP connection?" },
          detail: { zh: "以 d1:ad、00 00 04 17 或 41 开头", en: "starts with d1:ad, 00 00 04 17 or 41" },
        },
        {
          name: "quic",
          test: { zh: "版本 1 或 2 的 Initial 包？", en: "An Initial packet of version 1 or 2?" },
          detail: { zh: "至少 1200 字节，版本号从第 1 字节起", en: "1200 bytes or more, version at byte 1" },
        },
        {
          name: "stun",
          test: { zh: "第 4 字节起为 21 12 A4 42？", en: "21 12 A4 42 at byte 4?" },
          detail: { zh: "并且长度与数据包相符", en: "and the length fits the packet" },
        },
        {
          name: "dtls",
          wanted: true,
          test: { zh: "以 16 FE FD 或 16 FE FF 开头？", en: "Starts with 16 FE FD or 16 FE FF?" },
          detail: { zh: "第 13 字节为 01：ClientHello", en: "and byte 13 is 01: a ClientHello" },
        },
        {
          name: "wireguard",
          test: { zh: "148 字节，以 01 00 00 00 开头？", en: "148 bytes, and starts with 01 00 00 00?" },
          detail: { zh: "握手的第一条消息", en: "the first message of a handshake" },
        },
        {
          name: "dns",
          test: { zh: "是有效的 DNS 查询？", en: "A valid DNS query?" },
          detail: { zh: "只含一个问题", en: "with one question" },
        },
        {
          name: "ntp",
          test: { zh: "48 字节，客户端请求？", en: "48 bytes, and a request of a client?" },
          detail: { zh: "版本 3 或 4，带签名时更长", en: "version 3 or 4, longer with a signature" },
        },
      ],
      false,
    ),
};

export default snifferDetectUdp;
