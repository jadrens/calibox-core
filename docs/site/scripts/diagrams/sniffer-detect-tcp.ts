import { ladder } from "./_detect";
import type { Diagram } from "./lib";

const snifferDetectTcp: Diagram = {
  name: "sniffer-detect-tcp",
  label: { zh: "TCP：识别协议的过程", en: "TCP: how the protocol is recognized" },
  width: 790,
  draw: (c) =>
    ladder(
      c,
      {
        text: { zh: "读取客户端的首段数据", en: "Read the first data of the client" },
        sub: { zh: "最多等待 timeout", en: "wait up to timeout" },
      },
      [
        {
          name: "tls",
          test: { zh: "以 16 03 开头，第 5 字节为 01？", en: "Starts with 16 03, and byte 5 is 01?" },
          detail: { zh: "包含 ClientHello 的握手记录", en: "a handshake record with a ClientHello" },
          result: { zh: "域名来自 SNI", en: "domain from the SNI" },
        },
        {
          name: "ssh",
          test: { zh: "以 SSH- 开头？", en: "Starts with SSH- ?" },
          detail: { zh: "客户端的版本行", en: "the version line of the client" },
          result: { zh: "没有域名", en: "no domain" },
        },
        {
          name: "http",
          test: { zh: "以 GET、POST 等方法开头？", en: "Starts with a method, such as GET or POST?" },
          detail: { zh: "或 HTTP/2 前言 PRI * HTTP/2.0", en: "or the HTTP/2 preface PRI * HTTP/2.0" },
          result: { zh: "域名来自 Host 请求头", en: "domain from the Host header" },
        },
        {
          name: "stun",
          test: { zh: "第 4 字节起为 21 12 A4 42？", en: "21 12 A4 42 at byte 4?" },
          detail: { zh: "并且长度是 4 的倍数", en: "and a length that is a multiple of 4" },
          result: { zh: "没有域名", en: "no domain" },
        },
        {
          name: "dns",
          test: { zh: "是有效的 DNS 查询？", en: "A valid DNS query?" },
          detail: { zh: "2 字节长度之后，只含一个问题", en: "after a 2-byte length, with one question" },
          result: { zh: "没有域名", en: "no domain" },
        },
      ],
      true,
    ),
};

export default snifferDetectTcp;
