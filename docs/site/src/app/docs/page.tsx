import type { Metadata } from "next";
import DocsIndexClient from "@components/DocsIndexClient";
import { DOC_CATEGORIES, getAllDocs } from "@lib/docs";

export const metadata: Metadata = {
  title: "文档目录",
  description: "浏览 calibox-core 的概览、配置手册、协议传输与运维参考文档。",
};

export default function DocsIndexPage() {
  const docs = getAllDocs();
  return <DocsIndexClient docs={docs} categories={[...DOC_CATEGORIES]} />;
}
