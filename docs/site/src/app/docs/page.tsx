import type { Metadata } from "next";
import DocsIndexClient from "@components/DocsIndexClient";
import { DOC_CATEGORIES, getAllDocs } from "@lib/docs";

export const metadata: Metadata = {
  title: "文档总览",
  description: "浏览 calibox-core 的全部配置、协议、模块与架构文档。",
};

export default function DocsIndexPage() {
  const docs = getAllDocs();
  return <DocsIndexClient docs={docs} categories={[...DOC_CATEGORIES]} />;
}
