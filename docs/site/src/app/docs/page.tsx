import type { Metadata } from "next";
import DocsIndexClient from "@components/DocsIndexClient";
import { DOC_CATEGORIES, getAllDocs } from "@lib/docs";

export const metadata: Metadata = {
  title: "文档目录",
  description: "calibox-core 全部文档的目录，包括配置、协议、性能基准、WebAPI 和构建说明．",
};

export default function DocsIndexPage() {
  const docs = getAllDocs();
  return <DocsIndexClient docs={docs} categories={[...DOC_CATEGORIES]} />;
}
