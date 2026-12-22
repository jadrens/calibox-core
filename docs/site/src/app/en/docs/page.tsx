import type { Metadata } from "next";
import DocsIndexClient from "@components/DocsIndexClient";
import { getAllDocs, getDocCategories } from "@lib/docs";

export const metadata: Metadata = {
  title: "Documentation",
  description: "Index of all calibox-core pages: configuration, protocols, benchmarks, WebAPI and builds.",
};

export default function EnglishDocsIndexPage() {
  const docs = getAllDocs("en");
  return <DocsIndexClient docs={docs} categories={[...getDocCategories("en")]} locale="en" />;
}
