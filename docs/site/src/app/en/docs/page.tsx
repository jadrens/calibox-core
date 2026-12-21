import type { Metadata } from "next";
import DocsIndexClient from "@components/DocsIndexClient";
import { getAllDocs, getDocCategories } from "@lib/docs";

export const metadata: Metadata = {
  title: "Documentation",
  description: "Browse calibox-core configuration, protocol specs, and reference docs.",
};

export default function EnglishDocsIndexPage() {
  const docs = getAllDocs("en");
  return <DocsIndexClient docs={docs} categories={[...getDocCategories("en")]} locale="en" />;
}
