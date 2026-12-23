import type { Metadata } from "next";
import { notFound } from "next/navigation";
import DocArticleClient from "@components/DocArticleClient";
import {
  getAllDocs,
  getDocBySlug,
  getDocsByCategory,
  getPrevNextDocs,
} from "@lib/docs";
import { parseHeadings } from "@components/reading/headings";
import { getAnchorTwins } from "@lib/anchor-twins";

interface PageProps {
  params: Promise<{ slug: string[] }>;
}

export function generateStaticParams() {
  return getAllDocs().map((doc) => ({ slug: doc.slugParts }));
}

export async function generateMetadata({ params }: PageProps): Promise<Metadata> {
  const { slug } = await params;
  const doc = getDocBySlug(slug);
  if (!doc) return { title: "未找到文档" };
  return {
    title: doc.title,
    description: doc.description,
  };
}

export default async function DocPage({ params }: PageProps) {
  const { slug } = await params;
  const doc = getDocBySlug(slug);
  if (!doc) notFound();

  const groups = getDocsByCategory();
  const { prev, next } = getPrevNextDocs(doc.slug);

  return (
    <DocArticleClient
      doc={doc}
      {...parseHeadings(doc.content)}
      anchorTwins={getAnchorTwins(slug, "zh")}
      groups={groups}
      prev={prev}
      next={next}
    />
  );
}
