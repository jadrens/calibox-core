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
  return getAllDocs("en").map((doc) => ({ slug: doc.slugParts }));
}

export async function generateMetadata({ params }: PageProps): Promise<Metadata> {
  const { slug } = await params;
  const doc = getDocBySlug(slug, "en");
  if (!doc) return { title: "Not found" };
  return {
    title: doc.title,
    description: doc.description,
  };
}

export default async function EnglishDocPage({ params }: PageProps) {
  const { slug } = await params;
  const doc = getDocBySlug(slug, "en");
  if (!doc) notFound();

  const groups = getDocsByCategory("en");
  const { prev, next } = getPrevNextDocs(doc.slug, "en");

  return (
    <DocArticleClient
      doc={doc}
      {...parseHeadings(doc.content)}
      anchorTwins={getAnchorTwins(slug, "en")}
      groups={groups}
      prev={prev}
      next={next}
      locale="en"
    />
  );
}
