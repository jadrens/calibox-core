import { buildSearchIndex } from "@lib/search-index";
import type { Locale } from "@lib/i18n";

export const dynamic = "force-static";
export const dynamicParams = false;

export function generateStaticParams() {
  return [{ file: "zh.json" }, { file: "en.json" }];
}

export async function GET(_request: Request, { params }: { params: Promise<{ file: string }> }) {
  const { file } = await params;
  return Response.json(buildSearchIndex(file.replace(/\.json$/, "") as Locale));
}
