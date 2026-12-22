import type { Metadata } from "next";
import { SITE_DESCRIPTION_EN, SITE_NAME, SITE_TITLE_EN } from "@lib/site";

export const metadata: Metadata = {
  title: { absolute: SITE_TITLE_EN, template: `%s | ${SITE_NAME}` },
  description: SITE_DESCRIPTION_EN,
};

export default function EnglishLayout({ children }: { children: React.ReactNode }) {
  return children;
}
