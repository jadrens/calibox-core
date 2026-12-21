import HomeClient from "@components/HomeClient";
import { getDocsByCategory } from "@lib/docs";

export default function EnglishHomePage() {
  const groups = getDocsByCategory("en");
  return <HomeClient groups={groups} locale="en" />;
}
