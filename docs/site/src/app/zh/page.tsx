import HomeClient from "@components/HomeClient";
import { getDocsByCategory } from "@lib/docs";

export default function HomePage() {
  const groups = getDocsByCategory();
  return <HomeClient groups={groups} />;
}
