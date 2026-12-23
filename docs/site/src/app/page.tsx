import { DEFAULT_LOCALE } from "@lib/i18n";
import { BASE_PATH } from "@lib/site";

/** `/` has no page of its own. The script in <head> redirects first; this works without JavaScript. */
export default function RootRedirect() {
  const home = `${BASE_PATH}/${DEFAULT_LOCALE}/`;
  return (
    <>
      <meta httpEquiv="refresh" content={`0; url=${home}`} />
      <main id="main-content">
        <a href={home}>{home}</a>
      </main>
    </>
  );
}
