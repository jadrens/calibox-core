export type Theme = "light" | "dark";

export const THEME_STORAGE_KEY = "calibox-docs-theme";

export function isTheme(value: string | null | undefined): value is Theme {
  return value === "light" || value === "dark";
}

// Runs before first paint so static-exported pages never flash the wrong theme.
// The root layout is shared, so it also corrects <html lang> on English pages.
export const THEME_INIT_SCRIPT = `(function(){try{
var d=document.documentElement,t=localStorage.getItem(${JSON.stringify(THEME_STORAGE_KEY)});
if(t!=="light"&&t!=="dark")t=matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light";
d.setAttribute("data-theme",t);d.style.colorScheme=t;
}catch(e){}
if(/\\/en(\\/|$)/.test(location.pathname))document.documentElement.lang="en";
})();`;
