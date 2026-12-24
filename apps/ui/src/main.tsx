import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { loadApi } from "./api";
import { App } from "./App";
import { Safety } from "./components/Safety";
import "./styles.css";

// The browser's own menu (reload, print, inspect) only makes sense on text.
window.addEventListener("contextmenu", (e) => {
  if (!(e.target as Element).closest?.("input, textarea, .secret, .selectable, dd")) e.preventDefault();
});

const root = createRoot(document.getElementById("root")!);
void loadApi().then((api) => root.render(<StrictMode><Safety><App api={api} /></Safety></StrictMode>));
