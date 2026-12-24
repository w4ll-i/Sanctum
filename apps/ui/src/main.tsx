import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { loadApi } from "./api";
import { App } from "./App";
import "./styles.css";

const root = createRoot(document.getElementById("root")!);
void loadApi().then((api) => root.render(<StrictMode><App api={api} /></StrictMode>));
