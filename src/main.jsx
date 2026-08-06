import React from "react";
import ReactDOM from "react-dom/client";
import "./assets/fonts.css";   // self-hosted; no external font CDN request
import App from "./App";
ReactDOM.createRoot(document.getElementById("root")).render(
  <React.StrictMode><App /></React.StrictMode>
);
