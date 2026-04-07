import React from "react";
import { createRoot } from "react-dom/client";
import { Toaster } from "react-hot-toast";
import App from "./App";
import "./styles/index.css";

function Root() {
  // Mounts the application and global toast container.
  return (
    <>
      <Toaster position="top-right" />
      <App />
    </>
  );
}

createRoot(document.getElementById("root")).render(<Root />);

