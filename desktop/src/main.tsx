import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import BackgroundAlertNotice from "./BackgroundAlertNotice";
import "./styles.css";

const backgroundAlertWindow = new URLSearchParams(window.location.search).has("alert-notice");
if (backgroundAlertWindow) document.documentElement.dataset.window = "alert-notice";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    {backgroundAlertWindow ? <BackgroundAlertNotice /> : <App />}
  </StrictMode>,
);
