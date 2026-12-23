import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { AboutPage } from "./pages/AboutPage";
import { InvestigationPage } from "./pages/InvestigationPage";
import { LogExplorerPage } from "./pages/LogExplorerPage";
import { ProgressPage } from "./pages/ProgressPage";
import { ScenariosPage } from "./pages/ScenariosPage";
import { TicketLogPage } from "./pages/TicketLogPage";
import { ToolkitPage } from "./pages/ToolkitPage";
import { WarRoomPage } from "./pages/WarRoomPage";

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<Layout />}>
          <Route path="/" element={<WarRoomPage />} />
          <Route path="/investigate/:alertId" element={<InvestigationPage />} />
          <Route path="/logs" element={<LogExplorerPage />} />
          <Route path="/tools" element={<ToolkitPage />} />
          <Route path="/progress" element={<ProgressPage />} />
          <Route path="/tickets" element={<TicketLogPage />} />
          <Route path="/scenarios" element={<ScenariosPage />} />
          <Route path="/about" element={<AboutPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}

export default App;
