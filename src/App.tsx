import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import Layout from './components/Layout';
import Dashboard from './pages/Dashboard';
import Inventory from './pages/Inventory';
import Scan from './pages/Scan';
import PtAssessments from './pages/PtAssessments';
import PtRunner from './pages/PtRunner';
import Findings from './pages/Findings';
import Agents from './pages/Agents';
import Report from './pages/Report';
import SystemHealth from './pages/SystemHealth';
import Settings from './pages/Settings';
import { UiProvider } from './context/UiContext';
import { ScanProvider } from './context/ScanContext';
import { DataProvider } from './context/DataContext';
import { AssessmentProvider } from './context/AssessmentContext';
import { WorkflowProvider } from './context/WorkflowContext';

export default function App() {
  return (
    <UiProvider>
      <DataProvider>
      <AssessmentProvider>
      <ScanProvider>
      <WorkflowProvider>
        <BrowserRouter>
          <Routes>
            <Route element={<Layout />}>
              <Route index element={<Navigate to="/dashboard" replace />} />
              <Route path="dashboard" element={<Dashboard />} />
              <Route path="inventory" element={<Inventory />} />
              <Route path="scan">
                <Route index element={<Navigate to="run" replace />} />
                <Route path="run" element={<PtRunner />} />
                <Route path="sast" element={<Scan kind="sast" />} />
                <Route path="dast" element={<Scan kind="dast" />} />
                <Route path="history" element={<PtAssessments />} />
                {/* keep the old path working */}
                <Route path="pt" element={<Navigate to="/scan/history" replace />} />
              </Route>
              <Route path="findings" element={<Findings />} />
              <Route path="agents" element={<Agents />} />
              <Route path="report" element={<Report />} />
              <Route path="system-health" element={<SystemHealth />} />
              <Route path="settings" element={<Settings />} />
              <Route path="*" element={<Navigate to="/dashboard" replace />} />
            </Route>
          </Routes>
        </BrowserRouter>
      </WorkflowProvider>
      </ScanProvider>
      </AssessmentProvider>
      </DataProvider>
    </UiProvider>
  );
}
