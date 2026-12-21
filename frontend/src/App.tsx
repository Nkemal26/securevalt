import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { SystemStatusPage } from './pages/SystemStatusPage';

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<SystemStatusPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  );
}

export default App;
