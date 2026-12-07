import { Navigate, Route, Routes } from 'react-router-dom'
import Shell from './components/Shell'
import Overview from './pages/Overview'
import LiveFeed from './pages/LiveFeed'
import Attackers from './pages/Attackers'
import Iocs from './pages/Iocs'
import Replay from './pages/Replay'
import Health from './pages/Health'

export default function App() {
  return (
    <Routes>
      <Route element={<Shell />}>
        <Route index element={<Overview />} />
        <Route path="live" element={<LiveFeed />} />
        <Route path="attackers" element={<Attackers />} />
        <Route path="iocs" element={<Iocs />} />
        <Route path="replay" element={<Replay />} />
        <Route path="health" element={<Health />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}
